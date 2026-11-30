/**
 * bench-k14n26.mjs — PIR k=14 / n=26 teljesítménymérés, 50 futtatás.
 *
 * Run with:  node src/pir/bench-k14n26.mjs
 *
 * Kimenet: TABLE II stílusú táblázat (Avg / Min / Max, ms).
 * Mért műveletek:
 *   A  Collection setup + provisionálás (n=26 szerver felépítése)
 *   B  Teljes PIR lekérés (k=14 szerver, 3 round-trip mindegyiken)
 *   C  Minden objektum lekérése (5 db, k=14)
 *   D  Index-ellenőrzés (verifyIndex)
 *   E  Shamir rekonstrukció (k=14 share → K)
 */

import { randomBytes } from 'crypto';
import { generateKeyPair } from '../libp2p/crypto.js';
import { setupCollection, verifyIndex } from './collection.js';
import { PirServer, pirRetrieve } from './protocol.js';
import { reconstruct } from './shamir.js';

const RUNS = 50;
const K    = 14;
const N    = 26;
const G    = 'bench-k14n26';

const uploaderKey = generateKeyPair();

const OBJECTS = [
  Buffer.from('első titkos objektum a gyűjteményben'),
  Buffer.from('második objektum, kicsivel hosszabb az elsőnél'),
  randomBytes(128),
  Buffer.from('negyedik, rövid bejegyzés'),
  randomBytes(64),
];

function stats(arr) {
  const avg = arr.reduce((a, b) => a + b, 0) / arr.length;
  return {
    avg: avg.toFixed(1),
    min: Math.min(...arr).toFixed(1),
    max: Math.max(...arr).toFixed(1),
  };
}

function buildServers(clientKey) {
  const nodeKeys = Array.from({ length: N }, () => generateKeyPair());
  const c = setupCollection(OBJECTS, { collectionId: G, k: K, n: N, uploaderKey });
  const clientId = clientKey.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const authorizedClients = new Map([[clientId, clientKey.publicKey]]);
  const servers = nodeKeys.map((kp, idx) => new PirServer({
    i: idx + 1,
    records: c.records,
    index: c.index,
    share: c.shares[idx],
    nodeKey: kp,
    authorizedClients,
  }));
  return { servers, collection: c };
}

async function main() {
  process.stdout.write(`\nMeasuring ${RUNS} runs (k=${K}, n=${N})...\n`);

  const timesSetup   = [];
  const timesFetch   = [];
  const timesAllObjs = [];
  const timesVerify  = [];
  const timesShamir  = [];

  for (let r = 0; r < RUNS; r++) {
    if (r % 10 === 0) process.stdout.write(`  run ${r}/${RUNS}\n`);

    const clientKey = generateKeyPair();

    // A — Collection setup + provision (n szerver felépítése)
    let t0 = Date.now();
    const { servers, collection } = buildServers(clientKey);
    timesSetup.push(Date.now() - t0);

    // B — Egyetlen PIR lekérés (k=14 szerver)
    t0 = Date.now();
    await pirRetrieve(OBJECTS[2], servers.slice(0, K), {
      collectionId: G, clientKey, uploaderPublicKey: uploaderKey.publicKey,
    });
    timesFetch.push(Date.now() - t0);

    // C — Minden objektum lekérése (5 db)
    t0 = Date.now();
    for (const obj of OBJECTS) {
      await pirRetrieve(obj, servers.slice(0, K), {
        collectionId: G, clientKey, uploaderPublicKey: uploaderKey.publicKey,
      });
    }
    timesAllObjs.push(Date.now() - t0);

    // D — verifyIndex (aláírás-ellenőrzés)
    const uploaderPub = uploaderKey.publicKey;
    t0 = Date.now();
    verifyIndex(collection.index, uploaderPub);
    timesVerify.push(Date.now() - t0);

    // E — Shamir rekonstrukció (k share → K)
    const kShares = collection.shares.slice(0, K);
    t0 = Date.now();
    reconstruct(kShares, K);
    timesShamir.push(Date.now() - t0);
  }

  const sSetup   = stats(timesSetup);
  const sFetch   = stats(timesFetch);
  const sAllObjs = stats(timesAllObjs);
  const sVerify  = stats(timesVerify);
  const sShamir  = stats(timesShamir);

  // TABLE II stílusú kimeneti táblázat
  const col1 = 42;
  const col2 =  7;
  const sep  = '-'.repeat(col1 + col2 * 3 + 8);

  const row = (op, s) =>
    `| ${op.padEnd(col1)} | ${s.avg.padStart(col2)} | ${s.min.padStart(col2)} | ${s.max.padStart(col2)} |`;

  console.log(`
                          TABLE III
     PIR EXECUTION TIMES (${RUNS} RUNS, IN-PROCESS, k=${K}, n=${N}).

${sep}
| ${'Operation'.padEnd(col1)} | ${'Avg'.padStart(col2)} | ${'Min'.padStart(col2)} | ${'Max'.padStart(col2)} |
${sep}
${row('Index signature verification (verifyIndex)',             sVerify)}
${row(`Shamir reconstruction (k=${K} shares → K)`,             sShamir)}
${row(`PIR retrieval — single object (k=${K} servers)`,        sFetch)}
${row(`PIR retrieval — all objects (${OBJECTS.length} objects, k=${K})`, sAllObjs)}
${sep}

  All times in milliseconds (ms).
  In-process measurement: no TCP overhead, pure cryptographic cost.
`);
}

main().catch(e => { console.error(e); process.exit(1); });
