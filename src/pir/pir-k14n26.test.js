/**
 * pir-k14n26.test.js — PIR protokoll teszt k=14, n=26 küszöb-paraméterekkel.
 *
 * Run with:  node src/pir/pir-k14n26.test.js
 *
 * In-process (nem hálózati) tesztek: protocol.test.js mintájára, de nagy
 * threshold-értékekkel. Lefed:
 *   1. Teljes visszakeresés (k=14 szerver, n=26 összesen)
 *   2. Minden objektum visszakérhető a gyűjteményből
 *   3. Pontosan k szerver elégséges (k-nál kevesebbel sikertelen)
 *   4. Jogosulatlan kliens visszautasítása
 *   5. Teljesítménymérés (ms)
 */

import { randomBytes } from 'crypto';
import { generateKeyPair } from '../libp2p/crypto.js';
import { setupCollection } from './collection.js';
import { PirServer, pirRetrieve } from './protocol.js';

let passed = 0, failed = 0;
async function test(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    const ms = Date.now() - t0;
    console.log(`  ✓  ${name}  (${ms} ms)`);
    passed++;
  } catch (e) {
    const ms = Date.now() - t0;
    console.log(`  ✗  ${name}  (${ms} ms)`);
    console.log(`     ${e.message}`);
    failed++;
  }
}
function assert(c, m) { if (!c) throw new Error(m || 'Assertion failed'); }

const K = 14;
const N = 26;
const G = 'pir-k14n26-collection';
const uploaderKey = generateKeyPair();

const OBJECTS = [
  Buffer.from('első titkos objektum a gyűjteményben'),
  Buffer.from('második objektum, kicsivel hosszabb az elsőnél'),
  randomBytes(128),
  Buffer.from('negyedik, rövid bejegyzés'),
  randomBytes(64),
];

function buildServers(k, n, clientKey) {
  const nodeKeys = Array.from({ length: n }, () => generateKeyPair());
  const c = setupCollection(OBJECTS, { collectionId: G, k, n, uploaderKey });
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
  console.log(`\n── PIR k=${K} / n=${N} tesztek ────────────────────────────────\n`);

  // 1. Teljes visszakeresés
  await test(`teljes visszakeresés (k=${K}, n=${N})`, async () => {
    const clientKey = generateKeyPair();
    const { servers } = buildServers(K, N, clientKey);
    const target = OBJECTS[2];
    const got = await pirRetrieve(target, servers.slice(0, K), {
      collectionId: G, clientKey, uploaderPublicKey: uploaderKey.publicKey,
    });
    assert(Buffer.isBuffer(got), 'nem Buffer a visszatérési érték');
    assert(got.equals(target), `nem egyezik: kapott "${got.toString('hex').slice(0, 32)}…"`);
  });

  // 2. Minden objektum visszakérhető
  await test('minden objektum visszakérhető a gyűjteményből', async () => {
    const clientKey = generateKeyPair();
    const { servers } = buildServers(K, N, clientKey);
    for (let j = 0; j < OBJECTS.length; j++) {
      const got = await pirRetrieve(OBJECTS[j], servers.slice(0, K), {
        collectionId: G, clientKey, uploaderPublicKey: uploaderKey.publicKey,
      });
      assert(got.equals(OBJECTS[j]), `${j}. objektum nem egyezik`);
    }
  });

  // 3. Pontosan k szerver elégséges (k-1 szerverrel sikertelen)
  await test(`k-1=${K - 1} szerver NEM elegendő a rekonstrukcióhoz`, async () => {
    const clientKey = generateKeyPair();
    const { servers } = buildServers(K, N, clientKey);
    let threw = false;
    try {
      await pirRetrieve(OBJECTS[0], servers.slice(0, K - 1), {
        collectionId: G, clientKey, uploaderPublicKey: uploaderKey.publicKey,
      });
    } catch { threw = true; }
    assert(threw, `k-1 szerverrel sikerült visszakeresni — Shamir küszöb nem érvényesült`);
  });

  // 4. Jogosulatlan kliens visszautasítása
  await test('jogosulatlan kliens visszautasítása', async () => {
    const clientKey = generateKeyPair();
    const { servers } = buildServers(K, N, clientKey);
    const attacker = generateKeyPair();
    let threw = false;
    try {
      await pirRetrieve(OBJECTS[0], servers.slice(0, K), {
        collectionId: G, clientKey: attacker, uploaderPublicKey: uploaderKey.publicKey,
      });
    } catch { threw = true; }
    assert(threw, 'támadó kliens nem lett visszautasítva');
  });

  // 5. Teljesítmény — 3 egymás utáni lekérés átlaga
  await test('teljesítménymérés — 3 lekérés átlagideje', async () => {
    const clientKey = generateKeyPair();
    const { servers } = buildServers(K, N, clientKey);
    const times = [];
    for (let r = 0; r < 3; r++) {
      const t0 = Date.now();
      await pirRetrieve(OBJECTS[r % OBJECTS.length], servers.slice(0, K), {
        collectionId: G, clientKey, uploaderPublicKey: uploaderKey.publicKey,
      });
      times.push(Date.now() - t0);
    }
    const avg = Math.round(times.reduce((a, b) => a + b, 0) / times.length);
    console.log(`       lekérési idők: ${times.join(' / ')} ms  →  átlag: ${avg} ms`);
    assert(avg < 60000, 'átlagos lekérési idő meghaladja az 60s korlátot');
  });

  console.log(`\n  ${passed} átment, ${failed} sikertelen\n`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch(e => { console.error(e); process.exit(1); });
