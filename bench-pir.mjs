/**
 * bench-pir.mjs — Performance evaluation of the PIR retrieval layer (src/pir/).
 *
 * Measures the operations introduced by the XOR-PIR + Shamir layer in isolation
 * (no network), so the numbers reflect pure computational overhead:
 *
 *   (D) Shamir split (k,n)        — secret-share the 256-bit AES key K
 *   (E) Shamir reconstruct (k)    — Lagrange f(0) from k shares
 *   (F) PIR server answer         — R_i = ⊕ q_i[t]·C_t over the whole replica
 *   (G) Full private retrieval    — U ↔ k in-process servers, end-to-end
 *
 * Usage:
 *   node bench-pir.mjs --runs 50 --m 64 --k 3 --n 5 --record 4096
 */

import { performance } from 'perf_hooks';
import { randomBytes } from 'crypto';
import { generateKeyPair } from './src/libp2p/crypto.js';
import { split, reconstruct } from './src/pir/shamir.js';
import { splitQuery, answerQuery } from './src/pir/xorpir.js';
import { setupCollection, H3 } from './src/pir/collection.js';
import { PirServer, pirRetrieve } from './src/pir/protocol.js';

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : dflt; };
const RUNS   = parseInt(opt('--runs', '50'), 10);
const WARMUP = 5;
const M      = parseInt(opt('--m', '64'), 10);          // objects in the collection
const K      = parseInt(opt('--k', '3'), 10);           // threshold / servers queried
const N      = parseInt(opt('--n', '5'), 10);           // total servers
const RECORD = parseInt(opt('--record', '4096'), 10);   // object size (bytes)

function stats(times) {
  const sorted = [...times].sort((a, b) => a - b);
  const avg = times.reduce((a, b) => a + b, 0) / times.length;
  return { avg, min: sorted[0], max: sorted[sorted.length - 1] };
}

function measureSync(label, fn) {
  for (let i = 0; i < WARMUP; i++) fn(i);
  const times = [];
  for (let i = 0; i < RUNS; i++) { const t0 = performance.now(); fn(i); times.push(performance.now() - t0); }
  const s = stats(times);
  console.log(`  ${label.padEnd(34)} avg=${s.avg.toFixed(3)}  min=${s.min.toFixed(3)}  max=${s.max.toFixed(3)}  (ms)`);
  return s;
}

async function measureAsync(label, fn) {
  for (let i = 0; i < WARMUP; i++) await fn(i);
  const times = [];
  for (let i = 0; i < RUNS; i++) { const t0 = performance.now(); await fn(i); times.push(performance.now() - t0); }
  const s = stats(times);
  console.log(`  ${label.padEnd(34)} avg=${s.avg.toFixed(3)}  min=${s.min.toFixed(3)}  max=${s.max.toFixed(3)}  (ms)`);
  return s;
}

async function main() {
  console.log('');
  console.log(`=== PIR layer evaluation — m=${M} objects, k=${K}, n=${N}, record=${RECORD}B, ${RUNS} runs ===`);
  console.log('');

  const uploaderKey = generateKeyPair();
  const G = 'bench-pir-collection';
  const objects = Array.from({ length: M }, () => randomBytes(RECORD));
  const collection = setupCollection(objects, { collectionId: G, k: K, n: N, uploaderKey });
  const K256 = collection.key;

  // (D) Shamir split
  const resD = measureSync('(D) Shamir split (k,n)', () => { split(K256, K, N); });

  // (E) Shamir reconstruct (k shares)
  const someShares = collection.shares.slice(0, K);
  const resE = measureSync('(E) Shamir reconstruct (k)', () => { reconstruct(someShares); });

  // (F) PIR server answer over the full replica (one server's R_i)
  const qOne = splitQuery(M, 0, K)[0];
  const resF = measureSync('(F) PIR server answer (R_i)', () => { answerQuery(collection.records, qOne); });

  // (G) Full private retrieval, end-to-end (U ↔ k servers)
  const clientKey = generateKeyPair();
  const clientId = clientKey.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const servers = [];
  for (let idx = 0; idx < N; idx++) {
    servers.push(new PirServer({
      i: idx + 1, records: collection.records, index: collection.index,
      share: collection.shares[idx], nodeKey: generateKeyPair(),
      authorizedClients: new Map([[clientId, clientKey.publicKey]]),
    }));
  }
  const S = servers.slice(0, K);
  const resG = await measureAsync('(G) Full private retrieval', async (i) => {
    await pirRetrieve(objects[i % M], S, {
      collectionId: G, clientKey, uploaderPublicKey: uploaderKey.publicKey,
    });
  });

  console.log('');
  const fmt = s => `${s.avg.toFixed(2)} / ${s.min.toFixed(2)} / ${s.max.toFixed(2)}`;
  console.log(`RESULT m=${M} k=${K} n=${N}`);
  console.log(`  (D) Shamir split          ${fmt(resD)} ms`);
  console.log(`  (E) Shamir reconstruct    ${fmt(resE)} ms`);
  console.log(`  (F) PIR server answer     ${fmt(resF)} ms`);
  console.log(`  (G) Full private fetch    ${fmt(resG)} ms`);
  console.log('');
  process.exit(0);
}

main().catch(e => { console.error('BENCH ERROR:', e.message); process.exit(1); });
