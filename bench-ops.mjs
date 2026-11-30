/**
 * bench-ops.mjs — Protocol execution times for the three core operations,
 * measured against a running Docker stack (any node count).
 *
 *   (A) TCP handshake                   — requester.connect(owner) + peer-id exchange
 *   (B) File add + Triple Hash publish  — requester.addBytes() (CID1/2/3 + DHT provide)
 *   (C) Enhanced Triple Hash retrieval  — 4-step privacy handshake (requester.get)
 *
 * The node count is set by WHICH Docker stack is up (3-node base vs. 13-node star);
 * this harness does not change it. Run it once per stack and label the column.
 *
 * Usage:
 *   BENCH_NODES=3  node bench-ops.mjs --runs 50
 *   BENCH_NODES=13 node bench-ops.mjs --runs 50
 */

import { Node } from './src/node/node.js';
import { cidFromString, CID } from './src/cid/cid.js';
import { hash } from './src/cid/crypto.js';
import { createHmac, randomBytes } from 'crypto';

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : dflt; };
const RUNS   = parseInt(opt('--runs', '50'), 10);
const WARMUP = 3;
const NODES  = process.env.BENCH_NODES || '?';
const OWNER_HOST = process.env.BENCH_OWNER_HOST || 'localhost';
const OWNER_PORT = parseInt(process.env.BENCH_OWNER_PORT || '4001', 10);

// Owner's fixed content + key (matches docker-node.mjs runOwner()).
const OWNER_CID1 = 'bafkreig6cli4w2mkrmhnbcu7bdgeblsbeldl3ztzx7ytfttpnocrgicdme';
const benchKey = Buffer.from(process.env.BENCH_HMAC_KEY || 'bench-hmac-key-32-bytes-padding!!', 'utf8').slice(0, 32);

function stats(times) {
  const sorted = [...times].sort((a, b) => a - b);
  const avg = times.reduce((a, b) => a + b, 0) / times.length;
  return { avg, min: sorted[0], max: sorted[sorted.length - 1] };
}

async function measure(label, fn) {
  const times = [];
  for (let i = 0; i < WARMUP; i++) { try { await fn(i); } catch {} }
  for (let i = 0; i < RUNS; i++) {
    const t0 = performance.now();
    await fn(i);
    times.push(performance.now() - t0);
  }
  const s = stats(times);
  console.log(`  ${label.padEnd(40)} avg=${s.avg.toFixed(2)}  min=${s.min.toFixed(2)}  max=${s.max.toFixed(2)}  (ms)`);
  return s;
}

async function main() {
  console.log('');
  console.log(`=== Protocol execution times — ${NODES}-node stack, ${RUNS} runs (${WARMUP} warmup) ===`);
  console.log(`    Owner: ${OWNER_HOST}:${OWNER_PORT}`);
  console.log('');

  // Derive the owner's CID3 (public search key) from its fixed CID1.
  const ownerCid1 = cidFromString(OWNER_CID1);
  const ownerCid3digest = createHmac('sha256', benchKey).update(hash(ownerCid1.digest)).digest();
  const ownerCid3 = new CID(ownerCid3digest);
  const ownerCid1Digest = ownerCid1.digest;

  // ── (A) TCP handshake ─────────────────────────────────────────────────────
  // Fresh node each run so we measure a cold connect + peer-id exchange, then close.
  const resA = await measure('(A) TCP handshake', async () => {
    const r = new Node({ announceIp: '127.0.0.1' });
    await r.start(0);
    const conn = await r.connect(OWNER_HOST, OWNER_PORT);
    conn.close?.();
    await r.stop();
  });

  // ── (B) File add + Triple Hash publication ──────────────────────────────────
  // One persistent node; add a fresh random payload each run (triple hash + DHT publish).
  const adder = new Node({ announceIp: '127.0.0.1' });
  await adder.start(0);
  await adder.connect(OWNER_HOST, OWNER_PORT);
  await new Promise(res => setTimeout(res, 300));
  const resB = await measure('(B) File add + Triple Hash publish', async () => {
    const payload = randomBytes(256);          // distinct content → distinct CIDs each run
    await adder.addBytes(payload, { k: benchKey });
  });
  await adder.stop();

  // ── (C) Enhanced Triple Hash retrieval ──────────────────────────────────────
  // Persistent requester; 4-step privacy handshake against the owner each run.
  const requester = new Node({ announceIp: '127.0.0.1' });
  await requester.start(0);
  await requester.connect(OWNER_HOST, OWNER_PORT);
  await new Promise(res => setTimeout(res, 400));
  const resC = await measure('(C) Enhanced Triple Hash retrieval', async () => {
    await requester.get(ownerCid3.string, ownerCid1Digest);
  });
  await requester.stop();

  console.log('');
  console.log(`RESULT ${NODES} ${resA.avg.toFixed(2)}/${resA.min.toFixed(2)}/${resA.max.toFixed(2)} ${resB.avg.toFixed(2)}/${resB.min.toFixed(2)}/${resB.max.toFixed(2)} ${resC.avg.toFixed(2)}/${resC.min.toFixed(2)}/${resC.max.toFixed(2)}`);
  console.log('');
  process.exit(0);
}

main().catch(err => { console.error('BENCH ERROR:', err.message); process.exit(1); });
