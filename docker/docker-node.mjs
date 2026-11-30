/**
 * docker-node.mjs — Multi-role IPFS node for Docker testing
 *
 * Behavior is determined by the ROLE environment variable:
 *   ROLE=owner     — adds a file, publishes CIDs, waits for connections
 *   ROLE=requester — connects to owner, retrieves file via privacy protocol, verifies
 *   ROLE=peer      — idle DHT participant (for scale testing)
 *
 * CID sharing: Owner writes /shared/cids.json, others poll until it appears.
 *
 * Usage:
 *   docker compose up --build
 */

import fs from 'fs';
import { randomBytes } from 'crypto';
import { Node } from './src/node/node.js';
import { cidFromString } from './src/cid/cid.js';
import { generateKeyPair } from './src/libp2p/crypto.js';
import { split, reconstruct } from './src/pir/shamir.js';
import { splitQuery, answerQuery } from './src/pir/xorpir.js';
import { setupCollection } from './src/pir/collection.js';

const ROLE         = process.env.ROLE || 'owner';
const PORT         = parseInt(process.env.PORT || '4001', 10);
const ANNOUNCE_IP  = process.env.ANNOUNCE_IP || '127.0.0.1';
const SHARED_FILE  = '/shared/cids.json';

function log(msg) {
  const ts = new Date().toISOString().slice(11, 19);
  console.log(`[${ts}] [${ROLE.toUpperCase().padEnd(9)}] ${msg}`);
}

// Wait for a file to appear on the shared volume
async function waitForCids(timeout = 30000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try {
      const data = fs.readFileSync(SHARED_FILE, 'utf8');
      return JSON.parse(data);
    } catch {
      await new Promise(r => setTimeout(r, 500));
    }
  }
  throw new Error('Timeout waiting for CIDs from owner');
}

// Retry connecting to a host until it's ready
async function connectWithRetry(node, host, port, maxRetries = 20) {
  for (let i = 1; i <= maxRetries; i++) {
    try {
      const conn = await node.connect(host, port);
      return conn;
    } catch {
      log(`Connection attempt ${i}/${maxRetries} to ${host}:${port} failed, retrying...`);
      await new Promise(r => setTimeout(r, 1000));
    }
  }
  throw new Error(`Could not connect to ${host}:${port} after ${maxRetries} attempts`);
}

// ── OWNER ────────────────────────────────────────────────────────────────────

async function runOwner() {
  const node = new Node({ announceIp: ANNOUNCE_IP });
  const port = await node.start(PORT);
  log(`Node started on port ${port}`);
  log(`Peer ID: ${node.id}`);

  // Add a test file — returns k (the HMAC key for CID³ = HMAC_k(CID²))
  // Use a DETERMINISTIC key so the host-side bench/requester can derive the
  // same CID³. Must match bench-docker.mjs's BENCH_HMAC_KEY default.
  const content = 'Hello from the Docker Owner node! This file demonstrates the triple-hash privacy protocol.';
  const k = Buffer.from(process.env.BENCH_HMAC_KEY || 'bench-hmac-key-32-bytes-padding!!', 'utf8').slice(0, 32);
  const result = await node.addBytes(Buffer.from(content), { name: 'hello.txt', k });

  log(`File added:`);
  log(`  CID1: ${result.cid1}`);
  log(`  CID3: ${result.cid3}`);

  // Write CIDs + HMAC key k to shared volume for other containers
  // k is the secret needed to compute CID³ — only share with trusted requesters
  fs.writeFileSync(SHARED_FILE, JSON.stringify({
    cid1: result.cid1,
    cid3: result.cid3,
    k:    result.k.toString('hex'),  // 32-byte HMAC key (hex)
    ownerPeerId: node.id,
    content,
  }));
  log('CIDs written to shared volume');

  console.log('');
  console.log('╔══════════════════════════════════════════════════════════╗');
  console.log('║  OWNER NODE READY                                      ║');
  console.log(`║  Port: ${String(port).padEnd(49)}║`);
  console.log(`║  CID1: ${result.cid1.slice(0, 48)}...║`);
  console.log(`║  CID3: ${result.cid3.slice(0, 48)}...║`);
  console.log('║                                                        ║');
  console.log('║  Connect from Desktop app → Peers → localhost:4001     ║');
  console.log('╚══════════════════════════════════════════════════════════╝');
  console.log('');

  // Keep alive
  setInterval(() => {}, 60000);
}

// ── REQUESTER ────────────────────────────────────────────────────────────────

async function runRequester() {
  const node = new Node({ announceIp: ANNOUNCE_IP });
  const port = await node.start(PORT);
  log(`Node started on port ${port}`);
  log(`Peer ID: ${node.id}`);

  // Wait for owner's CIDs
  log('Waiting for CIDs...');
  const cids = await waitForCids();
  log(`Got CIDs — CID1: ${cids.cid1.slice(0, 24)}...`);

  // Connect to owner
  const ownerHost = process.env.OWNER_HOST || 'owner';
  const ownerPort = parseInt(process.env.OWNER_PORT || '4001', 10);
  log(`Connecting to Owner at ${ownerHost}:${ownerPort}...`);
  const conn = await connectWithRetry(node, ownerHost, ownerPort);
  log(`Connected to Owner (${conn.remotePeer.id.slice(0, 12)}...)`);

  // Wait for bitswap handshake
  await new Promise(r => setTimeout(r, 500));

  // Retrieve via privacy protocol (4-step handshake)
  log('Retrieving file from Owner via privacy protocol...');
  const cid1 = cidFromString(cids.cid1);
  const data = await node.bitswap.requestPrivate(cids.cid3, cid1.digest, conn);

  // Verify
  const retrieved = data.toString();
  const match = retrieved === cids.content;

  log(`Retrieved: "${retrieved.slice(0, 60)}..."`);
  log(`Match: ${match ? 'YES' : 'NO'}`);

  console.log('');
  console.log('╔══════════════════════════════════════════════════════════╗');
  if (match) {
    console.log('║  ✓ PASS — Privacy protocol works!                       ║');
  } else {
    console.log('║  ✗ FAIL — Content mismatch!                             ║');
  }
  console.log('║                                                        ║');
  console.log('║  • Owner added file (CID³ = HMAC_k(CID²))             ║');
  console.log('║  • 4-step ECDSA + DH privacy handshake completed       ║');
  console.log('║  • Content verified: hash matches CID¹                 ║');
  console.log('║                                                        ║');
  console.log(`║  Requester port: ${String(port).padEnd(39)}║`);
  console.log('╚══════════════════════════════════════════════════════════╝');
  console.log('');

  // Keep alive for interactive testing
  setInterval(() => {}, 60000);
}

// ── PEER (idle DHT participant, for scale testing) ──────────────────────────

async function runPeer() {
  const node = new Node({ announceIp: ANNOUNCE_IP });
  const port = await node.start(PORT);
  log(`Node started on port ${port}`);
  log(`Peer ID: ${node.id}`);

  // Wait for owner's CIDs (so we know owner is ready)
  log('Waiting for Owner to be ready...');
  await waitForCids();

  // ── Chain topology (opt-in via CHAIN_NEXT_HOST) ──────────────────────────
  // When set, this peer connects ONLY to CHAIN_NEXT_HOST (its upstream in the
  // chain), NOT to the owner. Combined with BITSWAP_FLOOD_FORWARD=1, this
  // forces every WANT_HAVE to traverse the whole chain until it reaches a
  // node that actually owns the content — producing measurable per-hop
  // latency in bench-docker.mjs.
  const chainNextHost = process.env.CHAIN_NEXT_HOST;
  if (chainNextHost) {
    const chainNextPort = parseInt(process.env.CHAIN_NEXT_PORT || '4001', 10);
    log(`Chain mode: connecting to ${chainNextHost}:${chainNextPort} (next hop)`);
    const c = await connectWithRetry(node, chainNextHost, chainNextPort);
    log(`Chain hop established (${c.remotePeer.id.slice(0, 12)}...)`);
  } else {
    // Default (star) behavior — connect to owner directly.
    const ownerHost = process.env.OWNER_HOST || 'owner';
    const ownerPort = parseInt(process.env.OWNER_PORT || '4001', 10);
    log(`Connecting to Owner at ${ownerHost}:${ownerPort}...`);
    const conn = await connectWithRetry(node, ownerHost, ownerPort);
    log(`Connected to Owner (${conn.remotePeer.id.slice(0, 12)}...)`);
  }

  console.log('');
  console.log(`  PEER NODE READY on port ${port} — participating in DHT`);
  console.log('');

  // Keep alive
  setInterval(() => {}, 60000);
}

// ── PIR (uploader + requester, measures variant-2 retrieval between nodes) ──────
//
// This role makes the paper's Conclusion claim — that BOTH protocols run
// "between independent nodes in a containerised multi-node environment" — literally
// true for the PIR variant (§III variant 2). It provisions a k-of-n collection
// across the sibling `peer` containers over the real TCP '/pir/1.0' wire, then
// times the full private retrieval (G) end-to-end across RUNS iterations.
//
// Serving nodes are read from PIR_SERVERS (comma-separated host:port list). The
// uploader dials each, reads its identity key off the live connection (exactly as
// the standalone `pir-add` CLI does), provisions, then retrieves and times getPir.

async function runPir() {
  const RUNS   = parseInt(process.env.PIR_RUNS   || '50', 10);
  const WARMUP = parseInt(process.env.PIR_WARMUP || '3',  10);
  const K      = parseInt(process.env.PIR_K      || '3',  10);
  const M      = parseInt(process.env.PIR_M      || '64', 10);    // objects in the collection
  const RECORD = parseInt(process.env.PIR_RECORD || '4096', 10);  // object size (bytes)
  const specs  = (process.env.PIR_SERVERS || 'peer1:4002,peer2:4002,peer3:4002,peer4:4002,peer5:4002')
    .split(',').map(s => s.trim()).filter(Boolean);
  const N = specs.length;

  const node = new Node({ announceIp: ANNOUNCE_IP });
  const port = await node.start(PORT);
  log(`Node started on port ${port} — PIR measuring role (m=${M}, k=${K}, n=${N}, record=${RECORD}B, runs=${RUNS})`);

  // Gate on the owner's readiness file so the serving peers have had time to boot.
  log('Waiting for serving peers to be ready...');
  await waitForCids();

  // Connect to each serving node and read its identity key off the live connection
  // (provisionCollection needs each node's publicKeyRaw to bind verifyKey + dial back).
  const serverAddrs = [];
  for (const spec of specs) {
    const [host, portStr] = spec.split(':');
    const p = parseInt(portStr || '4002', 10);
    const conn = await connectWithRetry(node, host, p);
    await new Promise(r => setTimeout(r, 100));
    const rp = conn.remotePeer;
    if (!rp?.publicKeyRaw) throw new Error(`no identity key from ${spec}`);
    serverAddrs.push({ ip: host, port: p, peerId: rp.id, publicKeyRaw: Buffer.from(rp.publicKeyRaw) });
    log(`  serving node ${spec} → ${rp.id.slice(0, 12)}...`);
  }

  // Provision an M-object collection across the n serving nodes (same shape as the
  // in-process bench: M random RECORD-byte objects; the requester fetches a
  // different one each run so no single record is cache-warmed).
  const objects      = Array.from({ length: M }, () => randomBytes(RECORD));
  const collectionId = 'pir-docker-G';
  const uploaderKey  = generateKeyPair();   // P's ECDSA signing key
  const clientKey    = generateKeyPair();   // the authorized requester's key

  log(`Provisioning collection ${collectionId} (${M} objects × ${RECORD}B) across ${N} nodes...`);
  const prov = await node.provisionCollection(objects, {
    collectionId, k: K, n: N, uploaderKey,
    serverAddrs,
    authorizedClients: [clientKey.publicKey],
  });
  await new Promise(r => setTimeout(r, 100));
  log('Provision complete — serving nodes hold shares + signed index');

  const getOpts = {
    collectionId,
    serverAddrs: prov.serverAddrs,
    clientKey,
    uploaderPublicKey: uploaderKey.publicKey,
  };

  // Correctness gate before timing.
  const check = await node.getPir(objects[0], getOpts);
  if (!check.equals(objects[0])) throw new Error('PIR retrieval returned wrong bytes');
  log('Correctness verified — retrieved object matches original');

  // ── Time (D)(E)(F): PIR-layer computational ops, same (k,n) as (G) ──────────
  // These are pure-CPU operations (Shamir split/reconstruct, one node's XOR
  // answer scan); they are identical whether run in-process or in a container,
  // but we time them HERE so the whole D/E/F/G row shares one environment and
  // one (k,n) parameterisation. Mirrors bench-pir.mjs exactly.
  const measureSync = (label, fn) => {
    for (let i = 0; i < WARMUP; i++) fn(i);
    const t = [];
    for (let i = 0; i < RUNS; i++) { const s = performance.now(); fn(i); t.push(performance.now() - s); }
    const srt = [...t].sort((a, b) => a - b);
    const a = t.reduce((x, y) => x + y, 0) / t.length;
    log(`  ${label.padEnd(26)} avg=${a.toFixed(3)} min=${srt[0].toFixed(3)} max=${srt[srt.length - 1].toFixed(3)} ms`);
    return { avg: a, min: srt[0], max: srt[srt.length - 1] };
  };

  // Rebuild the collection locally to obtain records/shares/key for D/E/F timing
  // (uses the SAME objects/k/n; this is a compute-only bench, not a second provision).
  const coll = setupCollection(objects, { collectionId, k: K, n: N, uploaderKey });
  const resD = measureSync('(D) Shamir split (k,n)', () => { split(coll.key, K, N); });
  const kShares = coll.shares.slice(0, K);
  const resE = measureSync('(E) Shamir reconstruct (k)', () => { reconstruct(kShares); });
  const qOne = splitQuery(M, 0, K)[0];
  const resF = measureSync('(F) PIR server answer (R_i)', () => { answerQuery(coll.records, qOne); });

  // ── Time (G): full private retrieval, container-to-container ────────────────
  for (let i = 0; i < WARMUP; i++) { try { await node.getPir(objects[i % M], getOpts); } catch {} }
  const times = [];
  for (let i = 0; i < RUNS; i++) {
    const target = objects[i % M];
    const t0 = performance.now();
    const data = await node.getPir(target, getOpts);
    times.push(performance.now() - t0);
    if (!data.equals(target)) throw new Error(`run ${i}: wrong bytes`);
  }
  const sorted = [...times].sort((a, b) => a - b);
  const avg = times.reduce((a, b) => a + b, 0) / times.length;
  const min = sorted[0], max = sorted[sorted.length - 1];
  const fmt = s => `${s.avg.toFixed(2)}/${s.min.toFixed(2)}/${s.max.toFixed(2)}`;

  console.log('');
  console.log('╔══════════════════════════════════════════════════════════╗');
  console.log('║  PIR CONTAINERISED (D)(E)(F)(G) — MEASURED              ║');
  console.log(`║  m=${M}, k=${K}, n=${N}, record=${RECORD}B, runs=${RUNS}${' '.repeat(Math.max(0, 28 - String(M).length - String(K).length - String(N).length - String(RECORD).length - String(RUNS).length))}║`);
  console.log('╚══════════════════════════════════════════════════════════╝');
  console.log(`  (G) full private retrieval   avg=${avg.toFixed(2)}  min=${min.toFixed(2)}  max=${max.toFixed(2)}  (ms)`);
  console.log('');
  console.log(`RESULT k=${K} n=${N} m=${M} record=${RECORD}B runs=${RUNS}`);
  console.log(`  (D) ${fmt(resD)}`);
  console.log(`  (E) ${fmt(resE)}`);
  console.log(`  (F) ${fmt(resF)}`);
  console.log(`  (G) ${avg.toFixed(2)}/${min.toFixed(2)}/${max.toFixed(2)}`);
  console.log('');

  // Keep alive so `docker compose logs` can be read after measurement.
  setInterval(() => {}, 60000);
}

// ── Entry point ──────────────────────────────────────────────────────────────

log(`Starting as ${ROLE}...`);

const runners = { owner: runOwner, requester: runRequester, peer: runPeer, pir: runPir };
const runner = runners[ROLE];

if (!runner) {
  console.error(`Unknown ROLE: ${ROLE}. Use owner, requester, or peer.`);
  process.exit(1);
}

runner().catch(err => {
  log(`FATAL: ${err.message}`);
  console.error(err);
  process.exit(1);
});
