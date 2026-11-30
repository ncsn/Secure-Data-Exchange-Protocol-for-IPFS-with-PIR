/**
 * engine.test.js — End-to-end networked PIR retrieval (paper §III variant 2).
 *
 * Run with:  node src/pir/engine.test.js
 *
 * Spins up real Node instances over TCP and exercises the full wire path:
 *   uploader.provisionCollection → serving nodes register PirServers over
 *   '/pir/1.0' → requester.getPir fetches + verifies the signed index, dials k
 *   nodes, runs the 3-round-trip private exchange, reconstructs K and the record.
 *
 * Tests:
 *   1.  Multi-node provision → getPir returns the exact object (k=2, n=3)
 *   2.  A second object in the same collection also round-trips
 *   3.  Unauthorized client is rejected over the wire
 *   4.  Wrong collectionId is rejected (collection-authority check, finding #5)
 *   5.  Tampered signed index is rejected by the requester (verifyIndex)
 */

import { Node }            from '../node/node.js';
import { generateKeyPair } from '../libp2p/crypto.js';

// ── Harness ───────────────────────────────────────────────────────────────────

let passed = 0;
let failed = 0;
const nodes = [];

async function makeNode() {
  const n = new Node({ ephemeral: true });
  await n.start();
  nodes.push(n);
  return n;
}

async function cleanup() {
  for (const n of nodes) await n.stop().catch(() => {});
}

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ✓  ${name}`);
    passed++;
  } catch (e) {
    console.log(`  ✗  ${name}`);
    console.log(`     ${e.message}`);
    failed++;
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'assertion failed');
}

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

/** Build { ip, port, peerId, publicKeyRaw } for a serving Node. */
function serverAddr(node) {
  return {
    ip: '127.0.0.1',
    port: node._listenAddr.port,
    peerId: node.id,
    publicKeyRaw: node.peerId.publicKeyRaw,
  };
}

// ── Tests ───────────────────────────────────────────────────────────────────

async function run() {
  console.log('\nPIR networked engine — end-to-end tests\n');

  // Shared fixture: 3 serving nodes, one uploader, one requester, k=2/n=3.
  const [s1, s2, s3] = [await makeNode(), await makeNode(), await makeNode()];
  const uploader = await makeNode();
  const requester = await makeNode();
  const servers = [s1, s2, s3];

  const uploaderKey = generateKeyPair();     // P's signing key (ECDSA P-256)
  const uploaderPub = uploaderKey.publicKey;
  const clientKey   = generateKeyPair();     // the requester's signing key

  const objA = Buffer.from('the quick brown fox jumps over the lazy dog', 'utf8');
  const objB = Buffer.from('a second private object in the same collection', 'utf8');
  const G = 'G-engine-test';

  // Provision once; authorize the requester's client key.
  const prov = await uploader.provisionCollection([objA, objB], {
    collectionId: G, k: 2, n: 3, uploaderKey,
    serverAddrs: servers.map(serverAddr),
    authorizedClients: [clientKey.publicKey],
  });
  await sleep(50);

  // The requester must be able to fetch the published signed index. Connect it to
  // the uploader (which holds the index block and provider record) so getPublic's
  // DHT lookup resolves — mirrors node.test.js's connect-then-get pattern.
  await requester.connect('127.0.0.1', uploader._listenAddr.port);
  await sleep(100);

  await test('provision returns collectionId, indexCid1, uploaderPublicKey', () => {
    assert(prov.collectionId === G, 'collectionId echoed');
    assert(typeof prov.indexCid1 === 'string' && prov.indexCid1.length > 0, 'indexCid1 present');
    assert(typeof prov.uploaderPublicKey === 'string', 'uploaderPublicKey present');
  });

  await test('getPir returns the exact object (k=2, n=3)', async () => {
    const got = await requester.getPir(objA, {
      collectionId: G, serverAddrs: prov.serverAddrs, clientKey, uploaderPublicKey: uploaderPub,
    });
    assert(Buffer.isBuffer(got), 'returns a Buffer');
    assert(got.equals(objA), `object mismatch: got "${got.toString()}"`);
  });

  await test('a second object in the same collection also round-trips', async () => {
    const got = await requester.getPir(objB, {
      collectionId: G, serverAddrs: prov.serverAddrs, clientKey, uploaderPublicKey: uploaderPub,
    });
    assert(got.equals(objB), 'second object mismatch');
  });

  await test('unauthorized client is rejected over the wire', async () => {
    const stranger = generateKeyPair();        // never added to authorizedClients
    let threw = false;
    try {
      await requester.getPir(objA, {
        collectionId: G, serverAddrs: prov.serverAddrs, clientKey: stranger, uploaderPublicKey: uploaderPub,
      });
    } catch (e) {
      threw = true;
      assert(/not authorized|failed/i.test(e.message), `unexpected error: ${e.message}`);
    }
    assert(threw, 'expected unauthorized client to be rejected');
  });

  await test('wrong collectionId is rejected (collection-authority check, #5)', async () => {
    let threw = false;
    try {
      await requester.getPir(objA, {
        collectionId: 'G-wrong', serverAddrs: prov.serverAddrs, clientKey, uploaderPublicKey: uploaderPub,
      });
    } catch (e) {
      threw = true;
    }
    assert(threw, 'expected wrong collectionId to be rejected');
  });

  await test('tampered signed index is rejected by the requester (verifyIndex)', async () => {
    // Publish a different uploader key's index under a new collection, then try to
    // verify it against the ORIGINAL uploader key → signature must fail.
    const evilKey = generateKeyPair();
    const evilProv = await uploader.provisionCollection([objA], {
      collectionId: 'G-evil', k: 2, n: 3, uploaderKey: evilKey,
      serverAddrs: servers.map(serverAddr),
      authorizedClients: [clientKey.publicKey],
    });
    await sleep(50);
    let threw = false;
    try {
      await requester.getPir(objA, {
        collectionId: 'G-evil', serverAddrs: evilProv.serverAddrs, clientKey,
        uploaderPublicKey: uploaderPub,   // wrong verification key for this index
      });
    } catch (e) {
      threw = true;
      assert(/signature invalid|failed/i.test(e.message), `unexpected error: ${e.message}`);
    }
    assert(threw, 'expected index-signature mismatch to be rejected');
  });

  await cleanup();

  console.log(`\n  ${passed} passed, ${failed} failed\n`);
  process.exit(failed === 0 ? 0 : 1);
}

run().catch(async (e) => {
  console.error(e);
  await cleanup();
  process.exit(1);
});
