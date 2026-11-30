/**
 * node.js — Full IPFS-like node
 *
 * This is the top-level class that wires every component together into
 * a single, coherent system. All previous modules are implementation details
 * hidden behind a clean public API.
 *
 * ── Component map ─────────────────────────────────────────────────────────────
 *
 *   Node
 *     ├── PeerId          (identity — ECDSA key pair)
 *     ├── BlockStore      (local block persistence + pinning)
 *     ├── BitswapEngine   (block exchange + privacy handshake)
 *     ├── DHTNode         (content + peer discovery)
 *     └── TCPTransport    (network connections)
 *
 * ── Public API ────────────────────────────────────────────────────────────────
 *
 *   await node.start(port)               — start listening
 *   await node.connect(ip, port)         — dial a peer
 *   await node.stop()                    — shut down
 *
 *   await node.add(filePath, [opts])     — add a file, returns { cid1, cid2, cid3, k }
 *   await node.addBytes(bytes, [opts])   — add raw bytes
 *   await node.addDirectory(dirPath)     — add a directory recursively
 *
 *   await node.get(cid3Str, cid1Digest)  — retrieve a private file (privacy protocol)
 *   await node.getPublic(cid1Str)        — retrieve a standard (non-private) file
 *   await node.ls(cidStr)               — list directory contents
 *   await node.stat(cidStr)             — file metadata
 *
 *   node.id                             — this node's peer ID string
 *   node.multiaddr(ip)                  — this node's multiaddr string
 *
 * ── Data flows ────────────────────────────────────────────────────────────────
 *
 *  ADD:
 *    addFile(path)
 *      → UnixFS.addFile → blocks stored in BlockStore
 *      → BitswapEngine.registerOwned(rawBytes) → builds CID¹/²/³ map, generates HMAC key k
 *      → DHT.provide(cid1) + DHT.provide(cid3)  ← CID² and k never announced
 *      → return { cid1, cid2, cid3, k }
 *
 *  GET (privacy protocol):
 *    get(cid3, cid1Digest)
 *      → BlockStore.has(cid3)? return locally
 *      → DHT.findProviders(cid3) → list of peers
 *      → TCPTransport.dial(provider.ip, provider.port) → Connection
 *      → BitswapEngine.requestPrivate(cid3, cid1Digest, K, conn)
 *          → 4-step handshake → returns raw OBJ bytes
 *      → store received blocks in BlockStore
 *      → return bytes
 *
 *  GET PUBLIC (standard Bitswap):
 *    getPublic(cid1)
 *      → BlockStore.has(cid1)? return locally
 *      → DHT.findProviders(cid1) → peers
 *      → BitswapEngine.wantBlock(cid1, conn) → bytes
 */

import fs   from 'fs';
import path from 'path';
import os   from 'os';

import { createPublicKey }                     from 'crypto';

import { PeerId }                              from '../libp2p/peer.js';
import { TCPTransport }                        from '../libp2p/transport.js';
import { BlockStore }                          from '../blockstore/blockstore.js';
import { BitswapEngine }                       from '../bitswap/bitswap.js';
import { DHTNode }                             from '../dht/dht.js';
import { addBytes as addBytesUnixFS,
         addDirectory as addDirectoryUnixFS }  from '../unixfs/importer.js';
import { cat, ls as lsUnixFS, stat as statUnixFS } from '../unixfs/exporter.js';

import { PirEngine }                           from '../pir/engine.js';
import { setupCollection, verifyIndex }        from '../pir/collection.js';
import { shareToBuffer }                       from '../pir/shamir.js';
import { pirRetrieve }                         from '../pir/protocol.js';
import { randomBytes }                         from 'crypto';

/** Fresh per-request id r_i (hex), matching pirRetrieve's own randomBytes(8).hex. */
function randomReqId() {
  return randomBytes(8).toString('hex');
}

/** True for a dotted-quad IPv4 literal (so we pick /ip4 vs /dns4). */
function isIPv4(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(String(host));
}

/** Build a dialable multiaddr for a serving node: /ip4 for IPv4, /dns4 for a hostname. */
function nodeMultiaddr(host, port) {
  return `/${isIPv4(host) ? 'ip4' : 'dns4'}/${host}/tcp/${port}`;
}

/**
 * Parse a signed node address → { ip, port }. Accepts both '/ip4/<ipv4>/tcp/<port>'
 * (numeric host) and '/dns4/<hostname>/tcp/<port>' (e.g. a container/service name),
 * since serving nodes may be reached by hostname across a containerised network.
 */
function parseNodeAddress(addr) {
  const m = String(addr).match(/^\/(?:ip4|dns4)\/([^/]+)\/tcp\/(\d+)/);
  if (!m) throw new Error(`getPir: unparseable node address ${addr}`);
  return { ip: m[1], port: parseInt(m[2], 10) };
}

export class Node {
  /**
   * @param {object} [opts]
   * @param {string}  [opts.dataDir]    — where to store blocks (default: temp dir)
   * @param {boolean} [opts.ephemeral]  — use a temp dir, clean up on stop (default: false)
   * @param {string}  [opts.host]       — bind address for the TCP server (default: '0.0.0.0')
   * @param {string}  [opts.announceIp] — externally reachable IP to announce to the DHT
   *                                      (default: '127.0.0.1' for local use; set to your LAN/public IP
   *                                       when running across machines)
   * @param {number}  [opts.listenPort] — default port passed to start() (default: 0 = OS picks)
   */
  constructor(opts = {}) {
    const { dataDir, ephemeral = false,
            host = '0.0.0.0', announceIp, listenPort = 0 } = opts;

    this._ephemeral    = ephemeral;
    this._dataDir      = dataDir || fs.mkdtempSync(path.join(os.tmpdir(), 'ipfs-node-'));
    this._host         = host;
    this._announceIp   = announceIp || '127.0.0.1';
    this._defaultPort  = listenPort;

    // ── Core components ──────────────────────────────────────────────────────
    this.peerId    = PeerId.create();
    this.store     = new BlockStore(this._dataDir);
    this.bitswap   = new BitswapEngine(this.store, this.peerId);
    this.dht       = new DHTNode(this.peerId, this._announceIp);
    this.transport = new TCPTransport(this.peerId);
    this.pir       = new PirEngine(this.peerId);

    // Track our listen address
    this._listenAddr = null;

    // CIDs this node owns — used for periodic re-announcement to the DHT
    this._ownedCids          = new Set(); // Set of { cid1: string, cid3: string }
    this._reannounceInterval = null;

    // Public blocks fetched via getPublic(), cached by CID so a repeat fetch
    // returns the exact bytes we received. wantBlock yields the full object
    // bytes (the owner stores them whole under cid1), which are NOT a UnixFS
    // DAG node — routing them back through cat() would mis-parse them. Keep a
    // separate cache so the fast path never feeds raw bytes to the exporter.
    this._publicCache        = new Map(); // cid1String → Buffer

    // Wire transport → bitswap + dht + pir on every new connection
    this.transport.on('connection', (conn) => {
      this.bitswap.addConnection(conn);
      this.dht.addConnection(conn, conn.remoteIp || '127.0.0.1', conn.remotePort || 0);
      this.pir.addConnection(conn);
    });

    // Suppress unhandled error events from sub-components
    this.bitswap.on('error', err =>
      console.error(`[bitswap] ${err.message}`)
    );
    this.dht.on('error', err =>
      console.error(`[dht] ${err.message}`)
    );
    this.pir.on('error', err =>
      console.error(`[pir] ${err.message}`)
    );
  }

  // ── Identity ──────────────────────────────────────────────────────────────

  get id() { return this.peerId.id; }

  multiaddr(ip = '127.0.0.1') {
    if (!this._listenAddr) return null;
    return `/ip4/${ip}/tcp/${this._listenAddr.port}/p2p/${this.id}`;
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────

  /**
   * start([port]) → Promise<number>  — start listening, returns bound port
   * @param {number} [port=0] — 0 = OS picks a free port
   */
  async start(port = this._defaultPort) {
    this._listenAddr = await this.transport.listen(port, this._host, this._announceIp);

    // Re-announce owned CIDs every 12 hours so provider records don't expire
    // (DHT TTL is 24 hours; re-announcing at 12h keeps records fresh)
    const REANNOUNCE_MS = 12 * 60 * 60 * 1000;
    this._reannounceInterval = setInterval(() => {
      const p = this._listenAddr?.port || 0;
      for (const { cid1, cid3 } of this._ownedCids) {
        this.dht.provide(cid1, p);
        this.dht.provide(cid3, p);
      }
    }, REANNOUNCE_MS);
    if (this._reannounceInterval.unref) this._reannounceInterval.unref();

    return this._listenAddr.port;
  }

  /**
   * connect(ip, port) → Promise<void>  — dial a peer and register with all engines
   */
  async connect(ip, port) {
    const conn = await this.transport.dial(ip, port);
    // TCPTransport also fires 'connection' on the listening side — but for the
    // dialing side we must register manually since the event doesn't fire here.
    this.bitswap.addConnection(conn);
    this.dht.addConnection(conn, ip, port);
    this.pir.addConnection(conn);
    return conn;
  }

  /**
   * stop() — shut down all connections and clean up
   */
  async stop() {
    if (this._reannounceInterval) clearInterval(this._reannounceInterval);
    this.pir.stop();
    this.transport.stop();
    this.dht.stop();
    if (this._ephemeral) {
      fs.rmSync(this._dataDir, { recursive: true, force: true });
    }
  }

  // ── Write path ────────────────────────────────────────────────────────────

  /**
   * add(filePath, [opts]) → { cid1, cid2, cid3 }
   *
   * Adds a file from disk. Stores blocks, registers ownership,
   * and announces CID¹ + CID³ to the DHT.
   *
   * @param {string}  filePath
   * @param {object}  [opts]
   * @param {boolean} [opts.preserveMeta=false] — include mtime/mode in CID
   *   Default false so identical files always produce the same CID regardless
   *   of when they were modified. Set true to preserve filesystem metadata.
   * @returns {{ cid1: string, cid2: string, cid3: string, k: Buffer }}
   */
  async add(filePath, opts = {}) {
    const { preserveMeta = false } = opts;
    const bytes = fs.readFileSync(filePath);
    return this.addBytes(bytes, {
      name: path.basename(filePath),
      preserveMeta,
      ...opts,
    });
  }

  /**
   * addBytes(bytes, [opts]) → { cid1, cid2, cid3 }
   *
   * Adds raw bytes. Returns all three CIDs.
   * cid2 is returned for the owner's private use — never pass it to anyone else.
   *
   * @param {Buffer|Uint8Array} bytes
   * @param {object}            [opts]
   * @param {string}            [opts.name]
   * @param {Buffer|string}     [opts.k]  — optional 32-byte HMAC key for CID³ = HMAC_k(CID²).
   *   Pass a deterministic key when another party must independently derive the
   *   same CID³ (e.g. the Docker bench/requester). Omit for a fresh random key.
   */
  async addBytes(bytes, opts = {}) {
    const buf  = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
    const name = opts.name || '';

    // 1. Store blocks via UnixFS importer
    addBytesUnixFS(buf, this.store, {
      name,
      mtime: opts.preserveMeta ? Date.now() : 0,
      mode:  opts.mode || 0o644,
      pin:   true,
    });

    // 2. Register ownership in Bitswap (builds CID¹/²/³ map). When opts.k is
    //    provided, CID³ = HMAC_k(CID²) is deterministic; otherwise a fresh
    //    random 32-byte key is generated.
    const { cid1, cid2, cid3, k } = this.bitswap.registerOwned(buf, opts.k);

    // 3. Announce to DHT — CID¹ (standard) and CID³ (privacy) only
    //    CID² is NEVER announced — it is the secret proof of ownership
    const port = this._listenAddr?.port || 0;
    this.dht.provide(cid1.string, port);
    this.dht.provide(cid3.string, port);

    // Remember for periodic re-announcement
    this._ownedCids.add({ cid1: cid1.string, cid3: cid3.string });

    return { cid1: cid1.string, cid2: cid2.string, cid3: cid3.string, k };
  }

  /**
   * addDirectory(dirPath) → string  — returns directory root CID
   */
  async addDirectory(dirPath) {
    return addDirectoryUnixFS(dirPath, this.store, { pin: true });
  }

  // ── Read path ─────────────────────────────────────────────────────────────

  /**
   * get(cid3String, cid1Digest) → Promise<Buffer>
   *
   * Retrieves a private file using the full 4-step privacy handshake.
   *
   * @param {string} cid3String   — CID³ of the object (public search key)
   * @param {Buffer} cid1Digest   — raw 32-byte digest of CID¹ (H(OBJ))
   * @returns {Promise<Buffer>} decrypted file bytes
   */
  async get(cid3String, cid1Digest) {
    // Fast path: this node owns the object — serve directly from local store
    const owned = this.bitswap._owned.get(cid3String);
    if (owned) {
      const data = this.store.get(owned.cid1.string);
      if (data) return data;
    }

    // Try connected peers directly first (they may have it in their Bitswap engine)
    for (const [, conn] of this.transport.connections) {
      try {
        const bytes = await this.bitswap.requestPrivate(cid3String, cid1Digest, conn);
        return bytes;
      } catch {
        // This peer doesn't have it — try next
      }
    }

    // Fall back to DHT discovery
    const providers = await this.dht.findProviders(cid3String, 8000);
    if (providers.length === 0) {
      throw new Error(`No providers found for ${cid3String.slice(0, 20)}...`);
    }

    for (const provider of providers) {
      if (provider.peerId === this.id) continue; // skip ourselves
      try {
        let conn = this.transport.connections.get(provider.peerId);
        if (!conn) {
          conn = await this.connect(provider.ip, provider.port);
          // Give the remote peer a moment to register its message handlers
          // for this new connection before we send the first message.
          await new Promise(r => setTimeout(r, 20));
        }
        const bytes = await this.bitswap.requestPrivate(cid3String, cid1Digest, conn);
        return bytes;
      } catch {
        // Try next provider
      }
    }

    throw new Error(`Failed to retrieve ${cid3String.slice(0, 20)}... from all providers`);
  }

  /**
   * getPublic(cid1String) → Promise<Buffer>
   *
   * Standard (non-private) block retrieval via Bitswap.
   * Uses the DHT to find providers, then fetches with standard WANT_HAVE/BLOCK.
   */
  async getPublic(cid1String) {
    // Serve a prior getPublic() fetch verbatim. We cache the fetched bytes
    // separately from the DAG store: wantBlock returns whole object bytes
    // (not a UnixFS node), so a repeat fetch must NOT go through cat().
    if (this._publicCache.has(cid1String)) {
      return this._publicCache.get(cid1String);
    }

    // Check local store first (we authored or reassembled this content)
    if (this.store.has(cid1String)) {
      return cat(cid1String, this.store);
    }

    // Try connected peers directly before the DHT lookup. A peer we are already
    // connected to may hold the block even if its provider record has not yet
    // propagated into our routing table (mirrors get()'s connected-peer path).
    for (const [, conn] of this.transport.connections) {
      try {
        const blockBytes = await this.bitswap.wantBlock(cid1String, conn);
        this._publicCache.set(cid1String, blockBytes);
        return blockBytes;
      } catch {
        // This peer doesn't have it — try next
      }
    }

    // DHT lookup
    const providers = await this.dht.findProviders(cid1String, 8000);
    if (providers.length === 0) {
      throw new Error(`No providers found for ${cid1String.slice(0, 20)}...`);
    }

    for (const provider of providers) {
      if (provider.peerId === this.id) continue;
      try {
        let conn = this.transport.connections.get(provider.peerId);
        if (!conn) {
          conn = await this.connect(provider.ip, provider.port);
          await new Promise(r => setTimeout(r, 20));
        }
        const blockBytes = await this.bitswap.wantBlock(cid1String, conn);
        // Cache the fetched bytes for a verbatim repeat fetch. Do NOT store
        // them in the DAG block store under cid1String — they are raw object
        // bytes, and cat() would try to deserialise them as a DAG node.
        this._publicCache.set(cid1String, blockBytes);
        return blockBytes;
      } catch {
        // Try next
      }
    }

    throw new Error(`Could not fetch ${cid1String.slice(0, 20)}...`);
  }

  // ── PIR retrieval variant (paper §III, multi-server XOR-PIR + Shamir) ───────

  /**
   * provisionCollection(objects, opts) → { collectionId, indexCid1, uploaderPublicKey }
   *
   * Uploader-side setup for the PIR retrieval variant (paper §III). Encrypts the
   * objects into a replicated record set D, Shamir-splits the AES key K into n
   * shares, builds and signs the index I_G (always binding packet CID + each
   * serving node's address and verification key, finding #4), then pushes each
   * server its replica + signed index + unique share + authorized-client set over
   * the authenticated '/pir/1.0' Connection and awaits an ACK. The signed index
   * is also published as a public block so a requester can fetch and verify it.
   *
   * K is never transmitted — only the per-server Shamir shares leave the uploader.
   *
   * @param {Array<Buffer>} objects — plaintext objects O_1..O_m
   * @param {object} opts
   * @param {string} opts.collectionId — G
   * @param {number} opts.k — Shamir threshold / servers queried per retrieval
   * @param {number} opts.n — total serving nodes (= serverAddrs.length)
   * @param {{privateKey,publicKey}} opts.uploaderKey — P's signing key pair
   * @param {Array<{ip,port,peerId,publicKeyRaw}>} opts.serverAddrs — n serving nodes
   *        in index order (serverAddrs[i-1] → N_i). publicKeyRaw = DER SPKI bytes of
   *        each node's identity key (its PeerId.publicKeyRaw).
   * @param {Array<KeyObject>} [opts.authorizedClients] — client verification keys
   *        permitted to retrieve from this collection (default: just uploaderKey).
   * @returns {Promise<{collectionId, indexCid1, uploaderPublicKey}>}
   */
  async provisionCollection(objects, opts) {
    const { collectionId, k, n, uploaderKey, serverAddrs } = opts;
    if (!Array.isArray(serverAddrs) || serverAddrs.length !== n) {
      throw new Error('provisionCollection: serverAddrs must have length n');
    }

    // Build the signed index with node keys/addresses always bound (#4). The
    // address is the SIGNED, dialable listen addr so a requester never relies on
    // an inbound-derived port (which can be 0). verifyKey = the node identity key
    // used as its PirServer nodeKey, so nodeVerifyKey binds in pirRetrieve.
    const nodes = serverAddrs.map(s => ({
      address: nodeMultiaddr(s.ip, s.port),
      publicKey: createPublicKey({ key: Buffer.from(s.publicKeyRaw), type: 'spki', format: 'der' }),
    }));
    const col = setupCollection(objects, { collectionId, k, n, uploaderKey, nodes });

    // Authorized clients: clientId (SPKI-DER base64) list. Default to the uploader
    // so a round-trip test works without extra setup.
    const clientKeys = opts.authorizedClients && opts.authorizedClients.length
      ? opts.authorizedClients
      : [uploaderKey.publicKey];
    const authorizedClients = clientKeys.map(pk =>
      pk.export({ type: 'spki', format: 'der' }).toString('base64'));

    const uploaderPublicKey = uploaderKey.publicKey
      .export({ type: 'spki', format: 'der' }).toString('base64');
    const recordsB64 = col.records.map(r => r.toString('base64'));

    // Push a provision to each serving node over its own Connection, in parallel.
    await Promise.all(serverAddrs.map(async (s, idx) => {
      const i = idx + 1;                                   // 1-based server index
      let conn = this.transport.connections.get(s.peerId);
      if (!conn) {
        conn = await this.connect(s.ip, s.port);
        await new Promise(r => setTimeout(r, 20));          // let handlers register
      }
      const r = randomReqId();
      await this.pir.provisionTo(conn, collectionId, {
        i,
        r,
        share: shareToBuffer(col.shares[i - 1]).toString('base64'),
        records: recordsB64,
        index: col.index,
        uploaderPublicKey,
        authorizedClients,
      });
    }));

    // Publish the signed index as a public, content-addressed block (#2) so a
    // requester can also fetch it by CID and verify it — the DHT has no value
    // store. The primary retrieval path pulls the index from a serving node over
    // '/pir/1.0' (see getPir), which avoids the Bitswap debt-ratio throttle; this
    // block publication remains as a content-addressed, tamper-evident fallback.
    const { cid1 } = await this.addBytes(
      Buffer.from(JSON.stringify(col.index), 'utf8'),
      { name: `pir-index:${collectionId}` });

    return { collectionId, indexCid1: cid1, uploaderPublicKey, serverAddrs };
  }

  /**
   * getPir(target, opts) → Promise<Buffer>
   *
   * Requester-side PIR retrieval (paper §III). Fetches and verifies the signed
   * index I_G, selects k of its serving nodes (preserving each node's original
   * index so `.i` = Shamir x-coordinate and matches meta.nodes[i-1].verifyKey),
   * dials them, and runs the 3-round-trip private exchange against each over
   * '/pir/1.0', correlated by per-request id r_i. Reconstructs K from the k
   * returned shares and C_j from the k masked answers, then decrypts.
   *
   * @param {Buffer} target — the exact plaintext object the client wants (its
   *        H₃ tag drives the local index lookup; the tag never leaves the client).
   * @param {object} opts
   * @param {string} opts.collectionId — G
   * @param {Array<{ip,port,peerId}>} opts.serverAddrs — bootstrap serving nodes
   *        to pull the signed index from over '/pir/1.0' (same list provisionCollection
   *        returns); the first that yields a verifying index is used.
   * @param {{privateKey,publicKey}} opts.clientKey — client's signing key pair
   * @param {KeyObject} opts.uploaderPublicKey — P's verification key (pre-shared)
   * @returns {Promise<Buffer>} the retrieved object bytes
   */
  async getPir(target, opts) {
    const { collectionId, clientKey, uploaderPublicKey } = opts;
    const serverAddrs = opts.serverAddrs;
    if (!Array.isArray(serverAddrs) || serverAddrs.length === 0) {
      throw new Error('getPir: serverAddrs (bootstrap serving nodes) required');
    }

    // 1. Fetch + verify the signed index over the dedicated '/pir/1.0' channel
    //    (NOT the debt-throttled Bitswap block path). Dial serving nodes in order
    //    until one returns an index that verifies under the uploader's key (#2).
    let index = null;
    let lastErr = null;
    for (const s of serverAddrs) {
      try {
        let conn = this.transport.connections.get(s.peerId);
        if (!conn) {
          conn = await this.connect(s.ip, s.port);
          await new Promise(r => setTimeout(r, 20));
        }
        const fetched = await this.pir.requestIndex(conn, collectionId);
        if (!verifyIndex(fetched, uploaderPublicKey)) {
          throw new Error('getPir: index signature invalid');
        }
        index = fetched;
        break;
      } catch (e) {
        lastErr = e;
      }
    }
    if (!index) {
      throw new Error(`getPir: could not obtain a verified index: ${lastErr?.message || 'no serving node responded'}`);
    }

    const metaNodes = index.meta.nodes;
    if (!Array.isArray(metaNodes)) {
      throw new Error('getPir: signed index carries no serving nodes');
    }
    const k = index.meta.k;

    // 2. Select the first k serving nodes, PRESERVING their original indices so
    //    .i (= position+1) stays the Shamir x-coord and the verifyKey binding.
    const selected = metaNodes
      .map((entry, idx) => ({ entry, i: idx + 1 }))
      .slice(0, k);
    if (selected.length < k) throw new Error(`getPir: index has fewer than k=${k} nodes`);

    // 3. Dial each selected node and build a per-server handle bound to its own
    //    Connection. pirRetrieve reads srv.index/.i/.publicKey; the injected send
    //    routes by srv._conn so k concurrent exchanges never cross wires.
    const servers = await Promise.all(selected.map(async ({ entry, i }) => {
      const { ip, port } = parseNodeAddress(entry.address);
      const conn = await this.connect(ip, port);
      await new Promise(r => setTimeout(r, 20));
      const publicKey = createPublicKey({
        key: Buffer.from(entry.verifyKey, 'base64'), type: 'spki', format: 'der',
      });
      return { i, index, publicKey, _conn: conn };
    }));

    // Per-server send: the engine's requestSend factory keyed on each srv._conn.
    const send = (srv) => this.pir.requestSend(srv._conn, collectionId)();

    return pirRetrieve(target, servers, {
      collectionId, clientKey, uploaderPublicKey, send,
    });
  }

  /**
   * ls(cidString) → Promise<Entry[]>  — list directory contents
   */
  async ls(cidString) {
    return lsUnixFS(cidString, this.store);
  }

  /**
   * stat(cidString) → Promise<UnixFSNode>  — file metadata
   */
  async stat(cidString) {
    return statUnixFS(cidString, this.store);
  }

  // ── Stats ─────────────────────────────────────────────────────────────────

  /**
   * info() → object  — summary of this node's state
   */
  info() {
    const bs = this.store.stat();
    const dh = this.dht.stat();
    return {
      peerId:        this.id,
      listenPort:    this._listenAddr?.port || null,
      blocks:        bs.blockCount,
      storageBytes:  bs.totalBytes,
      pinnedBlocks:  bs.pinnedCount,
      dhtPeers:      dh.peers,
      dhtProviders:  dh.providers,
      connections:   this.transport.connections.size,
    };
  }
}
