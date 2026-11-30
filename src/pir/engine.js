/**
 * engine.js — PirEngine: the networked transport for PIR retrieval (paper §III
 * variant 2, multi-server XOR-PIR + Shamir threshold) over the '/pir/1.0' protocol.
 *
 * The cryptographic protocol lives in protocol.js (PirServer handlers + pirRetrieve).
 * This engine is the thin wire layer that mirrors BitswapEngine's connection idiom:
 * it registers a per-Connection message handler, dispatches incoming request messages
 * to the local PirServer(s), and correlates the requester's three round-trips by the
 * per-request id r_i.
 *
 * ── Roles ────────────────────────────────────────────────────────────────────
 *
 *   Server role  — holds one PirServer per collection it serves (registerServer).
 *                  Answers MAC_KEY_REQUEST / PIR_WANT_HAVE / PIR_WANT_BLOCK and the
 *                  PIR_PROVISION handshake.
 *   Requester    — drives pirRetrieve via an injected send(srv) adapter
 *                  (requestSend), correlating replies by r_i.
 *   Uploader     — provisions a collection onto each serving node (provisionTo).
 *
 * ── Wire framing ─────────────────────────────────────────────────────────────
 *
 *   Reuses Bitswap's encode(type, cid, payload)/decode. The `cid` slot carries the
 *   collectionId (routing key); the payload is JSON.stringify(body), `body` being
 *   exactly the objects protocol.js builds/returns (fields already base64/hex).
 *   Correlation key: r_i + ':' + responseType.
 */

import EventEmitter from 'events';
import { createPublicKey, randomBytes } from 'crypto';

import { MessageType, encode, decode } from '../bitswap/messages.js';
import { PirServer } from './protocol.js';
import { verifyIndex } from './collection.js';
import { shareFromBuffer } from './shamir.js';

const PIR_PROTO   = '/pir/1.0';
const MAX_PENDING = 1024;
const REQ_TIMEOUT = 15000;             // per round-trip (ms)

// request type → the response type that completes it
const RESP_OF = Object.freeze({
  [MessageType.MAC_KEY_REQUEST] : MessageType.MAC_KEY_RESPONSE,
  [MessageType.PIR_WANT_HAVE]   : MessageType.PIR_HAVE,
  [MessageType.PIR_WANT_BLOCK]  : MessageType.PIR_BLOCK,
  [MessageType.PIR_PROVISION]   : MessageType.PIR_PROVISION_ACK,
  [MessageType.PIR_INDEX_REQUEST] : MessageType.PIR_INDEX_RESPONSE,
});

const RESPONSE_TYPES = new Set([
  MessageType.MAC_KEY_RESPONSE, MessageType.PIR_HAVE,
  MessageType.PIR_BLOCK, MessageType.PIR_PROVISION_ACK,
  MessageType.PIR_INDEX_RESPONSE,
]);

export class PirEngine extends EventEmitter {
  /**
   * @param {PeerId} localPeer — this node's identity (its key doubles as the PIR
   *                             serving-node signing key when it hosts a collection).
   */
  constructor(localPeer) {
    super();
    this.localPeer = localPeer;
    this.servers   = new Map();        // collectionId → PirServer
    this._pending  = new Map();        // (r + ':' + respType) → { resolve, reject, timeout, conn }
  }

  /** Register a PirServer this node hosts for a given collection. */
  registerServer(collectionId, pirServer) {
    this.servers.set(collectionId, pirServer);
  }

  /** Attach the '/pir/1.0' handler to a Connection (both inbound and dialed). */
  addConnection(conn) {
    conn.onMessage(PIR_PROTO, (payload) => {
      this._handleMessage(decode(payload), conn).catch(err => this.emit('error', err));
    });
    conn.on('close', () => {
      for (const [key, pend] of this._pending) {
        if (pend.conn === conn) {
          clearTimeout(pend.timeout);
          pend.reject(new Error('pir: connection closed before response'));
          this._pending.delete(key);
        }
      }
    });
  }

  stop() {
    for (const [, pend] of this._pending) {
      clearTimeout(pend.timeout);
      pend.reject(new Error('pir: engine stopped'));
    }
    this._pending.clear();
    this.servers.clear();
  }

  _send(conn, type, collectionId, body) {
    conn.sendMessage(PIR_PROTO, encode(type, collectionId, Buffer.from(JSON.stringify(body), 'utf8')));
  }

  // ── Requester side ───────────────────────────────────────────────────────────

  /**
   * requestSend(conn, collectionId) → (srv) → async (reqType, body) → response
   *
   * The adapter injected into pirRetrieve. `srv` is the per-server handle (only its
   * identity matters here — the real routing is the Connection bound at getPir time).
   * Parks a pending keyed by r + ':' + responseType and resolves it when the matching
   * reply arrives in _handleMessage.
   */
  requestSend(conn, collectionId) {
    return () => (reqType, body) => this._request(conn, reqType, collectionId, body);
  }

  _request(conn, reqType, collectionId, body) {
    return new Promise((resolve, reject) => {
      if (this._pending.size >= MAX_PENDING) return reject(new Error('pir: too many pending requests'));
      const respType = RESP_OF[reqType];
      if (respType === undefined) return reject(new Error(`pir: no response type for ${reqType}`));
      const key = `${body.r}:${respType}`;
      const timeout = setTimeout(() => {
        this._pending.delete(key);
        reject(new Error(`pir: request timed out (type ${reqType})`));
      }, REQ_TIMEOUT);
      this._pending.set(key, { resolve, reject, timeout, conn });
      this._send(conn, reqType, collectionId, body);
    });
  }

  /**
   * requestIndex(conn, collectionId) → Promise<index>
   *
   * Fetch the signed index I_G for a collection from a serving node over the
   * dedicated '/pir/1.0' channel (never the debt-throttled Bitswap block path).
   * The returned object is the same signed index the uploader provisioned; the
   * caller still verifies its signature with verifyIndex before trusting it.
   */
  async requestIndex(conn, collectionId) {
    const r = randomBytes(8).toString('hex');
    const resp = await this._request(conn, MessageType.PIR_INDEX_REQUEST, collectionId, { r });
    if (!resp.index) throw new Error('pir: serving node returned no index');
    return resp.index;
  }

  // ── Uploader side ──────────────────────────────────────────────────────────────

  /**
   * provisionTo(conn, collectionId, provision) → Promise
   *
   * Push a collection's replica/index/share/authz to one serving node and await ACK.
   * `provision` = { i, share(b64), records(b64[]), index, uploaderPublicKey(b64), authorizedClients(b64[]) }.
   */
  provisionTo(conn, collectionId, provision) {
    return new Promise((resolve, reject) => {
      if (this._pending.size >= MAX_PENDING) return reject(new Error('pir: too many pending requests'));
      const key = `${provision.r}:${MessageType.PIR_PROVISION_ACK}`;
      const timeout = setTimeout(() => {
        this._pending.delete(key);
        reject(new Error('pir: provision timed out'));
      }, REQ_TIMEOUT);
      this._pending.set(key, { resolve, reject, timeout, conn });
      this._send(conn, MessageType.PIR_PROVISION, collectionId, provision);
    });
  }

  // ── Dispatch ───────────────────────────────────────────────────────────────────

  async _handleMessage({ type, cid, payload }, conn) {
    const collectionId = cid;
    const body = JSON.parse(payload.toString('utf8'));

    // Requester/uploader side: a reply to one of our outstanding requests.
    if (RESPONSE_TYPES.has(type)) {
      const pend = this._pending.get(`${body.r}:${type}`);
      if (!pend) return;                              // unknown/expired id — drop
      clearTimeout(pend.timeout);
      this._pending.delete(`${body.r}:${type}`);
      if (body.error) pend.reject(new Error(body.error));
      else pend.resolve(body);
      return;
    }

    // Server side: an incoming request. Dispatch to the local PirServer and reply the
    // paired response type. On error, reply { r, error } so the requester fails fast
    // and attributably instead of timing out.
    if (type === MessageType.PIR_PROVISION) {
      return this._handleProvision(conn, collectionId, body);
    }

    const srv = this.servers.get(collectionId);
    const respType = RESP_OF[type];
    try {
      if (!srv) throw new Error('pir: collection not served by this node');
      let resp;
      if (type === MessageType.MAC_KEY_REQUEST) resp = srv.handleMacKeyRequest(body);
      else if (type === MessageType.PIR_WANT_HAVE) resp = srv.handleWantHave(body);
      else if (type === MessageType.PIR_WANT_BLOCK) resp = srv.handleWantBlock(body);
      else if (type === MessageType.PIR_INDEX_REQUEST) resp = { r: body.r, index: srv.index };
      else throw new Error(`pir: unknown request type ${type}`);
      this._send(conn, respType, collectionId, resp);
    } catch (e) {
      this._send(conn, respType ?? MessageType.MAC_KEY_RESPONSE, collectionId, { r: body.r, error: e.message });
    }
  }

  /**
   * Server-side PIR_PROVISION handler. Rebuilds the replica/index/share, verifies the
   * signed index against the uploader's pre-shared key (SWAP POINT — operator trust),
   * constructs the PirServer (whose constructor re-checks the packet CID), registers it,
   * and ACKs. Using the node's own identity key as nodeKey means meta.nodes[i-1].verifyKey
   * (set by the uploader to this same pubkey) binds correctly in pirRetrieve.
   */
  _handleProvision(conn, collectionId, body) {
    const ackType = MessageType.PIR_PROVISION_ACK;
    try {
      const { i, share, records, index, uploaderPublicKey, authorizedClients } = body;
      const uploaderPub = createPublicKey({
        key: Buffer.from(uploaderPublicKey, 'base64'), format: 'der', type: 'spki',
      });
      if (!verifyIndex(index, uploaderPub)) throw new Error('pir: provisioned index signature invalid');

      const recBufs = records.map(b => Buffer.from(b, 'base64'));
      const authz = new Map();
      for (const cb of authorizedClients) {
        authz.set(cb, createPublicKey({ key: Buffer.from(cb, 'base64'), format: 'der', type: 'spki' }));
      }
      const { x, y } = shareFromBuffer(Buffer.from(share, 'base64'));

      const pirServer = new PirServer({
        i,
        records: recBufs,
        index,
        share: { x, y },
        nodeKey: { privateKey: this.localPeer.privateKey, publicKey: this.localPeer.publicKey },
        authorizedClients: authz,
      });
      this.registerServer(collectionId, pirServer);
      this._send(conn, ackType, collectionId, { r: body.r, ok: true });
    } catch (e) {
      this._send(conn, ackType, collectionId, { r: body.r, error: e.message });
    }
  }
}
