import EventEmitter from 'bare-events'
import Hyperswarm from 'hyperswarm'
import Corestore from 'corestore'
import sodium from 'sodium-universal'
import b4a from 'b4a'

import { deriveKeypairs, encodeOwnerKey } from './src/keys.js'
import { swarmTopic } from './src/topic.js'
import { seal, open } from './src/envelope.js'
import { Storage } from './src/storage.js'
import { DecisionChannel } from './src/transport.js'
import { createOwnerRequestPath } from './src/request-path.js'
import { MAX_PENDING_PER_KEY } from './src/constants.js'

export class HypersubOwner extends EventEmitter {
  constructor({ store, swarm, seed, namespace = 'default' }) {
    super()
    this._seed = seed
    this._namespace = namespace
    this._ownsInfra = !swarm

    this._keys = deriveKeypairs(seed)
    this.ownerKey = encodeOwnerKey(this._keys.sign.pk, this._keys.box.pk)

    this._store = store || null
    this._swarm = swarm || null        // Protomux decisions only
    this._autobeeSwarm = null          // dedicated swarm for Autobee replication
    this._storage = null
    this._collector = null
    this._peers = new Map()
    this._onConn = null
    this._topic = null

    this.ready = this._open()
  }

  // ── public API ─────────────────────────────────────────────────────────────

  async list({ status } = {}) {
    await this.ready
    return this._storage.listRequests({ status })
  }

  async approve(id, { expiresAt = null } = {}) {
    await this.ready
    return this._decide(id, 'approved', { expiresAt })
  }

  async reject(id, { reason = null } = {}) {
    await this.ready
    return this._decide(id, 'rejected', { reason })
  }

  async revoke(id, { reason = null } = {}) {
    await this.ready
    const existing = await this._storage.getDecision(id)
    const revision = existing ? existing.revision + 1 : 1
    return this._decide(id, 'revoked', { reason, revision })
  }

  async close() {
    if (this._onConn) this._swarm.removeListener('connection', this._onConn)
    for (const ch of this._peers.values()) ch.close()
    this._peers.clear()
    await this._collector?.close()
    await this._storage?.close()
    await this._autobeeSwarm?.destroy()
    if (this._ownsInfra) {
      await this._swarm.destroy()
      await this._store.close()
    }
  }

  // ── internal ───────────────────────────────────────────────────────────────

  async _open() {
    if (this._ownsInfra) {
      this._store = new Corestore(`.hypersub-owner-${this._namespace}`)
      this._swarm = new Hyperswarm()
    }
    await this._store.ready()

    this._topic = swarmTopic(this.ownerKey, this._namespace)
    this._storage = new Storage(this._store.namespace('hypersub'))
    await this._storage.ready

    // dedicated swarm for Autobee replication — never shared with Protomux
    this._autobeeSwarm = new Hyperswarm()

    this._collector = await createOwnerRequestPath(
      `.hypersub-collector-${this._namespace}`,
      {
        store: this._store.namespace('hypersub-collector'),
        swarm: this._autobeeSwarm,
        pk: this._keys.box.pk,
        sk: this._keys.box.sk
      }
    )

    // Protomux decisions swarm
    this._onConn = (conn) => this._onConnection(conn)
    this._swarm.on('connection', this._onConn)
    this._swarm.join(this._topic, { server: true, client: false })

    // incoming requests from hyperlytics
    this._collector.on('message', async (msg) => {
      try {
        const ct = b4a.from(msg.envelope, 'hex')
        const fromSignPk = b4a.from(msg.fromSign, 'hex')
        const body = open(ct, this._keys.box.sk, this._keys.box.pk, fromSignPk)
        await this._handleRequest(body)
      } catch {}
    })

    await this._flushOutbox()
  }

  _onConnection(conn) {
    const key = b4a.toString(conn.remotePublicKey, 'hex')
    conn.on('error', () => {})

    const ch = new DecisionChannel(conn, this._topic, {
      onDecisionAck: (buf) => this._onDecisionAck(buf),
      onBootstrap:   (buf) => this._onBootstrap(buf, ch)
    })
    this._peers.set(key, ch)
    conn.once('close', () => { this._peers.delete(key); ch.close() })

    this._flushOutboxToPeer(ch).catch(() => {})
  }

  async _handleRequest(body) {
    if (!body || body.v !== 1 || body.type !== 'request') return
    if (body.ownerKey !== this.ownerKey) return
    if (body.namespace !== this._namespace) return

    const existing = await this._storage.getRequest(body.id)
    if (existing) return  // duplicate — ignore

    const all = await this._storage.listRequests({ status: 'pending' })
    const fromKey = body.from?.sign
    if (all.filter(r => r.from?.sign === fromKey).length >= MAX_PENDING_PER_KEY) return

    await this._storage.putRequest(body.id, { ...body, status: 'pending' })
    this.emit('request', { ...body, status: 'pending' })
  }

  async _decide(id, status, { expiresAt = null, reason = null, revision = 1 } = {}) {
    const req = await this._storage.getRequest(id)
    if (!req) throw new Error('request not found: ' + id)

    const decision = {
      v: 1, type: 'decision',
      requestId: id, ownerKey: this.ownerKey,
      to: req.from.box, status, revision,
      decidedAt: Date.now(), expiresAt, reason
    }

    await this._storage.putRequest(id, { ...req, status })
    await this._storage.putDecision(id, decision)

    const recipientBoxPk = b4a.from(req.from.box, 'hex')
    const ctHex = b4a.toString(seal(decision, this._keys.sign.sk, recipientBoxPk), 'hex')
    await this._storage.putOutbox(id, { ctHex, decision, attempts: 0 })
    await this._flushOutbox()

    return decision
  }

  async _flushOutbox() {
    const items = await this._storage.listOutbox()
    for (const { entry } of items) {
      for (const [, ch] of this._peers) {
        try { ch.sendDecision(b4a.from(entry.ctHex, 'hex')) } catch {}
      }
    }
  }

  async _flushOutboxToPeer(ch) {
    const items = await this._storage.listOutbox()
    for (const { entry } of items) {
      try { ch.sendDecision(b4a.from(entry.ctHex, 'hex')) } catch {}
    }
  }

  async _onDecisionAck(buf) {
    const items = await this._storage.listOutbox()
    for (const { id, entry } of items) {
      try {
        const req = await this._storage.getRequest(entry.decision.requestId)
        if (!req) continue
        const fromSignPk = b4a.from(req.from.sign, 'hex')
        const body = open(buf, this._keys.box.sk, this._keys.box.pk, fromSignPk)
        if (body.type === 'decision-ack' && body.id === entry.decision.requestId) {
          await this._storage.delOutbox(id)
          break
        }
      } catch {}
    }
  }

  _onBootstrap(buf, ch) {
    try {
      const plain = b4a.allocUnsafe(buf.length - sodium.crypto_box_SEALBYTES)
      if (!sodium.crypto_box_seal_open(plain, buf, this._keys.box.pk, this._keys.box.sk)) return
      const msg = JSON.parse(b4a.toString(plain))
      if (!msg.boxPk) return

      if (msg.writerId) {
        this._collector.authorize(msg.writerId).catch(() => {})
      }

      const ack = seal(
        { v: 1, type: 'bootstrap-ack', dbKey: this._collector.dbKey },
        this._keys.sign.sk,
        b4a.from(msg.boxPk, 'hex')
      )
      ch.sendBootstrapAck(ack)
    } catch {}
  }
}
