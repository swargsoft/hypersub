import EventEmitter from 'bare-events'
import Hyperswarm from 'hyperswarm'
import Corestore from 'corestore'
import sodium from 'sodium-universal'
import b4a from 'b4a'

import { deriveKeypairs, decodeOwnerKey } from './src/keys.js'
import { swarmTopic } from './src/topic.js'
import { seal, open } from './src/envelope.js'
import { Storage } from './src/storage.js'
import { DecisionChannel } from './src/transport.js'
import { createRequesterRequestPath } from './src/request-path.js'

export class HypersubRequester extends EventEmitter {
  constructor({ store, swarm, seed, ownerKey, namespace = 'default' }) {
    super()
    this._seed = seed
    this._ownerKey = ownerKey
    this._namespace = namespace
    this._ownsInfra = !swarm

    this._keys = deriveKeypairs(seed)
    this._ownerPks = decodeOwnerKey(ownerKey)

    this._store = store || null
    this._swarm = swarm || null        // Protomux decisions only
    this._autobeeSwarm = null          // dedicated swarm for Autobee replication
    this._storage = null
    this._writer = null
    this._writerId = null
    this._peers = new Map()
    this._onConn = null
    this._dbKey = null
    this._topic = null

    this.ready = this._open()
  }

  // ── public API ─────────────────────────────────────────────────────────────

  async subscribe({ plan, meta = null } = {}) {
    await this.ready
    const idBuf = b4a.allocUnsafe(16)
    sodium.randombytes_buf(idBuf)
    const id = b4a.toString(idBuf, 'hex')

    const body = {
      v: 1, type: 'request', id,
      ownerKey: this._ownerKey,
      namespace: this._namespace,
      from: {
        sign: b4a.toString(this._keys.sign.pk, 'hex'),
        box:  b4a.toString(this._keys.box.pk, 'hex')
      },
      plan, meta, createdAt: Date.now()
    }

    await this._storage.putRequest(id, { ...body, status: 'queued' })
    await this._storage.putOutbox(id, {
      body,
      ownerBoxPk: b4a.toString(this._ownerPks.boxPk, 'hex'),
      attempts: 0
    })

    await this._flushOutbox()
    return { id }
  }

  async get(id) {
    await this.ready
    const req = await this._storage.getRequest(id)
    if (!req) return null
    const dec = await this._storage.getDecision(id)
    const status = dec ? this._computeStatus(dec) : req.status
    return { ...req, status, decision: dec || null }
  }

  async isActive(plan) {
    await this.ready
    const all = await this._storage.listRequests()
    for (const req of all) {
      if (req.plan !== plan) continue
      const dec = await this._storage.getDecision(req.id)
      if (dec && this._computeStatus(dec) === 'approved') return true
    }
    return false
  }

  async close() {
    if (this._onConn) this._swarm.removeListener('connection', this._onConn)
    for (const ch of this._peers.values()) ch.close()
    this._peers.clear()
    await this._writer?.close()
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
      this._store = new Corestore(`.hypersub-requester-${this._namespace}`)
      this._swarm = new Hyperswarm()
    }
    await this._store.ready()

    this._topic = swarmTopic(this._ownerKey, this._namespace)
    this._storage = new Storage(this._store.namespace('hypersub'))
    await this._storage.ready

    // restore dbKey from previous session
    const meta = await this._storage.getRequest('__meta__')
    if (meta?.dbKey) {
      this._dbKey = meta.dbKey
      await this._initWriter()
    }

    this._onConn = (conn) => this._onConnection(conn)
    this._swarm.on('connection', this._onConn)
    this._swarm.join(this._topic, { server: false, client: true })
  }

  async _initWriter() {
    if (this._writer || !this._dbKey) return

    // dedicated swarm for Autobee — never shared with Protomux decisions swarm
    this._autobeeSwarm = new Hyperswarm()

    this._writer = await createRequesterRequestPath(
      `.hypersub-writer-${this._namespace}`,
      {
        store: this._store.namespace('hypersub-writer'),
        swarm: this._autobeeSwarm,
        dbKey: this._dbKey,
        pubkey: b4a.toString(this._ownerPks.boxPk, 'hex')
      }
    )

    this._writerId = this._writer.id

    // send writerId to owner via all open Protomux peers so it can authorize
    for (const [, ch] of this._peers) this._sendBootstrap(ch)

    // wait for owner to call authorize → db.writable flips
    await this._writer.waitWritable()
    await this._flushOutbox()
  }

  _onConnection(conn) {
    const key = b4a.toString(conn.remotePublicKey, 'hex')
    conn.on('error', () => {})

    const ch = new DecisionChannel(conn, this._topic, {
      onDecision:     (buf) => this._onDecision(buf, ch),
      onBootstrapAck: (buf) => this._onBootstrapAck(buf)
    })
    this._peers.set(key, ch)
    conn.once('close', () => { this._peers.delete(key); ch.close() })

    // request dbKey if we don't have it yet
    if (!this._dbKey) this._sendBootstrap(ch)
    // if we have writerId already (restart case), send it immediately
    else if (this._writerId) this._sendBootstrap(ch)
  }

  _sendBootstrap(ch) {
    const plain = b4a.from(JSON.stringify({
      v: 1, type: 'bootstrap',
      boxPk: b4a.toString(this._keys.box.pk, 'hex'),
      writerId: this._writerId || null
    }))
    const ct = b4a.allocUnsafe(plain.length + sodium.crypto_box_SEALBYTES)
    sodium.crypto_box_seal(ct, plain, this._ownerPks.boxPk)
    ch.sendBootstrap(ct)
  }

  async _onBootstrapAck(buf) {
    if (this._dbKey) return
    try {
      const body = open(buf, this._keys.box.sk, this._keys.box.pk, this._ownerPks.signPk)
      if (body.type !== 'bootstrap-ack' || !body.dbKey) return
      this._dbKey = body.dbKey
      await this._storage.putRequest('__meta__', { dbKey: this._dbKey })
      this._initWriter().catch(() => {})
    } catch {}
  }

  async _onDecision(buf, ch) {
    try {
      const body = open(buf, this._keys.box.sk, this._keys.box.pk, this._ownerPks.signPk)
      if (body.type !== 'decision') return
      if (body.ownerKey !== this._ownerKey) return
      if (body.to !== b4a.toString(this._keys.box.pk, 'hex')) return

      const stored = await this._storage.putDecision(body.requestId, body)
      if (!stored) return

      const req = await this._storage.getRequest(body.requestId)
      if (req) await this._storage.putRequest(body.requestId, { ...req, status: body.status })

      this.emit('decision', { ...body, status: this._computeStatus(body) })

      const ack = seal(
        { v: 1, type: 'decision-ack', id: body.requestId, ts: Date.now() },
        this._keys.sign.sk,
        this._ownerPks.boxPk
      )
      ch.sendDecisionAck(ack)
    } catch {}
  }

  async _flushOutbox() {
    if (!this._writer || !this._writer.writable) return
    const items = await this._storage.listOutbox()
    for (const { id, entry } of items) {
      if (id === '__meta__') continue
      try {
        const ownerBoxPk = b4a.from(entry.ownerBoxPk, 'hex')
        await this._writer.send({
          envelope: b4a.toString(seal(entry.body, this._keys.sign.sk, ownerBoxPk), 'hex'),
          fromSign: b4a.toString(this._keys.sign.pk, 'hex')
        })
        const req = await this._storage.getRequest(id)
        if (req) await this._storage.putRequest(id, { ...req, status: 'pending' })
        await this._storage.delOutbox(id)
      } catch {}
    }
  }

  _computeStatus(decision) {
    if (decision.status === 'approved' && decision.expiresAt && decision.expiresAt < Date.now()) {
      return 'expired'
    }
    return decision.status
  }
}
