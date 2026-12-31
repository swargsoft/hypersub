import Hyperbee from 'hyperbee'

const SEP = '!'
const P = {
  request:  'request'  + SEP,
  decision: 'decision' + SEP,
  outbox:   'outbox'   + SEP
}

export class Storage {
  constructor(store) {
    const core = store.get({ name: 'hypersub' })
    this._db = new Hyperbee(core, { keyEncoding: 'utf-8', valueEncoding: 'json' })
    this.ready = this._db.ready()
  }

  // ── requests ───────────────────────────────────────────────────────────────

  async putRequest(id, body) {
    await this._db.put(P.request + id, body)
  }

  async getRequest(id) {
    const e = await this._db.get(P.request + id)
    return e ? e.value : null
  }

  async listRequests({ status } = {}) {
    const results = []
    for await (const e of this._db.createReadStream({ gte: P.request, lt: P.request + '\xff' })) {
      if (!status || e.value.status === status) results.push(e.value)
    }
    return results
  }

  // ── decisions ──────────────────────────────────────────────────────────────

  async putDecision(id, body) {
    const existing = await this._db.get(P.decision + id)
    if (existing && existing.value.revision >= body.revision) return false
    await this._db.put(P.decision + id, body)
    return true
  }

  async getDecision(id) {
    const e = await this._db.get(P.decision + id)
    return e ? e.value : null
  }

  // ── outbox ─────────────────────────────────────────────────────────────────

  async putOutbox(id, entry) {
    await this._db.put(P.outbox + id, entry)
  }

  async getOutbox(id) {
    const e = await this._db.get(P.outbox + id)
    return e ? e.value : null
  }

  async delOutbox(id) {
    await this._db.del(P.outbox + id)
  }

  async listOutbox() {
    const results = []
    for await (const e of this._db.createReadStream({ gte: P.outbox, lt: P.outbox + '\xff' })) {
      results.push({ id: e.key.slice(P.outbox.length), entry: e.value })
    }
    return results
  }

  async close() {
    await this._db.close()
  }
}
