import { createCollector, createWriter } from '@swargsoft/hyperlytics'
import b4a from 'b4a'
import { seal, open } from './envelope.js'

// OwnerRequestPath — wraps hyperlytics Collector.
// Receives sealed request envelopes from requesters via the Autobee log.
// Emits 'request' with the verified body.
export class OwnerRequestPath {
  constructor(collector, ownerKeys) {
    this._collector = collector
    this._ownerKeys = ownerKeys  // { sign, box }
  }

  get dbKey()  { return this._collector.dbKey }
  get pubkey() { return this._collector.pubkey }

  // handler(body) called for each verified incoming request
  onRequest(handler) {
    this._collector.on('message', (msg) => {
      // msg is already JSON-parsed by hyperlytics update()
      // but we stored the sealed envelope as a hex string in the 'value' field
      // so msg here is the raw decrypted object from hyperlytics — which is
      // the sealed envelope hex we put in. Re-open with owner keys.
      try {
        const ct = b4a.from(msg.envelope, 'hex')
        const fromSignPk = b4a.from(msg.fromSign, 'hex')
        const body = open(ct, this._ownerKeys.box.sk, this._ownerKeys.box.pk, fromSignPk)
        handler(body)
      } catch {}
    })
  }

  async close() { await this._collector.close() }
}

// RequesterRequestPath — wraps hyperlytics Writer.
// Sends sealed request envelopes to the owner via the Autobee log.
export class RequesterRequestPath {
  constructor(writer, requesterKeys) {
    this._writer = writer
    this._requesterKeys = requesterKeys  // { sign, box }
  }

  get id() { return this._writer.id }

  // Send a request body sealed to the owner's box pk.
  async send(body, ownerBoxPk) {
    const ct = seal(body, this._requesterKeys.sign.sk, ownerBoxPk)
    await this._writer.send({
      envelope: b4a.toString(ct, 'hex'),
      fromSign: b4a.toString(this._requesterKeys.sign.pk, 'hex')
    })
  }

  async close() { await this._writer.close() }
}

// Factory — create owner-side request path (Collector).
// pk/sk are the owner's box keypair (seed-derived), passed to avoid keypair file.
export async function createOwnerRequestPath(storagePath, { store, swarm, pk, sk }) {
  const collector = await createCollector(storagePath, {
    store,
    swarm,
    pk,
    sk,
    autoAuthorize: true
  })
  return collector
}

// Factory — create requester-side request path (Writer).
export async function createRequesterRequestPath(storagePath, { store, swarm, dbKey, pubkey }) {
  const writer = await createWriter(storagePath, { store, swarm, dbKey, pubkey })
  return writer
}
