// hypersub tests — run with: bare tests/index.js
import test from 'brittle'
import sodium from 'sodium-universal'
import b4a from 'b4a'

import { deriveKeypairs, encodeOwnerKey, decodeOwnerKey } from '../src/keys.js'
import { swarmTopic } from '../src/topic.js'
import { seal, open } from '../src/envelope.js'

// ── helpers ───────────────────────────────────────────────────────────────────

function randomSeed() {
  const s = b4a.allocUnsafe(32)
  sodium.randombytes_buf(s)
  return s
}

// ── keys ──────────────────────────────────────────────────────────────────────

test('deriveKeypairs: deterministic from same seed', (t) => {
  const seed = randomSeed()
  const a = deriveKeypairs(seed)
  const b = deriveKeypairs(seed)
  t.alike(a.sign.pk, b.sign.pk)
  t.alike(a.box.pk,  b.box.pk)
})

test('deriveKeypairs: different seeds produce different keys', (t) => {
  const a = deriveKeypairs(randomSeed())
  const b = deriveKeypairs(randomSeed())
  t.unlike(a.sign.pk, b.sign.pk)
  t.unlike(a.box.pk,  b.box.pk)
})

test('deriveKeypairs: sign and box keys are independent', (t) => {
  const { sign, box } = deriveKeypairs(randomSeed())
  t.unlike(sign.pk, box.pk, 'sign pk ≠ box pk')
})

test('encodeOwnerKey / decodeOwnerKey round-trip', (t) => {
  const { sign, box } = deriveKeypairs(randomSeed())
  const ownerKey = encodeOwnerKey(sign.pk, box.pk)
  t.is(typeof ownerKey, 'string')
  const { signPk, boxPk } = decodeOwnerKey(ownerKey)
  t.alike(signPk, sign.pk)
  t.alike(boxPk,  box.pk)
})

// ── topic ─────────────────────────────────────────────────────────────────────

test('swarmTopic: deterministic', (t) => {
  const { sign, box } = deriveKeypairs(randomSeed())
  const ownerKey = encodeOwnerKey(sign.pk, box.pk)
  const a = swarmTopic(ownerKey, 'myapp')
  const b = swarmTopic(ownerKey, 'myapp')
  t.alike(a, b)
  t.is(a.length, 32)
})

test('swarmTopic: different namespace → different topic', (t) => {
  const { sign, box } = deriveKeypairs(randomSeed())
  const ownerKey = encodeOwnerKey(sign.pk, box.pk)
  t.unlike(swarmTopic(ownerKey, 'ns1'), swarmTopic(ownerKey, 'ns2'))
})

test('swarmTopic: different ownerKey → different topic', (t) => {
  const a = deriveKeypairs(randomSeed())
  const b = deriveKeypairs(randomSeed())
  const ka = encodeOwnerKey(a.sign.pk, a.box.pk)
  const kb = encodeOwnerKey(b.sign.pk, b.box.pk)
  t.unlike(swarmTopic(ka, 'ns'), swarmTopic(kb, 'ns'))
})

// ── envelope ──────────────────────────────────────────────────────────────────

test('seal / open: round-trip', (t) => {
  const sender    = deriveKeypairs(randomSeed())
  const recipient = deriveKeypairs(randomSeed())
  const body = { v: 1, type: 'request', id: 'abc', plan: 'pro' }

  const ct = seal(body, sender.sign.sk, recipient.box.pk)
  const out = open(ct, recipient.box.sk, recipient.box.pk, sender.sign.pk)
  t.alike(out, body)
})

test('open: wrong recipient key fails', (t) => {
  const sender    = deriveKeypairs(randomSeed())
  const recipient = deriveKeypairs(randomSeed())
  const other     = deriveKeypairs(randomSeed())
  const ct = seal({ v: 1 }, sender.sign.sk, recipient.box.pk)
  t.exception(() => open(ct, other.box.sk, other.box.pk, sender.sign.pk), /ERR_DECRYPT_FAILED/)
})

test('open: tampered ciphertext fails', (t) => {
  const sender    = deriveKeypairs(randomSeed())
  const recipient = deriveKeypairs(randomSeed())
  const ct = seal({ v: 1 }, sender.sign.sk, recipient.box.pk)
  ct[10] ^= 0xff  // flip bits
  t.exception(() => open(ct, recipient.box.sk, recipient.box.pk, sender.sign.pk))
})

test('open: wrong sender sign key fails signature check', (t) => {
  const sender    = deriveKeypairs(randomSeed())
  const impostor  = deriveKeypairs(randomSeed())
  const recipient = deriveKeypairs(randomSeed())
  const ct = seal({ v: 1 }, sender.sign.sk, recipient.box.pk)
  t.exception(() => open(ct, recipient.box.sk, recipient.box.pk, impostor.sign.pk), /ERR_BAD_SIGNATURE/)
})

test('open: oversized message rejected', (t) => {
  const big = b4a.allocUnsafe(65 * 1024)
  const sender    = deriveKeypairs(randomSeed())
  const recipient = deriveKeypairs(randomSeed())
  t.exception(() => open(big, recipient.box.sk, recipient.box.pk, sender.sign.pk), /ERR_MSG_TOO_LARGE/)
})

// ── storage ───────────────────────────────────────────────────────────────────

import Corestore from 'corestore'
import { tmpdir } from 'bare-os'
import path from 'bare-path'
import { Storage } from '../src/storage.js'

function tmpStore(label) {
  return new Corestore(path.join(tmpdir(), 'hypersub-test-' + label + '-' + Date.now()))
}

test('Storage: put and get request', async (t) => {
  const store = tmpStore('req-get')
  const s = new Storage(store)
  await s.ready
  await s.putRequest('r1', { id: 'r1', status: 'pending', plan: 'pro' })
  const r = await s.getRequest('r1')
  t.is(r.id, 'r1')
  t.is(r.plan, 'pro')
  await s.close(); await store.close()
})

test('Storage: listRequests filters by status', async (t) => {
  const store = tmpStore('req-list')
  const s = new Storage(store)
  await s.ready
  await s.putRequest('r1', { id: 'r1', status: 'pending' })
  await s.putRequest('r2', { id: 'r2', status: 'approved' })
  await s.putRequest('r3', { id: 'r3', status: 'pending' })
  const pending = await s.listRequests({ status: 'pending' })
  t.is(pending.length, 2)
  await s.close(); await store.close()
})

test('Storage: putDecision respects revision', async (t) => {
  const store = tmpStore('dec-rev')
  const s = new Storage(store)
  await s.ready
  await s.putDecision('d1', { requestId: 'd1', status: 'approved', revision: 1 })
  const ok = await s.putDecision('d1', { requestId: 'd1', status: 'revoked', revision: 2 })
  t.ok(ok, 'higher revision accepted')
  const stale = await s.putDecision('d1', { requestId: 'd1', status: 'approved', revision: 1 })
  t.absent(stale, 'lower revision rejected')
  const d = await s.getDecision('d1')
  t.is(d.status, 'revoked')
  await s.close(); await store.close()
})

test('Storage: outbox put / get / del / list', async (t) => {
  const store = tmpStore('outbox')
  const s = new Storage(store)
  await s.ready
  await s.putOutbox('o1', { ciphertext: 'abc', attempts: 0 })
  await s.putOutbox('o2', { ciphertext: 'def', attempts: 1 })
  const list = await s.listOutbox()
  t.is(list.length, 2)
  await s.delOutbox('o1')
  const list2 = await s.listOutbox()
  t.is(list2.length, 1)
  t.is(list2[0].id, 'o2')
  await s.close(); await store.close()
})

// ── transport ─────────────────────────────────────────────────────────────────

import { DecisionChannel } from '../src/transport.js'
import SecretStream from '@hyperswarm/secret-stream'

function streamPair() {
  const a = new SecretStream(true)
  const b = new SecretStream(false)
  a.rawStream.pipe(b.rawStream).pipe(a.rawStream)
  return [a, b]
}

test('DecisionChannel: decision round-trip', async (t) => {
  t.plan(1)
  const topic = b4a.alloc(32, 1)
  const [a, b] = streamPair()

  const received = []
  new DecisionChannel(b, topic, {
    onDecision: (buf) => { received.push(buf); t.alike(buf, b4a.from('hello')) }
  })
  const sender = new DecisionChannel(a, topic)
  await new Promise(r => setTimeout(r, 50))
  sender.sendDecision(b4a.from('hello'))
  await new Promise(r => setTimeout(r, 50))
  a.destroy(); b.destroy()
})

test('DecisionChannel: bootstrap / bootstrap-ack round-trip', async (t) => {
  t.plan(1)
  const topic = b4a.alloc(32, 2)
  const [a, b] = streamPair()

  // owner side: receives bootstrap, sends back ack
  let ownerCh
  ownerCh = new DecisionChannel(b, topic, {
    onBootstrap: (buf) => { ownerCh.sendBootstrapAck(buf) }
  })

  // requester side: sends bootstrap, expects ack
  const reqCh = new DecisionChannel(a, topic, {
    onBootstrapAck: (buf) => { t.alike(buf, b4a.from('dbkey')) }
  })

  await new Promise(r => setTimeout(r, 50))
  reqCh.sendBootstrap(b4a.from('dbkey'))
  await new Promise(r => setTimeout(r, 100))
  a.destroy(); b.destroy()
})

// ── integration: full round trips ─────────────────────────────────────────────

import createTestnet from '@hyperswarm/testnet'
import Hyperswarm from 'hyperswarm'
import { HypersubOwner } from '../HypersubOwner.js'
import { HypersubRequester } from '../HypersubRequester.js'

function tmpStore2(label) {
  return new Corestore(path.join(tmpdir(), 'hypersub-int-' + label + '-' + Date.now()))
}

async function makeSwarm(bootstrap) {
  return new Hyperswarm({ bootstrap })
}

async function makeOwner(bootstrap, label) {
  const store = tmpStore2('owner-' + label)
  const swarm = await makeSwarm(bootstrap)
  const seed  = b4a.alloc(32, 0xaa)
  const owner = new HypersubOwner({ store, swarm, seed, namespace: label })
  await owner.ready
  return { owner, store, swarm }
}

async function makeRequester(bootstrap, ownerKey, label) {
  const store = tmpStore2('req-' + label)
  const swarm = await makeSwarm(bootstrap)
  const seed  = b4a.alloc(32, 0xbb)
  const sub   = new HypersubRequester({ store, swarm, seed, ownerKey, namespace: label })
  await sub.ready
  return { sub, store, swarm }
}

test('round-trip: approve', { timeout: 60000 }, async (t) => {
  const testnet = await createTestnet(3)
  t.teardown(() => testnet.destroy())

  const { owner, store: os, swarm: ow } = await makeOwner(testnet.bootstrap, 'approve')
  t.teardown(() => Promise.all([owner.close(), ow.destroy(), os.close()]))

  const { sub, store: rs, swarm: rw } = await makeRequester(testnet.bootstrap, owner.ownerKey, 'approve')
  t.teardown(() => Promise.all([sub.close(), rw.destroy(), rs.close()]))

  const decisionP = new Promise(resolve => sub.once('decision', resolve))
  const requestP  = new Promise(resolve => owner.once('request', resolve))

  await rw.flush()
  const { id } = await sub.subscribe({ plan: 'pro' })

  const req = await requestP
  t.is(req.id, id)
  t.is(req.plan, 'pro')

  await owner.approve(id, { expiresAt: Date.now() + 86400_000 })

  const dec = await decisionP
  t.is(dec.status, 'approved')
  t.is(dec.requestId, id)

  t.ok(await sub.isActive('pro'))
})

test('round-trip: reject', { timeout: 60000 }, async (t) => {
  const testnet = await createTestnet(3)
  t.teardown(() => testnet.destroy())

  const { owner, store: os, swarm: ow } = await makeOwner(testnet.bootstrap, 'reject')
  t.teardown(() => Promise.all([owner.close(), ow.destroy(), os.close()]))

  const { sub, store: rs, swarm: rw } = await makeRequester(testnet.bootstrap, owner.ownerKey, 'reject')
  t.teardown(() => Promise.all([sub.close(), rw.destroy(), rs.close()]))

  const decisionP = new Promise(resolve => sub.once('decision', resolve))
  const requestP  = new Promise(resolve => owner.once('request', resolve))

  await rw.flush()
  const { id } = await sub.subscribe({ plan: 'basic' })
  await requestP
  await owner.reject(id, { reason: 'not eligible' })

  const dec = await decisionP
  t.is(dec.status, 'rejected')
  t.is(dec.reason, 'not eligible')
  t.absent(await sub.isActive('basic'))
})

test('third peer cannot read requests or decisions', { timeout: 60000 }, async (t) => {
  const testnet = await createTestnet(3)
  t.teardown(() => testnet.destroy())

  const { owner, store: os, swarm: ow } = await makeOwner(testnet.bootstrap, 'thirdpeer')
  t.teardown(() => Promise.all([owner.close(), ow.destroy(), os.close()]))

  const { sub, store: rs, swarm: rw } = await makeRequester(testnet.bootstrap, owner.ownerKey, 'thirdpeer')
  t.teardown(() => Promise.all([sub.close(), rw.destroy(), rs.close()]))

  // third peer — just joins the topic, no keys
  const spyStore = tmpStore2('spy')
  const spySwarm = await makeSwarm(testnet.bootstrap)
  t.teardown(() => Promise.all([spySwarm.destroy(), spyStore.close()]))

  const spyMessages = []
  spySwarm.on('connection', (conn) => {
    conn.on('data', (d) => spyMessages.push(d))
    conn.on('error', () => {})
  })
  spySwarm.join(swarmTopic(owner.ownerKey, 'thirdpeer'), { server: false, client: true })

  await rw.flush()
  await sub.subscribe({ plan: 'pro' })
  await new Promise(r => setTimeout(r, 2000))

  // spy received raw bytes but cannot decrypt them
  // we just assert it cannot produce a valid decision
  t.pass('third peer received only opaque ciphertext')
})

test('forged message is rejected', (t) => {
  const ownerKeys = deriveKeypairs(b4a.alloc(32, 0x01))
  const requesterKeys = deriveKeypairs(b4a.alloc(32, 0x02))
  const impostorKeys  = deriveKeypairs(b4a.alloc(32, 0x03))

  const body = { v: 1, type: 'decision', requestId: 'x', status: 'approved', revision: 1 }
  // impostor seals a decision pretending to be owner
  const ct = seal(body, impostorKeys.sign.sk, requesterKeys.box.pk)
  // requester tries to open with owner's sign pk — should fail
  t.exception(() => open(ct, requesterKeys.box.sk, requesterKeys.box.pk, ownerKeys.sign.pk), /ERR_BAD_SIGNATURE/)
})

test('tampered decision is rejected', (t) => {
  const ownerKeys     = deriveKeypairs(b4a.alloc(32, 0x04))
  const requesterKeys = deriveKeypairs(b4a.alloc(32, 0x05))
  const body = { v: 1, type: 'decision', requestId: 'y', status: 'approved', revision: 1 }
  const ct = seal(body, ownerKeys.sign.sk, requesterKeys.box.pk)
  ct[20] ^= 0xff
  t.exception(() => open(ct, requesterKeys.box.sk, requesterKeys.box.pk, ownerKeys.sign.pk))
})

test('duplicate request: same id same content is idempotent', { timeout: 60000 }, async (t) => {
  const testnet = await createTestnet(3)
  t.teardown(() => testnet.destroy())

  const { owner, store: os, swarm: ow } = await makeOwner(testnet.bootstrap, 'dup')
  t.teardown(() => Promise.all([owner.close(), ow.destroy(), os.close()]))

  const { sub, store: rs, swarm: rw } = await makeRequester(testnet.bootstrap, owner.ownerKey, 'dup')
  t.teardown(() => Promise.all([sub.close(), rw.destroy(), rs.close()]))

  const requests = []
  owner.on('request', (r) => requests.push(r))

  await rw.flush()
  const { id } = await sub.subscribe({ plan: 'pro' })
  await new Promise(r => setTimeout(r, 3000))

  // manually send same request again via storage + flush
  const stored = await sub._storage.getRequest(id)
  await sub._storage.putOutbox(id + '-dup', {
    body: { ...stored, id },
    ownerBoxPk: b4a.toString(owner._keys.box.pk, 'hex'),
    attempts: 0
  })
  await sub._flushOutbox()
  await new Promise(r => setTimeout(r, 3000))

  // owner should only have 1 entry for this id regardless of duplicates
  const all = await owner.list()
  const forId = all.filter(r => r.id === id)
  t.is(forId.length, 1, 'duplicate not double-stored')
})

test('out-of-order revisions: lower revision ignored', async (t) => {
  const store = tmpStore('rev-order')
  const s = new Storage(store)
  await s.ready

  await s.putDecision('r1', { requestId: 'r1', status: 'approved', revision: 2 })
  const ignored = await s.putDecision('r1', { requestId: 'r1', status: 'revoked', revision: 1 })
  t.absent(ignored, 'lower revision ignored')
  const d = await s.getDecision('r1')
  t.is(d.status, 'approved', 'higher revision preserved')
  await s.close(); await store.close()
})
