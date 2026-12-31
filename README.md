# @swargsoft/hypersub

Peer-to-peer subscription requests and approvals on the Pear / Holepunch stack. No server, no central database, no shared state to replicate.

- **Serverless** — owner and requester connect directly over Hyperswarm. No relay, no broker.
- **Encrypted end-to-end** — every request and decision is sealed with libsodium (sign-then-seal). Only the intended recipient can read it.
- **Persistent** — requests survive restarts. The owner's collector (Autobee) accumulates requests from all requesters. Decisions are stored locally and re-delivered on reconnect.
- **Embeddable** — accepts an existing `Corestore` + `Hyperswarm` so it composes cleanly into a larger Pear app alongside Autobase, HyperAuth, or anything else.
- **Namespace isolation** — each `namespace` string derives its own deterministic 32-byte Hyperswarm topic. A `pro` namespace and a `beta` namespace never see each other's peers or data.

## Install

```sh
npm install @swargsoft/hypersub
```

Requires the [Bare](https://github.com/holepunchto/bare) runtime or Node.js ≥ 18.

## How it works

```
Requester peer                          Owner peer
──────────────                          ──────────
HypersubRequester({ seed, ownerKey })   HypersubOwner({ seed })
  subscribe({ plan: 'pro' })
    ↓ bootstrap (sealed box) over Protomux
                                          ← bootstrap-ack (dbKey, signed+sealed)
    ↓ writer joins Autobee on dbKey
    ↓ request sealed + written to Autobee
                                          ← collector reads request, emits 'request'
                                          owner.approve(id)
                                          ↓ decision (sealed) over Protomux
  ← decision received, emits 'decision'
  isActive('pro') → true
```

The request path uses [hyperlytics](https://github.com/swargsoft/hyperlytics) (Autobee) — a multi-writer append-only log. The owner runs a collector; each requester gets authorized as a writer after the bootstrap handshake. Decisions travel back over a dedicated Protomux channel, encrypted directly to the requester's box key.

## Usage

### Owner

```js
import { HypersubOwner } from '@swargsoft/hypersub'

const owner = new HypersubOwner({
  seed: Buffer.from('<32-byte-seed>'),   // deterministic keypair seed
  namespace: 'pro'                       // optional, default: 'default'
})
await owner.ready

// Share this with requesters — encodes both sign + box public keys
console.log(owner.ownerKey)  // 'z32-encoded string'

// Listen for incoming subscription requests
owner.on('request', (req) => {
  console.log(req.id, req.plan, req.from.sign)
})

// List pending requests
const pending = await owner.list({ status: 'pending' })

// Approve
await owner.approve(pending[0].id)

// Reject
await owner.reject(pending[0].id, { reason: 'not eligible' })

// Revoke a previously approved subscription
await owner.revoke(id, { reason: 'payment failed' })

await owner.close()
```

### Requester

```js
import { HypersubRequester } from '@swargsoft/hypersub'

const requester = new HypersubRequester({
  seed: Buffer.from('<32-byte-seed>'),   // requester's own keypair seed
  ownerKey: '<z32-encoded-owner-key>',  // from owner.ownerKey
  namespace: 'pro'
})
await requester.ready

// Send a subscription request
const { id } = await requester.subscribe({ plan: 'pro', meta: { email: '<email>' } })

// Listen for decisions
requester.on('decision', (dec) => {
  console.log(dec.status)  // 'approved' | 'rejected' | 'revoked'
})

// Check if a plan is currently active
const active = await requester.isActive('pro')  // true / false

// Get a specific request + its decision
const req = await requester.get(id)
// { id, plan, status, decision: { status, decidedAt, expiresAt, reason } | null }

await requester.close()
```

### Embedded in a larger app

Pass your existing `Corestore` and `Hyperswarm` so hypersub shares the same connections and storage root as the rest of your app:

```js
import Corestore from 'corestore'
import Hyperswarm from 'hyperswarm'
import { HypersubOwner, HypersubRequester } from '@swargsoft/hypersub'

const store = new Corestore('./app-data')
const swarm = new Hyperswarm()

swarm.on('connection', (conn) => {
  conn.on('error', () => {})
  store.replicate(conn)
})

// Owner side
const owner = new HypersubOwner({ store, swarm, seed, namespace: 'pro' })
await owner.ready

// Requester side (different process / peer)
const requester = new HypersubRequester({ store, swarm, seed: requesterSeed, ownerKey: owner.ownerKey, namespace: 'pro' })
await requester.ready
```

> **Note**: hypersub always creates a dedicated internal `Hyperswarm` for Autobee replication, separate from the host swarm you pass in. This prevents conflicting replication streams on shared connections.

### Key derivation

```js
import { deriveKeypairs, encodeOwnerKey, decodeOwnerKey } from '@swargsoft/hypersub'

// Derive Ed25519 (sign) + X25519 (box) keypairs from a 32-byte seed
const keys = deriveKeypairs(seed)
// { sign: { pk, sk }, box: { pk, sk } }

// Encode both public keys into a single shareable string
const ownerKey = encodeOwnerKey(keys.sign.pk, keys.box.pk)  // z32 string

// Decode back
const { signPk, boxPk } = decodeOwnerKey(ownerKey)
```

### Topic derivation

```js
import { swarmTopic } from '@swargsoft/hypersub'

// Derive the 32-byte Hyperswarm topic for an owner + namespace
const topic = swarmTopic(ownerKey, 'pro')  // Buffer(32), deterministic
```

## API reference

### `new HypersubOwner(opts)`

| Option | Type | Description |
|---|---|---|
| `opts.seed` | `Buffer(32)` | Deterministic seed for Ed25519 + X25519 keypair derivation. |
| `opts.namespace` | `string` | Subscription namespace. Default: `'default'`. |
| `opts.store` | `Corestore` | Existing store. If omitted, hypersub creates and owns one. |
| `opts.swarm` | `Hyperswarm` | Existing swarm for Protomux decisions. If omitted, hypersub creates and owns one. |

#### `owner.ready`

Promise that resolves once the owner is fully open and listening.

#### `owner.ownerKey`

z32-encoded string encoding both the sign and box public keys. Share this with requesters.

#### `await owner.list([opts])`

List stored requests.

| Option | Type | Description |
|---|---|---|
| `opts.status` | `string` | Filter by status: `'pending'`, `'approved'`, `'rejected'`, `'revoked'`. Omit for all. |

#### `await owner.approve(id, [opts])`

Approve a pending request. Seals and delivers the decision to the requester.

| Option | Type | Description |
|---|---|---|
| `opts.expiresAt` | `number` | Unix ms timestamp after which the approval expires. |

#### `await owner.reject(id, [opts])`

Reject a pending request.

| Option | Type | Description |
|---|---|---|
| `opts.reason` | `string` | Human-readable rejection reason. |

#### `await owner.revoke(id, [opts])`

Revoke a previously approved subscription.

| Option | Type | Description |
|---|---|---|
| `opts.reason` | `string` | Human-readable revocation reason. |

#### `owner.on('request', fn)`

Emitted when a new subscription request arrives. `fn` receives the full request object: `{ id, plan, meta, from, status, createdAt }`.

#### `await owner.close()`

Close all peers and the collector. If the owner created its own infra, also destroys the swarm and closes the store.

---

### `new HypersubRequester(opts)`

| Option | Type | Description |
|---|---|---|
| `opts.seed` | `Buffer(32)` | Deterministic seed for the requester's keypairs. |
| `opts.ownerKey` | `string` | z32-encoded owner key from `owner.ownerKey`. |
| `opts.namespace` | `string` | Must match the owner's namespace. Default: `'default'`. |
| `opts.store` | `Corestore` | Existing store. If omitted, hypersub creates and owns one. |
| `opts.swarm` | `Hyperswarm` | Existing swarm for Protomux decisions. If omitted, hypersub creates and owns one. |

#### `requester.ready`

Promise that resolves once the requester is open and joined to the owner's topic.

#### `await requester.subscribe([opts])`

Send a subscription request to the owner. Returns `{ id }`. The request is queued locally and flushed once the writer becomes writable (after bootstrap handshake with the owner).

| Option | Type | Description |
|---|---|---|
| `opts.plan` | `string` | Plan identifier (e.g. `'pro'`, `'beta'`). |
| `opts.meta` | `object` | Any extra JSON-serialisable metadata. |

#### `await requester.get(id)`

Get a request by id. Returns `{ id, plan, status, decision }` or `null`.

`status` is computed: an approved decision past its `expiresAt` returns `'expired'`.

#### `await requester.isActive(plan)`

Returns `true` if any request for `plan` has an active (non-expired) `approved` decision.

#### `requester.on('decision', fn)`

Emitted when a decision arrives from the owner. `fn` receives `{ requestId, status, decidedAt, expiresAt, reason }`.

#### `await requester.close()`

Close all peers and the writer. If the requester created its own infra, also destroys the swarm and closes the store.

---

### `ERR` codes

```js
import { ERR } from '@swargsoft/hypersub'

ERR.NOT_READY         // operation called before ready resolved
ERR.DECRYPT_FAILED    // sealed box could not be opened
ERR.BAD_SIGNATURE     // signature verification failed
ERR.INVALID_ENVELOPE  // envelope could not be decoded
ERR.MSG_TOO_LARGE     // message exceeds 64 KB limit
ERR.DUPLICATE         // request id already exists
ERR.STALE_REVISION    // decision revision is not newer than stored
ERR.WRONG_RECIPIENT   // decision addressed to a different box key
ERR.WRONG_OWNER       // decision from an unexpected owner key
ERR.TOO_MANY_PENDING  // requester already has 5 pending requests
```

---

### Constants

```js
import { MAX_MSG_SIZE, MAX_PENDING_PER_KEY, RATE_LIMIT_PER_MIN } from '@swargsoft/hypersub/src/constants.js'

MAX_MSG_SIZE        // 65536  — max bytes per Protomux message
MAX_PENDING_PER_KEY // 5      — max pending requests per requester key
RATE_LIMIT_PER_MIN  // 10     — max decisions sent per peer per minute
```

## Security model

- **Requests** are signed by the requester's Ed25519 key and sealed to the owner's X25519 box key. Only the owner can read them.
- **Decisions** are signed by the owner's Ed25519 key and sealed to the requester's X25519 box key. Only the intended requester can read them.
- **Bootstrap** uses `crypto_box_seal` (anonymous sender) so the requester can contact the owner without revealing its identity before the handshake.
- **Autobee writer authorization** is gated behind the bootstrap handshake — a requester cannot write to the owner's collector until the owner has seen and accepted its `writerId`.
- **Replay protection** — duplicate request ids are silently dropped. Decision revisions must be strictly increasing.

## Tests

```sh
npm test
```

Requires the `bare` runtime. Runs 25 tests (42 assertions) covering key derivation, envelope seal/open, storage, transport rate limiting, full approve/reject round-trips, third-peer isolation, forged/tampered message rejection, duplicate suppression, and out-of-order revision handling.

## License

MIT © [SwargSoft](https://github.com/swargsoft)
