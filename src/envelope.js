import sodium from 'sodium-universal'
import b4a from 'b4a'

const MAX_SIZE = 64 * 1024  // 64 KB

// Sign body with sender's Ed25519 sk, then seal to recipient's X25519 pk.
// Returns a Buffer (ciphertext).
export function seal(body, senderSignSk, recipientBoxPk) {
  const canonical = b4a.from(JSON.stringify(body))
  const sig = b4a.allocUnsafe(sodium.crypto_sign_BYTES)
  sodium.crypto_sign_detached(sig, canonical, senderSignSk)

  const plain = b4a.from(JSON.stringify({ body, sig: b4a.toString(sig, 'hex') }))
  const ciphertext = b4a.allocUnsafe(plain.length + sodium.crypto_box_SEALBYTES)
  sodium.crypto_box_seal(ciphertext, plain, recipientBoxPk)
  return ciphertext
}

// Open sealed box, verify Ed25519 signature against expectedSenderSignPk.
// Returns the body object, or throws a descriptive Error.
export function open(ciphertext, recipientBoxSk, recipientBoxPk, expectedSenderSignPk) {
  if (ciphertext.length > MAX_SIZE) throw new Error('ERR_MSG_TOO_LARGE')

  const plain = b4a.allocUnsafe(ciphertext.length - sodium.crypto_box_SEALBYTES)
  if (!sodium.crypto_box_seal_open(plain, ciphertext, recipientBoxPk, recipientBoxSk)) {
    throw new Error('ERR_DECRYPT_FAILED')
  }

  let parsed
  try { parsed = JSON.parse(b4a.toString(plain)) } catch { throw new Error('ERR_INVALID_JSON') }

  const { body, sig } = parsed
  if (!body || !sig) throw new Error('ERR_INVALID_ENVELOPE')

  const canonical = b4a.from(JSON.stringify(body))
  const sigBuf = b4a.from(sig, 'hex')
  if (!sodium.crypto_sign_verify_detached(sigBuf, canonical, expectedSenderSignPk)) {
    throw new Error('ERR_BAD_SIGNATURE')
  }

  return body
}
