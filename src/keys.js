import sodium from 'sodium-universal'
import b4a from 'b4a'
import z32 from 'z32'

const LABEL_SIGN = b4a.from('hypersub/sign/v1')
const LABEL_BOX  = b4a.from('hypersub/box/v1')

// Derive Ed25519 + X25519 keypairs from a 32-byte seed.
export function deriveKeypairs(seed) {
  const signSeed = b4a.allocUnsafe(sodium.crypto_generichash_BYTES)
  const boxSeed  = b4a.allocUnsafe(sodium.crypto_generichash_BYTES)

  sodium.crypto_generichash(signSeed, LABEL_SIGN, seed)
  sodium.crypto_generichash(boxSeed,  LABEL_BOX,  seed)

  const signPk = b4a.allocUnsafe(sodium.crypto_sign_PUBLICKEYBYTES)
  const signSk = b4a.allocUnsafe(sodium.crypto_sign_SECRETKEYBYTES)
  sodium.crypto_sign_seed_keypair(signPk, signSk, signSeed)

  const boxPk = b4a.allocUnsafe(sodium.crypto_box_PUBLICKEYBYTES)
  const boxSk = b4a.allocUnsafe(sodium.crypto_box_SECRETKEYBYTES)
  sodium.crypto_box_seed_keypair(boxPk, boxSk, boxSeed)

  return { sign: { pk: signPk, sk: signSk }, box: { pk: boxPk, sk: boxSk } }
}

// ownerKey = z32( signPk(32) || boxPk(32) )
export function encodeOwnerKey(signPk, boxPk) {
  const buf = b4a.allocUnsafe(signPk.length + boxPk.length)
  signPk.copy(buf, 0)
  boxPk.copy(buf, signPk.length)
  return z32.encode(buf)
}

export function decodeOwnerKey(ownerKey) {
  const buf = z32.decode(ownerKey)
  return {
    signPk: buf.slice(0, sodium.crypto_sign_PUBLICKEYBYTES),
    boxPk:  buf.slice(sodium.crypto_sign_PUBLICKEYBYTES)
  }
}
