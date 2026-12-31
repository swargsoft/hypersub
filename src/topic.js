import hypercoreCrypto from 'hypercore-crypto'
import b4a from 'b4a'

const NS = b4a.from('hypersub/v1')

// topic = BLAKE2b( NS || ownerKey || namespace )
export function swarmTopic(ownerKey, namespace) {
  return hypercoreCrypto.hash([NS, b4a.from(ownerKey), b4a.from(namespace)])
}
