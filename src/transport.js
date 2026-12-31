import Protomux from 'protomux'
import c from 'compact-encoding'
import b4a from 'b4a'
import { RATE_LIMIT_PER_MIN, MAX_MSG_SIZE } from './constants.js'

// Message indices on the channel:
//   0  decision       owner → requester  (raw Buffer, sealed envelope)
//   1  decision-ack   requester → owner  (raw Buffer, sealed envelope)
//   2  bootstrap      requester → owner  (raw Buffer, sealed envelope — asks for dbKey)
//   3  bootstrap-ack  owner → requester  (raw Buffer, sealed envelope — sends dbKey)

export class DecisionChannel {
  constructor(conn, topic, { onDecision, onDecisionAck, onBootstrap, onBootstrapAck } = {}) {
    this._closed = false
    this._msgs = null
    this._rateCount = 0
    this._rateTimer = null

    const mux = Protomux.from(conn)
    const channel = mux.createChannel({
      protocol: 'hypersub/1',
      id: topic,
      onclose: () => {
        this._closed = true
        if (this._rateTimer) clearInterval(this._rateTimer)
      }
    })
    if (!channel) return

    const raw = c.raw
    this._msgs = [
      channel.addMessage({ encoding: raw, onmessage: (buf) => this._recv(buf, onDecision) }),
      channel.addMessage({ encoding: raw, onmessage: (buf) => this._recv(buf, onDecisionAck) }),
      channel.addMessage({ encoding: raw, onmessage: (buf) => this._recv(buf, onBootstrap) }),
      channel.addMessage({ encoding: raw, onmessage: (buf) => this._recv(buf, onBootstrapAck) })
    ]

    this._channel = channel
    channel.open()

    // reset rate counter every minute
    this._rateTimer = setInterval(() => { this._rateCount = 0 }, 60_000)
  }

  sendDecision(buf)      { this._send(0, buf) }
  sendDecisionAck(buf)   { this._send(1, buf) }
  sendBootstrap(buf)     { this._send(2, buf) }
  sendBootstrapAck(buf)  { this._send(3, buf) }

  close() {
    if (this._closed) return
    this._channel?.close()
  }

  // ── internal ───────────────────────────────────────────────────────────────

  _send(idx, buf) {
    if (this._closed || !this._msgs) return
    try { this._msgs[idx].send(buf) } catch {}
  }

  _recv(buf, handler) {
    if (!handler) return
    if (buf.length > MAX_MSG_SIZE) return   // silently drop oversized
    if (++this._rateCount > RATE_LIMIT_PER_MIN) return  // rate limit
    try { handler(buf) } catch {}
  }
}
