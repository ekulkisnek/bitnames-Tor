# bitnames-Tor

`bitnames-tor` is an optional, separate Tor sidecar for BitWindow. It starts the
Tor Expert Bundle, publishes BitWindow's local BitMessage server as a persistent
v3 onion service, and provides a local SOCKS proxy for outgoing `.onion`
connections. It also carries BitNames QUIC datagrams through framed Tor TCP
streams, so neither the public relay address nor QUIC traffic needs a direct-IP
path. BitWindow does not need to embed or supervise Tor itself.

## Install and run

Download the archive for your operating system from the project's Releases
page, unzip it, and run `bitnames-tor` (`bitnames-tor.exe` on Windows):

```text
bitnames-tor
```

The defaults are deliberately loopback-only:

| Purpose | Default |
| --- | --- |
| BitWindow BitMessage server | `127.0.0.1:37999` |
| Status API | `http://127.0.0.1:37998/status` |
| Health check | `http://127.0.0.1:37998/health` |
| Tor SOCKS proxy | `127.0.0.1:19050` |
| Tor-to-BitNames tunnel | `127.0.0.1:37997` TCP |
| Local BitNames QUIC target | `127.0.0.1:4002` UDP |
| Onion virtual port | `80` |
| BitNames onion virtual port | `6002` |

The control API requires `Authorization: Bearer <token>` on every request. The
sidecar creates the 256-bit token at `bitnames-tor/control-token` in the OS
config directory with owner-only permissions; BitWindow reads it directly.
Once Tor has created the service, `/status` returns its `.onion` hostname.
BitWindow can offer this endpoint for publication in a BitName's committed
profile. `/health` returns HTTP 200 only when the hostname is ready.
`p2p_onion` in the status response is the same hostname with port `6002`, and
`p2p_ready` confirms that both Tor and the local tunnel listener are ready.

## BitNames chain relay over Tor

Configure the BitNames node to bind QUIC only to `127.0.0.1:4002`. The sidecar's
onion service maps `<your-hostname>.onion:6002` to its loopback TCP tunnel, which
preserves UDP datagram boundaries with an unsigned two-byte network-order length
followed by at most 65,507 payload bytes. On the receiving side each TCP stream
gets its own loopback UDP socket to the BitNames QUIC endpoint.

To connect to another BitNames onion peer, ask the loopback API to create a
local UDP endpoint:

```text
POST http://127.0.0.1:37998/p2p/connect
Authorization: Bearer <control-token>
Content-Type: application/json

{"onion":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:6002"}
```

The response is `{"udp_address":"127.0.0.1:<port>"}`. Give that loopback UDP
address to the local BitNames node as its peer. The sidecar uses SOCKS5 domain
addressing so the onion name is resolved inside Tor, retains the same local UDP
port while reconnecting a failed Tor stream, and allows only one tunnel per
onion. Idle tunnels are removed after ten minutes. Sixteen outgoing and 32
incoming tunnels are allowed; oversized or malformed frames are disconnected.

For a Tor-only deployment, do not publish or bind a non-loopback BitNames QUIC
address, and block direct UDP/4002 at the host boundary. The sidecar never opens
a non-loopback listener.

Tor data and onion identity keys are kept in the operating system's config
directory under `bitnames-tor`. Back up that directory to retain the same onion
address. It is never served by the status API.

Useful options:

```text
bitnames-tor -target 127.0.0.1:37999 -status 127.0.0.1:37998 \
  -socks 127.0.0.1:19050 -p2p-listen 127.0.0.1:37997 \
  -p2p-target 127.0.0.1:4002 -config-dir /private/path
```

The wrapper first looks for `tor/tor` (or `tor/tor.exe`) beside itself, as laid
out in release archives. `-tor /path/to/tor` selects another installation; PATH
is the final fallback. Network-facing addresses are rejected: both targets and
all three listeners must use loopback addresses.

Stop it with Ctrl-C. The wrapper gives Tor five seconds to shut down before
forcing termination.

## Build and test

This project uses only Go's standard library.

```text
go test ./...
go build ./cmd/bitnames-tor
```

Release automation downloads Tor Expert Bundle 15.0.18 from the Tor Project,
checks its OpenPGP signature against Tor Browser Developers key fingerprint
`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`, and then packages it with this
wrapper. The signature must verify before an archive is produced.

## Trust boundary

The sidecar exposes no remote control API. Its authenticated loopback HTTP API has read-only
status routes and one narrowly scoped tunnel-connect operation that requires a
JSON content type and a strict v3 onion target. Tor owns the private onion keys.
BitWindow remains responsible for signed and encrypted BitMessage payloads; Tor
only supplies transport and reachability.
