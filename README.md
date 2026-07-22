# bitnames-Tor

`bitnames-tor` is an optional, separate Tor sidecar for BitWindow. It starts the
Tor Expert Bundle, publishes BitWindow's local BitMessage server as a persistent
v3 onion service, and provides a local SOCKS proxy for outgoing `.onion`
connections. BitWindow does not need to embed or supervise Tor itself.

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
| Onion virtual port | `80` |

Once Tor has created the service, `/status` returns its `.onion` hostname.
BitWindow can offer this endpoint for publication in a BitName's committed
profile. `/health` returns HTTP 200 only when the hostname is ready.

Tor data and onion identity keys are kept in the operating system's config
directory under `bitnames-tor`. Back up that directory to retain the same onion
address. It is never served by the status API.

Useful options:

```text
bitnames-tor -target 127.0.0.1:37999 -status 127.0.0.1:37998 \
  -socks 127.0.0.1:19050 -config-dir /private/path
```

The wrapper first looks for `tor/tor` (or `tor/tor.exe`) beside itself, as laid
out in release archives. `-tor /path/to/tor` selects another installation; PATH
is the final fallback. Network-facing addresses are rejected: the target,
status API, and SOCKS listener must all be loopback addresses.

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

The sidecar exposes no remote control API. Its HTTP API is read-only and local,
while Tor owns the private onion keys. BitWindow remains responsible for signed
and encrypted BitMessage payloads; Tor only supplies transport and reachability.

