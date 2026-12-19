# The Mirage Connect API

What the client sends to Clouduxe and what it expects back.

All calls go to `https://api.clouduxe.com` over TLS 1.2 or newer, with certificate checks on and no redirects. Every call sends `Mirage-Connect-Schema: 1` and `User-Agent: mirage-connect/<version> (<os>)`. Every answer is read up to 64 KiB, and anything larger is refused.

## 1. Enrollment (one step, single-use token)

The panel gives a fresh token. The installer (`install/install.sh`, `install/install.ps1`) asks for it and runs `mirage-connect enroll`, which reads the token from standard input, from `MIRAGE_CONNECT_TOKEN`, or from a root-only file (`--token-file`). The token is never taken from the command line, where other users could read it.

```
POST /v1/proxy/tunnel-enroll/<token>
{ "peerKey": "<the server's public key, base64 of 32 bytes>" }
```

- `token` is the panel's token, `^[A-Za-z0-9_-]{43}$`. The client checks the shape before it sends anything.
- The private key is made on the server before the call and never leaves it. Nothing else about the server is sent.

**Answer (200):**

```json
{ "keyGen": 2, "clientToken": "<43 base64url characters>", "tunnel": { ...TunnelConfig } }
```

- `clientToken`: this server's credential for its later calls (sections 2 and 3). A new enrollment replaces it, and ending the service revokes it.
- `tunnel`: the config of section 4. It may carry `hostKey: null` while Mirage has not yet applied the new key. The client then polls section 2.

The client stores `clientToken` and the config in its state directory: `0600` on Linux, SYSTEM and Administrators only on Windows. An answer without `clientToken` ends the enrollment with *"This Mirage service does not support the Mirage Connect app yet"*.

## 2. Config refresh

```
GET /v1/proxy/tunnel-client
Authorization: Bearer <clientToken>
```

- Answers the `TunnelConfig` of section 4.
- **When the client polls:**
  - while `hostKey` is null: after 10 s, 20 s, 40 s, then every 60 s, for up to 15 minutes;
  - after that, and in steady state, every 5 minutes;
  - after 401 or 404 (the token was revoked or the service ended), once an hour.
- **On 429:** the client slows down and never treats it as an error.
  - It waits for `Retry-After` when the answer gives it in seconds, clamped to 10 s to 1 hour.
  - Otherwise it waits twice its last interval, at most 1 hour.
  - The tunnel and the reported state are unaffected.
  - A 429 on the status heartbeat (section 3) is dropped silently; the next heartbeat is a minute away.
- **What it applies:** a port change, a host key change (`keyGen`) or an endpoint change. The client re-validates the whole document first.
- **Data, never commands.** The answer is a declarative document. The client acts on no field except to render its fixed rules, so there is no remote command channel. A document that fails validation is ignored, and the tunnel keeps its last good config.

## 3. Status heartbeat

```
POST /v1/proxy/tunnel-client/status
Authorization: Bearer <clientToken>
{ "version": "0.1.0", "os": "linux", "dataPlane": "kernel", "state": "up", "handshakeAgeS": 12,
  "rxBytes": 1048576, "txBytes": 2097152, "lock": true, "keyGen": 2, "error": null }
```

- Sent every 60 s, and at once after a state change.
- **Fields:**
  - `os`: `linux` or `windows`.
  - `dataPlane`: `kernel`, `userspace` or `windows`.
  - `state`: `up`, `down`, `waiting` (no handshake yet), `key-mismatch` or `error`.
  - `error`: a short fixed code (section 5) or null. It never carries free text, paths or addresses.
- **Answer:** 204 or 200. The client reads at most 4 KiB of the body and discards it. Nothing in it is ever acted on.

## 4. `TunnelConfig`, schema 1 (strict)

Unknown keys are refused, so a new field comes with a new schema version.

| key | type | rule |
|---|---|---|
| `service` | string | `^[A-Za-z0-9-]{1,64}$` |
| `address` | string | the protected IPv4 address: public unicast |
| `endpoint` | string | `a.b.c.d:port`: public unicast IPv4, port 1024 to 65535 |
| `hostKey` | string or null | base64 of exactly 32 bytes |
| `peerKey` | string | this server's own public key, as registered. The client refuses to come up when it differs (`key-mismatch`) |
| `subnet` | string | `a.b.c.d/31` inside `100.64.0.0/10`, even base. The server takes the odd address, Mirage the even one |
| `mtu` | integer | 1280 to 1420 |
| `keyGen` | integer | 1 or more |
| `ports` | array, 1 to 64 | `{ protocol: "tcp" \| "udp" \| "tcp+udp", portStart, portEnd }`: ports 1024 to 65535, at most 100 ports per range, never 3389, 5985 or 5986, no overlap within a transport |
| `announcePorts` | array, 0 to 8 | `{ portStart, portEnd }`. Never 25, 465, 587 or 123 |

The port lock and the tunnel guard use exactly these ranges: a config can never lock or open anything else.

## 5. Error codes the client reports

`no-tunnel-support`, `firewall-failed`, `network-setup-failed`, `no-local-address`, `rp-filter-strict`, `driver-missing`, `driver-failed`, `config-invalid`, `endpoint-unreachable`.
