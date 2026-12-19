# The release key

Mirage Connect updates itself, but only to a release signed by the Clouduxe release key. The client pins that key's public half (`RELEASE_PUBLIC_KEY` in `src/update.rs`). It refuses a channel file whose signature does not verify. It also refuses a version that is not strictly newer than its own, so there is no downgrade and no replay. And it refuses a download whose size or SHA-256 differs from the signed values.

**Channel files expire.** Each signed channel file carries `expires` (30 days after signing). The client refuses an expired file, or one claiming more than about a year. So whoever serves the files cannot freeze clients on an old release by replaying an old file. It also means the channel must be **re-signed at least monthly**, even with no new version. A client that has not had a fresh, valid channel file for 14 days says so in its log at every check.

**The repository ships a placeholder, not a key.**
- A build with the placeholder never updates itself, and says so in its log when the service starts.
- `tools/release.py` refuses to prepare a release while the placeholder is pinned, and CI refuses a release tag built with it.
- Before the first release, the owner makes the real key once, as described below, and commits only its public half.

**The Windows driver files update with the binary.** `wintun.dll`, `WinDivert.dll` and `WinDivert64.sys` are listed in the signed channel file beside the Windows binary. Each one is checked under the same rules as the binary: download under the channel base, exact size and SHA-256. No other file name is accepted. Every file is downloaded and checked before any is replaced. In-use files are renamed aside, and the new ones load at the service's next start.

**Lab builds are never released.** `tools/release.py` refuses any binary built with the `lab` feature (the one that allows a plain-HTTP API).

## Make the key (once, offline)

Use a machine that is not a server and has no other job: a laptop kept offline, or a hardware token.

```sh
umask 077
openssl genpkey -algorithm ed25519 -out mirage-release-key.pem
# The public half, as the client wants it (base64 of the raw 32 bytes):
openssl pkey -in mirage-release-key.pem -pubout -outform DER | tail -c 32 | base64
```

1. Put that base64 line in `RELEASE_PUBLIC_KEY` in `src/update.rs`, then commit and release.
2. Keep `mirage-release-key.pem` offline. Keep two encrypted copies in two places, for example a password manager's secure file plus a USB key in a safe. It never goes on a build server, in CI or in the repository. The repository's `.gitignore` refuses `*.key`, and gitleaks runs on every push.
3. Write down who holds it. Anyone holding it can ship code to every customer's server.

## Sign a release

The tool chain never sees the private key: `tools/release.py` prepares the bytes, and you sign them offline.

The release files, by these exact names (the installers fetch them by name):

| file | what |
|---|---|
| `mirage-connect-x86_64-unknown-linux-musl` | the static Linux binary from CI |
| `mirage-connect-x86_64-pc-windows-msvc.exe` | the Windows binary from CI, code-signed |
| `mirage-connect-x86_64-pc-windows-msvc.zip` | `mirage-connect.exe` (that same signed binary), `wintun.dll`, `WinDivert.dll`, `WinDivert64.sys`, `LICENSE`, `NOTICE`, and the Wintun and WinDivert licence files |
| `wintun.dll`, `WinDivert.dll`, `WinDivert64.sys` | the same three driver files as in the zip, served on their own so installed servers update them too |

```sh
tools/release.py payload 0.2.0 stable dist \
  x86_64-unknown-linux-gnu=dist/mirage-connect-x86_64-unknown-linux-musl \
  x86_64-pc-windows-msvc=dist/mirage-connect-x86_64-pc-windows-msvc.exe \
  x86_64-pc-windows-msvc/wintun.dll=dist/wintun.dll \
  x86_64-pc-windows-msvc/WinDivert.dll=dist/WinDivert.dll \
  x86_64-pc-windows-msvc/WinDivert64.sys=dist/WinDivert64.sys \
  dist/mirage-connect-x86_64-pc-windows-msvc.zip
# On the offline machine:
openssl pkeyutl -sign -rawin -inkey mirage-release-key.pem -in dist/to-sign.bin -out dist/signature.bin
# Back online: checks the signature against the pinned key, then writes dist/stable.json
tools/release.py assemble dist stable
```

**Publishing:**
- upload every file named above and `dist/SHA256SUMS` to `https://downloads.clouduxe.com/mirage-connect/<version>/`;
- upload the same four files to `.../mirage-connect/latest/`, which the installers read;
- upload `install/install.sh` and `install/install.ps1` to `.../mirage-connect/`;
- upload `stable.json` last, to `https://downloads.clouduxe.com/mirage-connect/stable.json`.

- Clients check every 6 hours, and on `mirage-connect update`.
- The Linux build is the static (musl) binary from CI, under the target name `x86_64-unknown-linux-gnu` that the client asks for.

**The signed message** is `mirage-connect release v1\n` followed by the payload bytes. That context prefix keeps a signature made with this key for anything else from ever passing as a release.

## If the key is lost or leaks

- **Lost:** existing installs can no longer be updated automatically. Ship a new version with a new pinned key; customers install it by hand with the installer.
- **Leaked:** treat it as an incident.
  1. Make a new key.
  2. Release a version pinned to it, signed with the old key while that is still possible, so installs move to the new key.
  3. Tell customers to reinstall by hand if their server could have fetched a release signed only with the leaked key.
- **What a leak cannot do:** a release signed with a leaked key still has to be newer than the running version, and still has to come from `downloads.clouduxe.com`. The client never runs anything else the backend sends.
