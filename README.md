# Mirage Connect

Mirage Connect links your game server to Clouduxe Mirage, so players reach your game with **their own IP address (True IP)**, on any game, over any protocol, with no change to the game. It runs on Linux and Windows. Setup is one line with a token from the panel, and your server's status shows in the panel.

Players connect to your protected Mirage address. Mirage forwards their traffic to your server through an encrypted tunnel. Your game sees each player's real address and answers normally, and the answers go back through Mirage. Your server's own address stays hidden: by default, your game ports answer only through Mirage.

## Install

Copy the token from the panel (each token works once), run one of these, and paste the token when it asks. The token is never put on a command line, where other users of the server could read it.

**Linux** (x86_64; systemd):

```sh
curl -fsSL https://downloads.clouduxe.com/mirage-connect/install.sh | sudo sh
```

**Windows** (64-bit; PowerShell as Administrator):

```powershell
& ([scriptblock]::Create((irm https://downloads.clouduxe.com/mirage-connect/install.ps1)))
```

The installer checks the download, then runs `mirage-connect enroll` with the token on its input, which:

1. makes this server's tunnel key (the private key never leaves the server; only the public key is sent);
2. receives the tunnel's settings from Mirage;
3. installs and starts the service (systemd `mirage-connect`, or the Windows service `MirageConnect`).

## Use

```
mirage-connect status          is the tunnel connected
mirage-connect lock off        also answer players who reach this server's own address directly
mirage-connect lock on         answer only through Mirage (the default)
mirage-connect update          install a newer signed release now (it also checks every 6 hours)
mirage-connect down            take the tunnel down until the service starts again
mirage-connect uninstall       remove the service and the tunnel (the key stays)
mirage-connect rules           Linux: print the firewall table it loads
```

## What it changes on your server

**Linux:**
- one tunnel interface, `mirage0`, with no default route, so your server's own traffic is untouched;
- one routing table (5180) and two rules, used only by replies to players who came through Mirage and by your game's server-list announcements;
- one nftables table, `inet mirage`, which never touches your other rules. Docker and Pterodactyl (Wings) containers work behind it.
  - **The tunnel guard:** through the tunnel, only TCP and UDP from public addresses to the game ports come in. Nothing else on your server, or behind it, is reachable that way.
  - **The lock:** while it is on, the game ports answer only through Mirage.
  - **Checks:** the service checks the table every 30 s, and at once when the firewall changes (for example `nft flush ruleset`, or a firewall reload), and puts it back. If it cannot, it takes the tunnel down and reports why.

This is the same set of changes the Mirage setup script makes, so you can move between the two.

**Windows:**
- one network adapter, "Mirage";
- a packet filter that sends your game's replies to Mirage players back through the tunnel;
- the port lock, in two places: Windows Filtering Platform rules, and a driver-level drop of game-port packets that did not come through Mirage.

See [docs/windows-dataplane.md](docs/windows-dataplane.md).

**Both:** a state folder readable only by administrators (`/etc/mirage-connect`, or `%ProgramData%\Mirage Connect`). It holds the tunnel key, the settings and the status.

## Security

- **Only data, never commands.** Mirage Connect talks only to `api.clouduxe.com` over TLS. It sends heartbeats (state, handshake age, byte counts, version) and fetches its tunnel settings. Every field is checked before use, and nothing the backend sends is ever run.
- **Signed updates only.** A release must be signed with the Clouduxe release key, newer than the running version, and listed in a signed file that has not expired. See [docs/release-key.md](docs/release-key.md).
- **Settings from Mirage are bounded.** Game ports start at 1024, a range is at most 100 ports, and 3389, 5985 and 5986 are refused. So no setting can ever lock SSH, RDP or remote management.
- **The service's privileges are kept small.** On Linux it runs with only `CAP_NET_ADMIN` and a read-only system apart from its own two folders.
- **Reporting a vulnerability:** use this repository's private vulnerability reporting (Security tab), not a public issue.

## Verify what you run

Mirage Connect is open source, so you never have to take a binary on trust. Use our release, or build the same code yourself.

- **Every release is built in public.** GitHub Actions builds the Linux and Windows binaries from this repository. The build log and its files are on the release's Actions run, so you can see exactly what was built and from which commit.
- **Check your download.** Each release has a `SHA256SUMS` file, and the same hashes are in the release's signed channel file that the client checks before every update. Compare it with your file: `sha256sum mirage-connect-x86_64-unknown-linux-musl` on Linux, or `Get-FileHash .\mirage-connect.exe` in PowerShell. The installer does this check for you.
- **Or build it yourself** (below) and run `sudo ./mirage-connect enroll` (Linux) or `.\mirage-connect.exe enroll` (Windows, as Administrator) from your build instead of the installer. It installs the binary it runs from. Signed updates still replace it later; keep building your own if you prefer.

**Windows and SmartScreen.** The Windows binary is not yet signed with a Windows code-signing certificate. On first run Windows may say "Windows protected your PC". Choose **More info**, then **Run anyway**. Because Mirage Connect uses a packet driver (WinDivert), some antivirus products may flag it. Check the file against `SHA256SUMS`, then allow it, or build it yourself.

## Build

```sh
cargo test
cargo build --release
```

Windows builds need the MSVC target. At run time, the Windows build loads `wintun.dll`, `WinDivert.dll` and `WinDivert64.sys` from its own folder. Those three files come from their own projects (Wintun from WireGuard, WinDivert by basil00), unchanged, under the licences in [NOTICE](NOTICE).

`tests/windows-e2e.ps1` is the Windows end-to-end test. Run it only on a disposable Windows test server, since it installs the drivers.

## Licence

Apache-2.0. Third-party notices are in [NOTICE](NOTICE).
