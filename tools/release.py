#!/usr/bin/env python3
"""Builds a signed release channel file (docs/release-key.md). Never touches the private key itself: signing is a
separate, offline `openssl pkeyutl` step between `payload` and `assemble`.

  tools/release.py payload <version> <channel> <out dir> <target>=<file> [<target>/<name>=<file> ...] [<file> ...]
      writes <out dir>/payload.json (the exact bytes to sign, expiring in 30 days), <out dir>/to-sign.bin
      (context + payload) and <out dir>/SHA256SUMS. Refuses while src/update.rs has the placeholder key, and refuses
      any lab build. Re-sign at least monthly, even without a new version, or clients warn that it is stale.
  (offline)  openssl pkeyutl -sign -rawin -inkey release-key.pem -in to-sign.bin -out signature.bin
  tools/release.py assemble <out dir> <channel>
      checks the signature against the public key pinned in src/update.rs and writes <out dir>/<channel>.json

Downloads are expected at https://downloads.clouduxe.com/mirage-connect/<version>/<file name>.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

BASE = "https://downloads.clouduxe.com/mirage-connect/"
CONTEXT = b"mirage-connect release v1\n"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def pinned_key():
    src = open(os.path.join(HERE, "src", "update.rs")).read()
    m = re.search(r'pub const RELEASE_PUBLIC_KEY: &str = "([^"]+)";', src)
    if not m or m.group(1).startswith("PLACEHOLDER"):
        sys.exit("src/update.rs still has the placeholder release key: see docs/release-key.md")
    return base64.b64decode(m.group(1))


LAB_MARKER = b"MIRAGE-CONNECT-LAB-BUILD-NEVER"
WINDOWS_COMPANIONS = ("wintun.dll", "WinDivert.dll", "WinDivert64.sys")
LIFETIME_DAYS = 30


def payload(version, channel, out, pairs):
    # No release without the real key pinned: a build carrying the placeholder could never update itself again.
    pinned_key()
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
        sys.exit("version must be x.y.z")
    targets = {}
    companions = []
    sums = []
    for pair in pairs:
        # <target>=<file>: a build the client updates itself to. <target>/<name>=<file>: a file that updates beside
        # it (on Windows: wintun.dll, WinDivert.dll, WinDivert64.sys), served under its own name. A bare <file> (the
        # Windows zip the installer fetches) is only listed in SHA256SUMS.
        target, _, path = pair.partition("=") if "=" in pair else ("", "", pair)
        target, _, companion = target.partition("/")
        data = open(path, "rb").read()
        if LAB_MARKER in data:
            sys.exit("%s is a lab build (plain-HTTP API allowed); never release one" % path)
        name = companion or os.path.basename(path)
        if companion and companion not in WINDOWS_COMPANIONS:
            sys.exit("%s may not update beside the binary (only %s)" % (companion, ", ".join(WINDOWS_COMPANIONS)))
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
            sys.exit("file names may hold only letters, digits, dot, dash and underscore")
        digest = hashlib.sha256(data).hexdigest()
        sums.append("%s  %s\n" % (digest, name))
        entry = {"url": BASE + version + "/" + name, "size": len(data), "sha256": digest}
        if target and companion:
            companions.append((target, companion, entry))
        elif target:
            targets[target] = entry
    for target, companion, entry in companions:
        if target not in targets or not target.endswith("-pc-windows-msvc"):
            sys.exit("%s/%s: name the Windows binary for %s first" % (target, companion, target))
        targets[target].setdefault("files", {})[companion] = entry
    expires = int(time.time()) + LIFETIME_DAYS * 24 * 3600
    body = json.dumps({"product": "mirage-connect", "channel": channel, "version": version, "expires": expires,
                       "targets": targets},
                      sort_keys=True, separators=(",", ":")).encode()
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "payload.json"), "wb").write(body)
    open(os.path.join(out, "to-sign.bin"), "wb").write(CONTEXT + body)
    open(os.path.join(out, "SHA256SUMS"), "w").write("".join(sums))
    print("sign %s/to-sign.bin offline, as signature.bin, then run: tools/release.py assemble %s %s" % (out, out, channel))


def assemble(out, channel):
    body = open(os.path.join(out, "payload.json"), "rb").read()
    sig = open(os.path.join(out, "signature.bin"), "rb").read()
    key = pinned_key()
    # Verify with openssl against the pinned key before publishing anything (an Ed25519 SubjectPublicKeyInfo).
    spki = bytes.fromhex("302a300506032b6570032100") + key
    with tempfile.TemporaryDirectory() as d:
        pem = os.path.join(d, "pub.pem")
        open(pem, "w").write("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki).decode() + "\n-----END PUBLIC KEY-----\n")
        msg = os.path.join(d, "msg.bin")
        open(msg, "wb").write(CONTEXT + body)
        sigf = os.path.join(d, "sig.bin")
        open(sigf, "wb").write(sig)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pem, "-rawin", "-in", msg, "-sigfile", sigf],
                           capture_output=True)
        if r.returncode != 0:
            sys.exit("the signature does not verify against the pinned release key")
    doc = {"payload": base64.b64encode(body).decode(), "signature": base64.b64encode(sig).decode()}
    path = os.path.join(out, channel + ".json")
    open(path, "w").write(json.dumps(doc) + "\n")
    print("wrote " + path)


if __name__ == "__main__":
    if len(sys.argv) >= 6 and sys.argv[1] == "payload":
        payload(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:])
    elif len(sys.argv) == 4 and sys.argv[1] == "assemble":
        assemble(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
