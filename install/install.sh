#!/bin/sh
# Mirage Connect installer for Linux: True IP for your game server, through Clouduxe Mirage.
#
#   curl -fsSL https://downloads.clouduxe.com/mirage-connect/install.sh | sudo sh            (asks for the token)
#   curl -fsSL https://downloads.clouduxe.com/mirage-connect/install.sh | sudo sh -s -- --no-lock
#
# The token is asked for on the terminal (or read from MIRAGE_TOKEN), never put on a command line, where other users
# of this server could read it. The installer downloads the current release, checks its SHA-256 against the
# release's checksum list, then runs `mirage-connect enroll`, which makes this server's tunnel key (it never leaves
# this server) and installs the service. Later updates are signed and checked by the app itself.
set -eu
BASE=https://downloads.clouduxe.com/mirage-connect/latest
TARGET=x86_64-unknown-linux-musl

say() { printf 'mirage: %s\n' "$*"; }
die() { printf 'mirage: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run this as root (sudo)"
LOCK=""
for a in "$@"; do
  case "$a" in
    --no-lock) LOCK=--no-lock ;;
    *) die "unknown option: $a (the token is asked for, never given on the command line)" ;;
  esac
done
TOKEN=${MIRAGE_TOKEN:-}
if [ -z "$TOKEN" ]; then
  [ -r /dev/tty ] || die "no terminal to ask for the token on: set MIRAGE_TOKEN in the environment"
  printf 'Paste the token from the panel: ' > /dev/tty
  IFS= read -r TOKEN < /dev/tty || die "no token"
fi
case "$TOKEN" in *[!A-Za-z0-9_-]*) die "that is not a Mirage token: copy it again from the panel" ;; esac
[ ${#TOKEN} -eq 43 ] || die "that is not a Mirage token: copy it again from the panel"
[ "$(uname -m)" = x86_64 ] || die "this release is for x86_64 servers only"

if ! command -v nft >/dev/null 2>&1; then
  say "installing nftables"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y nftables >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y nftables >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y nftables >/dev/null
  else
    die "please install nftables, then run this again"
  fi
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
say "downloading Mirage Connect"
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/mirage-connect" "$BASE/mirage-connect-$TARGET"
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/SHA256SUMS" "$BASE/SHA256SUMS"
WANT=$(awk -v f="mirage-connect-$TARGET" '$2 == f || $2 == "*" f {print $1}' "$WORK/SHA256SUMS")
GOT=$(sha256sum "$WORK/mirage-connect" | cut -d' ' -f1)
[ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || die "the download does not match its checksum; try again"
chmod 0755 "$WORK/mirage-connect"
# The token goes in on standard input. shellcheck disable=SC2086 # LOCK is empty or exactly --no-lock
printf '%s\n' "$TOKEN" | "$WORK/mirage-connect" enroll $LOCK
