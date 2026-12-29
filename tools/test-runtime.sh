#!/bin/bash
# Test only synthetic data in a temporary GNUPGHOME. No contact with smartcard.
set -euo pipefail
umask 077
if [ "$#" -ne 1 ]; then echo "usage: $0 /path/to/GnuPG" >&2; exit 2; fi
T=$(/usr/bin/mktemp -d /tmp/yke-runtime-test.XXXXXXXX)
R="$T/Relocated GnuPG"
H="$T/empty-home"
mkdir -m 700 "$H"
trap 'if [ -x "$R/bin/gpgconf" ]; then GNUPGHOME="$H" "$R/bin/gpgconf" --kill all >/dev/null 2>&1 || true; fi; /bin/rm -rf "$T"' EXIT
trap 'exit 130' INT TERM
/usr/bin/ditto --noextattr --norsrc "$1" "$R"
export GNUPGHOME="$H"
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"
# GnuPG uses keyboxd for newly created modern keyrings; exercise this path explicitly.
printf '%s\n' 'use-keyboxd' > "$H/common.conf"
printf '%s\n' 'disable-scdaemon' > "$H/gpg-agent.conf"
"$R/bin/gpgconf" --list-dirs bindir | grep -F '/Relocated GnuPG/bin'
"$R/bin/gpgconf" --list-dirs libexecdir | grep -F '/Relocated GnuPG/libexec'
"$R/bin/gpg-card" --version | head -1
"$R/libexec/scdaemon" --version | head -1
printf 'GETINFO version\nBYE\n' | "$R/bin/pinentry-mac" | grep -F 'D 1.3.1.1'
"$R/bin/gpg" --batch --pinentry-mode loopback --passphrase 'synthetic-test-only' --quick-generate-key 'Runtime Synthetic <test@example.invalid>' ed25519 sign 1d
F=$("$R/bin/gpg" --batch --with-colons --list-keys | awk -F: '$1=="fpr" && !f {print $10; f=1}')
"$R/bin/gpg" --batch --yes --pinentry-mode loopback --passphrase 'synthetic-test-only' --quick-add-key "$F" cv25519 encr 1d
printf 'portable-test-only\n' > "$T/input"
"$R/bin/gpg" --batch --yes --trust-model always --cipher-algo AES256 --recipient "$F" -o "$T/encrypted.gpg" --encrypt "$T/input"
"$R/bin/gpg" --batch --yes --pinentry-mode loopback --passphrase 'synthetic-test-only' -o "$T/output" --decrypt "$T/encrypted.gpg"
cmp "$T/input" "$T/output"
PID=$("$R/bin/gpg-connect-agent" 'GETINFO pid' /bye | awk '$1=="D" {print $2}')
AGENT=$(ps -p "$PID" -o command=)
case "$AGENT" in *"/Relocated GnuPG/bin/gpg-agent.native --pinentry-program "*"Relocated GnuPG/bin/pinentry-mac"*) echo "PASS: bundled agent selects bundled GUI pinentry.";; *) echo "Unexpected agent: $AGENT" >&2; exit 1;; esac
[ -S "$H/S.keyboxd" ] || { echo "Missing isolated keyboxd socket" >&2; exit 1; }
echo 'PASS: relocated GnuPG with isolated empty keyboxd, passphrase-protected synthetic Ed25519/CV25519 keys and AES256 round-trip; no Homebrew on PATH.'
