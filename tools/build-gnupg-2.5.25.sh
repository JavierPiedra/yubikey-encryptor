#!/bin/bash
# Rebuild the verified upstream release with existing Homebrew libraries in isolation.
set -euo pipefail
work="${1:?usage: build-gnupg-2.5.25.sh WORK-DIR}"
cd "$work"
work="$PWD"
archive=gnupg-2.5.25.tar.bz2
printf '%s  %s\n' cb92f9dd4815d2206682a0eb93e9dec884cf9bcead374ae6a7ca91df9f250091 "$archive" | /usr/bin/shasum -a 256 -c -
# distsigkey.gpg must be supplied from a separately verified prior release.
mkdir -m 700 verify-home
status="$(/opt/homebrew/bin/gpgv --homedir "$work/verify-home" --keyring "$work/distsigkey.gpg" --status-fd 1 "$archive.sig" "$archive")"
printf '%s\n' "$status" | grep -F '[GNUPG:] VALIDSIG 6DAA6E64A76D2840571B4902528897B826403ADA '
# Use a neutral install prefix and generic temp path; no personal paths in the binaries.
stage=$(/usr/bin/mktemp -d /tmp/yke-gnupg-build.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
cd "$stage"
/usr/bin/tar -xjf "$work/$archive"
mkdir build staging
cd build
export PATH=/opt/homebrew/bin:/usr/bin:/bin
export CPPFLAGS='-I/opt/homebrew/opt/libusb/include/libusb-1.0 -I/opt/homebrew/opt/gettext/include'
export LDFLAGS='-L/opt/homebrew/lib -L/opt/homebrew/opt/gettext/lib -L/opt/homebrew/opt/libusb/lib'
export CFLAGS="-O2 -g0 -ffile-prefix-map=$stage=/usr/src/gnupg-2.5.25"
export MACOSX_DEPLOYMENT_TARGET=27.0
../gnupg-2.5.25/configure --prefix=/opt/yke-gnupg --disable-silent-rules --enable-all-tests --with-pinentry-pgm=/opt/yke-gnupg/bin/pinentry-mac --with-readline=/opt/homebrew/opt/readline
/usr/bin/make -j4
/usr/bin/make install DESTDIR="$stage/staging"
[[ ! -e "$work/install" ]] || { echo 'Choose a new work directory; install already exists' >&2; exit 1; }
/usr/bin/ditto "$stage/staging/opt/yke-gnupg" "$work/install"
/usr/bin/ditto "$stage/gnupg-2.5.25" "$work/gnupg-2.5.25"
