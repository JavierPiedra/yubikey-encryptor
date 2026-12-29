#!/bin/bash
# Package a locally compiled, signature-verified 2.5.25 candidate.
set -euo pipefail
base="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
work="${1:-$base/.build/runtime-2.5.25-download}"
output="${2:-$base/.build/runtime-development-2.5.25}"
previous="$base/.build/runtime-development/CorrespondingSource"
[[ ! -e "$output" ]] || { echo 'Destination exists; use a new path' >&2; exit 1; }
for file in "$work"/gnupg-2.5.25/{COPYING*,AUTHORS,README}; do cp "$file" "$work/install/"; done
export YKE_BUILD_GPG_PREFIX="$work/install"
python3 "$base/tools/package-runtime.py" "$output/GnuPG"
# Reuse only exact previously verified source records. No duplicate download needed.
python3 - "$output" "$previous" "$work" "$base" <<'PY'
import pathlib, json, shutil, hashlib, sys
out, old, work, base = map(pathlib.Path, sys.argv[1:])
source = out / 'CorrespondingSource'; source.mkdir()
manifest = json.loads((out/'GnuPG/share/runtime-manifest.json').read_text())
for pkg in manifest['packages']:
    pid=f"{pkg['name']}-{pkg['version']}"
    dest=source/pid
    if pkg['name']=='gnupg':
        dest.mkdir()
        for f in ('gnupg-2.5.25.tar.bz2','gnupg-2.5.25.tar.bz2.sig','distsigkey.gpg'):
            shutil.copyfile(work/f, dest/('00-'+f if f.endswith('.tar.bz2') else f))
    else:
        shutil.copytree(old/pid,dest)
    for index,record in enumerate(pkg['sources']):
        name=record['url'].split('/')[-1]
        f=dest/f'{index:02d}-{name}'
        assert hashlib.sha256(f.read_bytes()).hexdigest()==record['sha256'], f'Source mismatch: {pid}/{name}'
shutil.copyfile(out/'GnuPG/share/runtime-manifest.json', source/'runtime-manifest.json')
for f in ('package-runtime.py','build-gnupg-2.5.25.sh','package-gnupg-2.5.25.sh','test-runtime.sh','runtime-README.md'):
    shutil.copyfile(base/'tools'/f, source/f)
(source/'README.txt').write_text('Corresponding source for isolated local build GnuPG 2.5.25. The tarball signature was checked using the separately verified GnuPG 2.5.22 distribution keyring; signer fingerprint 6DAA6E64A76D2840571B4902528897B826403ADA matches the official release announcement (https://lists.gnupg.org/pipermail/gnupg-announce/2026q4/000518.html). Build via build-gnupg-2.5.25.sh and package-gnupg-2.5.25.sh; dependencies are exact installed Homebrew bottles with corresponding source archives, patches and build recipes. See runtime-manifest.json and licenses. Review redistribution completeness before sharing.\n')
PY
python3 "$base/tools/package-runtime.py" "$output/GnuPG" --sources-only --notices-from "$output/CorrespondingSource"
# Reject accidental encoding of the local developer home path or hostname in package files.
python3 - "$output/GnuPG" <<'PYSCAN'
import pathlib, subprocess, sys
root=pathlib.Path(sys.argv[1]); markers=[str(pathlib.Path.home()).encode(), subprocess.check_output(['/bin/hostname']).strip()]
for p in root.rglob('*'):
    if p.is_file():
        data=p.read_bytes()
        if any(marker and marker in data for marker in markers):
            raise SystemExit(f'Potential personal path/hostname in runtime file: {p.relative_to(root)}')
print('PASS: no local developer home path or hostname in packaged runtime files.')
PYSCAN
/bin/bash "$base/tools/test-runtime.sh" "$output/GnuPG"
(cd "$output" && /usr/bin/zip -qr CorrespondingSource.zip CorrespondingSource && /usr/bin/unzip -tq CorrespondingSource.zip && /usr/bin/shasum -a 256 CorrespondingSource.zip)
