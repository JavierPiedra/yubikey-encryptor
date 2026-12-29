# Bundled GnuPG runtime (development output)

**Current development candidate:** GnuPG 2.5.25, built from the verified upstream release with `build-gnupg-2.5.25.sh` and `package-gnupg-2.5.25.sh`; ARM64 macOS 27.0+. The 2.5.22 details below describe the earlier packaging experiment and must not be used for a new distribution. The updated runtime and corresponding-source archive are generated artifacts, not committed to Git.

This is an Apple Silicon-only, relocatable runtime built from the exact GnuPG 2.5.22 and Pinentry Mac 1.3.1.1 Homebrew bottles installed on the development Mac. It contains 37 signed Mach-O files (17 source packages) and no keys, personal configuration, or keyring. The binaries on this particular Mac require **macOS 27.0+** because the installed Readline 8.3.6 library has a 27.0 minimum; other binaries have 26.0 or earlier requirements. The development Mac is macOS 27.3. For lower macOS versions and Intel, obtain/rebuild the complete runtime and all dependencies for the desired OS/architecture; never just lower Info.plist's declared minimum.

## Reproduce

```bash
python3 tools/package-runtime.py .build/runtime-development/GnuPG --source-dir .build/runtime-development/CorrespondingSource
tools/test-runtime.sh .build/runtime-development/GnuPG
```

The output directory must not exist. The source-fetch step uses only HTTPS public upstream tarballs/patches and verifies every archive against the exact Homebrew bottle formula's SHA-256. It includes dynamically enumerated Readline patches in addition to literal formula URL/hash pairs. Dependencies are discovered recursively using Apple's `otool`; all non-system dynamic library load commands become relative to `@loader_path`, and each native Mach-O is ad hoc signed. Unsupported external or unresolved paths cause the package build to fail.

Current prepared source package includes 17 upstream archives, one GnuTLS patch, and six Readline patches. The original Homebrew formulas (including installed exact versions, build and patch commands), installed and upstream license/author notices, and relocation scripts accompany the source archives. A manifest records SHA-256, architecture, deployment requirements, and public build provenance.

## App integration

Place the generated folder exactly under `Contents/Resources/GnuPG` before app signing:

```bash
/usr/bin/ditto --noextattr --norsrc .build/runtime-development/GnuPG "$APP/Contents/Resources/GnuPG"
```

Use these executable paths internally:

- `Contents/Resources/GnuPG/bin/gpg`
- `Contents/Resources/GnuPG/bin/gpg-card`
- `Contents/Resources/GnuPG/bin/gpgconf`
- `Contents/Resources/GnuPG/bin/gpg-connect-agent`
- `Contents/Resources/GnuPG/bin/pinentry-mac`

The shell wrappers derive their absolute location on each invocation, export a private runtime-root variable, and invoke the actual signed executables. `gpgconf.ctl` changes the GnuPG component lookup and global configuration paths to the bundle. The bundled agent wrapper explicitly selects the bundled GUI Pinentry. In the bundle's global scdaemon configuration, `disable-ccid` enables the same PC/SC route recommended by the Homebrew macOS recipe. No Homebrew or user configuration is modified.

Use an explicit, private `GNUPGHOME` for an app-managed local keyring; do not write the user's default keyring config. For a selected existing keyring, preserve its config; if a separate already-running system agent owns that keyring's socket it may continue serving that keyring. The app must not indiscriminately kill or restart the existing agent, alter its settings, or claim exclusive bundled execution in that case.

The `gpgconf --list-components` output reports GnuPG's compile-time Pinentry default (the Homebrew path) even though the actual launched bundle agent uses the command-line `--pinentry-program` override. The smoke test verifies the real agent process command line and direct bundled GUI Pinentry Assuan handshake; do not mistake the diagnostic default for the actual selection. No physical smartcard operation or GUI passphrase entry was automated.

## Tested

- Each linked library is either an Apple system library/framework or a locally resolved relative reference to a bundled file.
- Nested native code signatures were verified during packaging.
- Relocation to an unrelated temporary path containing spaces.
- Restricted PATH (/usr/bin:/bin:/usr/sbin:/sbin) with a completely new, explicitly isolated keyboxd keyring.
- Protected synthetic Ed25519/CV25519 key creation; AES-256 encryption and decryption; byte-for-byte comparison.
- Bundled GnuPG card/daemon version commands only; no real hardware communication.
- Pinentry Mac 1.3.1.1 protocol handshake and actual bundled gpg-agent command line selecting bundled Pinentry.

These are development smoke tests on the same Mac, not verification on a separate Mac without Homebrew, a physical YubiKey round trip using the bundled runtime, or full app UI/notarization review.

## Redistribution

Free sharing still triggers the applicable GNU GPL/LGPL and dependency license conditions. Ship the companion **CorrespondingSource** directory/archive with the binary package, not just the binary. Keep copyright/license/warranty notices, exact upstream source archives and all formula patches/build and installation scripts. The GPL-covered GnuPG and Pinentry executables remain separate processes; see the FSF's aggregate guidance. Do not add restrictions on recipients' rights to redistribute/modify these GPL/LGPL components; allow replacement/relinking as required. This is technical packaging preparation, not a legal opinion. Confirm the companion source package is complete for the exact binary build that is actually shared, including any changes made later.

Primary references:
- GnuPG relocation configuration: https://gnupg.org/documentation/manuals/gnupg/Files-used-by-gpgconf.html
- GnuPG canonical source releases: https://gnupg.org/download/index.html
- GnuPG release 2.5.22: https://lists.gnupg.org/pipermail/gnupg-announce/2026q3/000509.html
- Pinentry Mac source: https://github.com/GPGTools/pinentry
- GPLv3 source requirements: https://www.gnu.org/licenses/gpl-3.0.html
- LGPL source/relinking requirements: https://www.gnu.org/licenses/lgpl-3.0.html

GnuPG 2.5.22 was the installed bottle used for this package; official releases have advanced since then. Before a public or even private production distribution, review the latest stable GnuPG security advisories and rebuild/test against the current patched version. Developer ID signing and notarization, lower macOS/Intel support, and a fresh-machine GUI + hardware acceptance test remain separate release gates.

### Updated GnuPG 2.5.25 source-build candidate

The 2026-12-09 release fixes additional smart-card/PIN handling bugs (and follows 2.5.24's faulty-card parsing fix). Do not distribute the older 2.5.22 candidate. The updated path is an isolated build, not a Homebrew update. Download the official release tarball and detached signature from <https://gnupg.org/ftp/gcrypt/gnupg/>, supply `distsigkey.gpg` from an independently verified earlier release archive, and run `tools/build-gnupg-2.5.25.sh WORK-DIR`. The script verifies SHA-256 and the detached signature against the official release signing fingerprint listed at <https://lists.gnupg.org/pipermail/gnupg-announce/2026q4/000518.html>. It builds with the currently installed dependencies; `tools/package-gnupg-2.5.25.sh WORK-DIR OUTPUT-DIR` prepares a separate relocated runtime and exact corresponding source package, verifies hashes and performs the existing synthetic relocation smoke test. The release is still subject to physical-card GUI testing, clean-machine testing, dependency security review, licensing review and distribution signing. Current build target remains arm64 macOS 27+.
