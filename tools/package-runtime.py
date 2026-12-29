#!/usr/bin/env python3
"""Bundle the installed Homebrew GnuPG runtime without copying any user keyring.

This is a LOCAL build artifact only until source materials and platform support
have been independently reviewed. Run with --source-dir for source preparation.
"""
import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import sys
import tempfile

BREW = Path("/opt/homebrew")
GPG = Path(os.environ.get("YKE_BUILD_GPG_PREFIX", str(BREW / "opt/gnupg")))
LOCAL_GPG = "YKE_BUILD_GPG_PREFIX" in os.environ
PIN = BREW / "opt/pinentry-mac"
SYSTEM_PREFIXES = ("/System/Library/", "/usr/lib/")
BIN_NAMES = [
    "gpg", "gpg-card", "gpgconf", "gpg-agent", "gpg-connect-agent",
    "gpgsm", "dirmngr", "dirmngr-client", "gpgv", "gpgsplit",
    "kbxutil", "gpgtar",
]
HELPER_NAMES = [
    "keyboxd", "scdaemon", "gpg-check-pattern", "gpg-protect-tool",
    "gpg-preset-passphrase", "gpg-pair-tool", "gpg-auth", "dirmngr_ldap",
]
LICENSE_PREFIXES = ("COPYING", "LICENSE", "LICENCE", "NOTICE", "COPYRIGHT", "AUTHORS")
MACHO = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}

def run(*args, **kw):
    try:
        return subprocess.run([str(a) for a in args], check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw).stdout
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"{args[0]} failed ({e.returncode}): {e.stderr.strip()}") from e

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def macho(p):
    return p.is_file() and p.open("rb").read(4) in MACHO

def deps(p):
    lines = run("/usr/bin/otool", "-L", p).splitlines()[1:]
    return [line.strip().split(" (compatibility version", 1)[0] for line in lines if line[:1].isspace()]

def dylib_id(p):
    lines = run("/usr/bin/otool", "-D", p).splitlines()
    return lines[1].strip() if len(lines) > 1 else None

def min_os(p):
    output = run("/usr/bin/otool", "-l", p)
    return re.findall(r"^\s*minos\s+([0-9.]+)$", output, flags=re.MULTILINE)

def source_receipt(p):
    # Follow the Homebrew bottle symlink only; no access to configuration or keyring.
    r = p.resolve()
    if LOCAL_GPG and r.is_relative_to(GPG.resolve()):
        return GPG.resolve()
    if not r.is_relative_to(BREW / "Cellar"):
        raise ValueError(f"Unexpected input outside the Homebrew Cellar: {p}")
    parts = r.relative_to(BREW / "Cellar").parts
    return BREW / "Cellar" / parts[0] / parts[1]

def stage_runtime(out):
    if out.exists():
        raise FileExistsError(f"Refusing to overwrite {out}; choose a new output or remove the old generated runtime yourself.")
    out.parent.mkdir(parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix="yke-runtime-", dir="/tmp"))
    root = temp / "GnuPG"
    root.mkdir()
    items = {}
    packages = {}
    binary_origins = {}
    try:
        for d in ("bin", "libexec", "lib", "etc", "share", "share/licenses", "share/gnupg", "share/locale"):
            (root / d).mkdir(parents=True, exist_ok=True)

        def copy_binary(src, dst):
            src = src.resolve()
            if not macho(src):
                raise ValueError(f"Expected Mach-O, got {src}")
            if dst in binary_origins:
                if binary_origins[dst] != src:
                    raise ValueError(f"Collision at {dst.name}: {src} vs {binary_origins[dst]}")
                return
            if "arm64" not in run("/usr/bin/lipo", "-archs", src).split():
                raise ValueError(f"Not Apple Silicon: {src}")
            shutil.copyfile(src, dst)
            dst.chmod(0o755)
            binary_origins[dst] = src
            packages[source_receipt(src)] = None

        for name in BIN_NAMES:
            copy_binary(GPG / "bin" / name, root / "bin" / (name + ".native"))
        for name in HELPER_NAMES:
            copy_binary(GPG / "libexec" / name, root / "libexec" / (name + ".native"))
        pin_app = root / "pinentry-mac.app"
        run("/usr/bin/ditto", "--noextattr", "--norsrc", PIN / "pinentry-mac.app", pin_app)
        shutil.rmtree(pin_app / "Contents/_CodeSignature", ignore_errors=True)
        pin_binary = pin_app / "Contents/MacOS/pinentry-mac"
        copy_binary(PIN / "pinentry-mac.app/Contents/MacOS/pinentry-mac", pin_binary)
        shutil.copytree(GPG / "share/gnupg", root / "share/gnupg", dirs_exist_ok=True)
        if (GPG / "share/locale").is_dir():
            shutil.copytree(GPG / "share/locale", root / "share/locale", dirs_exist_ok=True)
        run("/usr/bin/xattr", "-cr", pin_app)
        # Copy the recursively linked Homebrew dylibs, never arbitrary filesystem files.
        queue = deque(binary_origins)
        all_links = {}
        ids = {}
        while queue:
            dst = queue.popleft()
            src = binary_origins[dst]
            original_id = dylib_id(src) if dst.suffix == ".dylib" else None
            ids[dst] = original_id
            changes = []
            for dep in deps(src):
                if dep == original_id:
                    continue
                if dep.startswith(SYSTEM_PREFIXES):
                    continue
                dsrc = Path(dep)
                if not dsrc.is_absolute() or not str(dsrc).startswith(str(BREW) + "/"):
                    raise ValueError(f"Unknown library path {dep} referenced from {src}")
                ddst = root / "lib" / dsrc.name
                existed = ddst in binary_origins
                copy_binary(dsrc, ddst)
                if not existed:
                    queue.append(ddst)
                relative = os.path.relpath(ddst, dst.parent)
                changes.append((dep, "@loader_path/" + relative))
            all_links[dst] = changes
        for dst, changes in all_links.items():
            args = []
            if ids[dst]:
                args += ["-id", "@loader_path/" + dst.name]
            for old, new in changes:
                args += ["-change", old, new]
            if args:
                run("/usr/bin/install_name_tool", *args, dst)
            if dst != pin_binary:
                run("/usr/bin/codesign", "--force", "--sign", "-", dst)
        # Executable wrappers bind rootdir dynamically, including app paths containing spaces.
        wrapper_prefix = '''#!/bin/sh
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
runtime="$(CDPATH= cd -- "$here/.." && pwd -P)"
export YKE_GPG_ROOT="$runtime"
'''
        for name in BIN_NAMES:
            wrapper = root / "bin" / name
            pinentry = ' --pinentry-program "$runtime/bin/pinentry-mac"' if name == "gpg-agent" else ""
            wrapper.write_text(wrapper_prefix + f'exec "$here/{name}.native"{pinentry} "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)
        for name in HELPER_NAMES:
            wrapper = root / "libexec" / name
            wrapper.write_text(wrapper_prefix + f'exec "$here/{name}.native" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)
        pinwrapper = root / "bin" / "pinentry-mac"
        pinwrapper.write_text(wrapper_prefix + 'exec "$runtime/pinentry-mac.app/Contents/MacOS/pinentry-mac" "$@"\n')
        pinwrapper.chmod(0o755)
        # gpgconf.ctl relocates GnuPG module lookup and sysconfdir at runtime.
        (root / "bin/gpgconf.ctl").write_text("rootdir = ${YKE_GPG_ROOT}\nsysconfdir = ${YKE_GPG_ROOT}/etc\n")
        # PC/SC is the macOS Homebrew formula's recommended default.
        (root / "etc/scdaemon.conf").write_text("disable-ccid\n")
        run("/usr/bin/xattr", "-cr", pin_app)
        run("/usr/bin/codesign", "--force", "--sign", "-", pin_app)
        # Verify nested Mach-O linkage and local file resolution after modification.
        for dst in binary_origins:
            run("/usr/bin/codesign", "--verify", "--strict", dst)
            newid = dylib_id(dst) if dst.suffix == ".dylib" else None
            for dep in deps(dst):
                if dep == newid or dep.startswith(SYSTEM_PREFIXES):
                    continue
                if not dep.startswith("@loader_path/"):
                    raise ValueError(f"External linked dependency remains: {dst}: {dep}")
                target = (dst.parent / dep.removeprefix("@loader_path/")).resolve()
                if not target.is_relative_to(root.resolve()) or not target.is_file():
                    raise ValueError(f"Missing bundled dependency: {dst}: {dep}")
        manifest = {"format": 1, "architecture": "arm64", "runtime_version": run(root / "bin/gpg", "--version").splitlines()[0],
                    "pinentry_version": run(root / "bin/pinentry-mac", "--version").splitlines()[0],
                    "packages": [], "binaries": []}
        for pkgroot in sorted(packages):
            is_local = LOCAL_GPG and pkgroot == GPG.resolve()
            name, version = ("gnupg", "2.5.25") if is_local else (pkgroot.parent.name, pkgroot.name)
            licenses = root / "share/licenses" / f"{name}-{version}"
            licenses.mkdir()
            for p in pkgroot.iterdir():
                if p.is_file() and p.name.upper().startswith(LICENSE_PREFIXES):
                    shutil.copyfile(p, licenses / p.name)
            if is_local:
                build_recipe = Path(__file__).with_name("build-gnupg-2.5.25.sh")
                shutil.copyfile(build_recipe, licenses / build_recipe.name)
                manifest["packages"].append({"name": name, "version": version, "license": "GPL-3.0-or-later",
                    "sources": [{"url": "https://gnupg.org/ftp/gcrypt/gnupg/gnupg-2.5.25.tar.bz2", "sha256": "cb92f9dd4815d2206682a0eb93e9dec884cf9bcead374ae6a7ca91df9f250091"}],
                    "compiler": "Apple clang 21.0.0 (clang-2100.5.3.3)", "source": "Official upstream signature verified",
                    "build_recipe": build_recipe.name})
                continue
            formula_candidates = list((pkgroot / ".brew").glob("*.rb"))
            if len(formula_candidates) != 1:
                raise ValueError(f"Missing exact Homebrew formula for {pkgroot}")
            shutil.copyfile(formula_candidates[0], licenses / "Homebrew-formula.rb")
            formula = formula_candidates[0].read_text()
            license_line = next((l.strip() for l in formula.splitlines() if l.strip().startswith("license ")), "license: see upstream source")
            urls = parse_formula_sources(formula)
            receipt = pkgroot / "INSTALL_RECEIPT.json"
            # Record only public formula version/build provenance, not personal paths.
            receiptdata = json.loads(receipt.read_text())
            manifest["packages"].append({"name": name, "version": version, "license": license_line, "sources": urls,
                                         "homebrew_version": receiptdata.get("homebrew_version"),
                                         "source": receiptdata.get("source", {}).get("tap", "homebrew/core"),
                                         "compiler": receiptdata.get("compiler")})
        for dst, src in sorted(binary_origins.items()):
            manifest["binaries"].append({"path": str(dst.relative_to(root)), "source_package": "gnupg" if LOCAL_GPG and source_receipt(src) == GPG.resolve() else source_receipt(src).parent.name,
                                         "source_sha256": sha(src), "bundled_sha256": sha(dst), "minimum_macos": min_os(dst)})
        versions = [v for b in manifest["binaries"] for v in b["minimum_macos"]]
        manifest["minimum_macos"] = max(versions, key=lambda v: tuple(int(x) for x in v.split("."))) if versions else None
        (root / "share/runtime-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (root / "share/REDISTRIBUTION-NOTICE.txt").write_text(
            "GnuPG, Pinentry Mac, and bundled dependency components are separate executable programs/libraries. "
            "They are distributed under their respective licenses; see share/licenses/ and the exact corresponding source package. "
            "No warranty is provided. This local development bundle is NOT approved for redistribution without the corresponding source materials.\n")
        # Avoid accidentally publishing a partial runtime.
        shutil.move(str(root), str(out))
        print(f"Bundled {len(binary_origins)} Mach-O files, {len(packages)} packages; minimum macOS {manifest['minimum_macos']}.")
        print(f"Runtime ready: {out}")
    finally:
        shutil.rmtree(temp, ignore_errors=True)

def parse_formula_sources(formula):
    """Collect exact literal URL/hash pairs in the source formula, including resources/patches."""
    # Skip bottles: bottle blocks contain per-platform hashes for produced object code, not source.
    formula = re.sub(r"(?ms)^  bottle do\n.*?^  end\s*$", "", formula)
    files = []
    pending = None
    for l in formula.splitlines():
        s = l.strip()
        m = re.match(r'url "([^"]+)"', s)
        if m:
            pending = m.group(1)
            continue
        m = re.match(r'sha256 "([0-9a-f]{64})"', s)
        if m and pending:
            files.append({"url": pending, "sha256": m.group(1)})
            pending = None
    # Homebrew readline's patch list is dynamically interpolated in its formula.
    # Expand the explicit numbered pairs; the patches are part of Corresponding Source.
    if "patch_checksum_pairs.each_slice(2)" in formula:
        blocks = re.findall(r"(?ms)^  patch_checksum_pairs = %w\[\n(.*?)^  \]", formula)
        if len(blocks) != 1:
            raise ValueError("Unrecognized dynamic readline patch list")
        pairs = re.findall(r"(?m)^\s*([0-9]+)\s+([0-9a-f]{64})\s*$", blocks[0])
        if not pairs:
            raise ValueError("No numbered readline patches found")
        template = re.search(r'url "(https://[^"]+readline[^"]*#\{p\})"', formula)
        if not template:
            raise ValueError("Missing readline patch URL template")
        files += [{"url": template.group(1).replace("#{p}", number), "sha256": checksum}
                  for number, checksum in pairs]
    if not files:
        raise ValueError("No literal URL/SHA-256 source pair found in exact formula")
    return files

def copy_upstream_notices(runtime, source):
    """Include exact upstream root/near-root licenses from the verified archives."""
    manifest = json.loads((runtime / "share/runtime-manifest.json").read_text())
    for package in manifest["packages"]:
        package_id = f"{package['name']}-{package['version']}"
        archives = sorted((source / package_id).glob("00-*.tar.*"))
        if len(archives) != 1:
            raise ValueError(f"Expected exact primary archive for {package_id}")
        archive = archives[0]
        if sha(archive) != package["sources"][0]["sha256"]:
            raise ValueError(f"Source hash mismatch: {archive}")
        target = runtime / "share/licenses" / package_id / "upstream"
        target.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:*") as tar:
            for member in tar:
                parts = Path(member.name).parts
                if (member.isfile() and 2 <= len(parts) <= 3 and
                    not Path(member.name).is_absolute() and ".." not in parts and
                    parts[-1].upper().startswith(LICENSE_PREFIXES)):
                    output = target.joinpath(*parts[1:])
                    output.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(member) as f, output.open("wb") as out:
                        shutil.copyfileobj(f, out)
    # Keep identical license material in the companion source package.
    shutil.copytree(runtime / "share/licenses", source / "licenses", dirs_exist_ok=True)

def fetch_sources(runtime, output):
    manifest = json.loads((runtime / "share/runtime-manifest.json").read_text())
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix=".yke-sources-", dir=output.parent))
    try:
        root = temp / "CorrespondingSource"
        root.mkdir()
        shutil.copytree(runtime / "share/licenses", root / "licenses")
        shutil.copyfile(runtime / "share/runtime-manifest.json", root / "runtime-manifest.json")
        shutil.copyfile(Path(__file__), root / "package-runtime.py")
        for pkg in manifest["packages"]:
            d = root / f"{pkg['name']}-{pkg['version']}"
            d.mkdir()
            for i, record in enumerate(pkg["sources"]):
                url = record["url"]
                if not url.startswith("https://"):
                    raise ValueError(f"Non-HTTPS source URL: {url}")
                basename = url.split("?", 1)[0].rstrip("/").split("/")[-1] or f"source-{i}"
                destination = d / f"{i:02d}-{basename}"
                run("/usr/bin/curl", "--fail", "--silent", "--show-error", "--location",
                    "--retry", "1", "--max-time", "180", url, "-o", destination)
                got = sha(destination)
                if got != record["sha256"]:
                    raise ValueError(f"Source hash mismatch for {pkg['name']}/{basename}: {got}")
                print(f"Verified {pkg['name']}: {basename}", flush=True)
        (root / "README.txt").write_text(
            "Source package accompanying the YubiKey Encryptor bundled GnuPG / Pinentry runtime.\n"
            "Includes the exact source archives and patch/resource downloads identified in the installed Homebrew bottle formulas, verified against each formula's SHA-256; "
            "copies of the formula build recipes; license files installed by those packages; the runtime manifest and relocation script.\n"
            "To rebuild, use the specific Homebrew versions/formulas and compiler described in runtime-manifest.json, then execute package-runtime.py with corresponding installed packages. "
            "Upstream sources may contain additional notices and build scripts. Review the original formulas for inline patches and resource references. Corresponding Source completeness must be checked before distribution.\n")
        copy_upstream_notices(runtime, root)
        root.rename(output)
        print(f"Source materials ready: {output}")
    finally:
        shutil.rmtree(temp, ignore_errors=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=Path, help="New GnuPG bundle folder; must not exist")
    ap.add_argument("--source-dir", type=Path, help="Download exact source files in a new directory")
    ap.add_argument("--sources-only", action="store_true", help="Reuse an existing runtime manifest instead of rebuilding")
    ap.add_argument("--notices-from", type=Path, help="Refresh upstream notices using an existing exact source directory")
    args = ap.parse_args()
    if not args.sources_only:
        stage_runtime(args.output)
    if args.source_dir:
        fetch_sources(args.output, args.source_dir)
    if args.notices_from:
        copy_upstream_notices(args.output, args.notices_from)

if __name__ == "__main__":
    main()
