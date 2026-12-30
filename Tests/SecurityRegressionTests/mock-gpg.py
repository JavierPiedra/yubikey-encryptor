#!/usr/bin/python3
"""Synthetic boundary fixture, never contacts GnuPG or a real keyring."""
import os
import sys
import time
from pathlib import Path

root = Path(os.environ["YKE_FIXTURE"])
args = sys.argv[1:]
a = (root / "card").read_text().strip()
marker = os.environ.get("YKE_WRITER", "synthetic")
primary = "C" * 40
if "--card-status" in args:
    if a == "absent":
        print("card not present", file=sys.stderr)
        sys.exit(2)
    print(f"fpr:{primary}:{a}:")
elif "--list-keys" in args:
    key = args[-1]
    print(":".join(["pub", "u", "255", "18", key[-16:], "0", "0", "", "", "", "", "e"]))
    print(f"fpr:::::::::{key}:")
elif "--list-secret-keys" in args:
    key = args[-1] if args[-1] not in ("--list-secret-keys",) else a
    secret = "+" if "--list-secret-keys" == args[-1] else "D2760001240102000000000000000000"
    print(":".join(["sec", "u", "255", "18", primary[-16:], "0", "0", "", "", "", "", "s", "", "", secret]))
    print(f"fpr:::::::::{primary}:")
    print(":".join(["ssb", "u", "255", "18", key[-16:], "0", "0", "", "", "", "", "e", "", "", secret]))
    print(f"fpr:::::::::{key}:")
elif "--encrypt" in args:
    (root / ("encrypted-" + marker)).write_text(args[args.index("--recipient") + 1])
    Path(args[args.index("--output") + 1]).write_text(marker)
elif "--decrypt" in args:
    (root / ("decrypted-" + marker)).write_text(a)
    Path(args[args.index("--output") + 1]).write_text(marker)
    print(f"[GNUPG:] DECRYPTION_KEY {a} {primary} u")
    print("[GNUPG:] DECRYPTION_OKAY")
    print("[GNUPG:] GOODMDC")
elif "--export-secret-keys" in args:
    Path(args[args.index("--output") + 1]).write_text(marker)
elif "--list-packets" in args:
    # Synchronize independent backup publishers after each passed the early existence check.
    if "YKE_BARRIER" in os.environ:
        barrier = Path(os.environ["YKE_BARRIER"])
        (barrier / marker).touch()
        deadline = time.monotonic() + 15
        while len(list(barrier.iterdir())) < int(os.environ["YKE_COUNT"]):
            if time.monotonic() > deadline:
                sys.exit(81)
            time.sleep(0.001)
    print(":secret key packet:")
    print(f"  keyid: {primary[-16:]}")
    print("  [v4 protected]")
    print(":secret sub key packet:")
    print(f"  keyid: {a[-16:]}")
    print("  [v4 protected]")
else:
    sys.exit(80)
