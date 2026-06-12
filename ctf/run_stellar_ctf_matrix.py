#!/usr/bin/env python3
"""Stellar CTF matrix. 9 detectable patterns (X4/7/9/12/13/14 unimplemented)."""
import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).parent.parent
CTF = Path(__file__).parent
DET = ROOT / "detectors" / "stellar_detectors.py"
CASES = {
 "X1": "vuln_x1_", "X2": "vuln_x2_", "X3": "vuln_x3_", "X5": "vuln_x5_",
 "X6": "vuln_x6_", "X8": "vuln_x8_", "X10": "vuln_x10_", "X11": "vuln_x11_",
 "X15": "vuln_x15_", "X16": "vuln_x16_", "X17": "vuln_x17_",
 "X18": "vuln_x18_", "X19": "vuln_x19_", "X20": "vuln_x20_",
 "X21": "vuln_x21_", "X22": "vuln_x22_", "X23": "vuln_x23_",
}


def main():
    subprocess.run([sys.executable, str(CTF / "gen_ctf.py")], capture_output=True, text=True)
    p = subprocess.run([sys.executable, str(DET), "--dir", str(CTF), "--json"],
                        capture_output=True, text=True, timeout=120)
    try:
        f = json.loads(p.stdout) if p.stdout.strip() else []
    except json.JSONDecodeError:
        print("PARSE FAIL:", p.stdout[:300], p.stderr[:200]); return 1
    by = {}
    for x in f:
        by.setdefault(x.get("pattern_id", "?"), []).append(
            (str(x.get("file", "")) + " " + str(x.get("function", ""))).replace("\\", "/"))
    caught, rows = 0, []
    for pid, sub in CASES.items():
        locs = by.get(pid, [])
        hit = any(sub in l for l in locs)
        if hit:
            caught += 1; rows.append((pid, "CAUGHT", str(len(locs))))
        else:
            rows.append((pid, "MISS", "0" if not locs else f"{len(locs)} none/{sub}"))
    print("=== Stellar CTF Catch-Rate Matrix ===")
    for pid, st, d in rows:
        print(f"  {pid} {st:7s} {d}")
    print(f"\n[*] Catch rate : {caught}/{len(CASES)} ({100*caught//len(CASES)}%)")
    return 0 if caught == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
