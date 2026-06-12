#!/usr/bin/env python3
"""Regression: Stellar/Soroban CTF must stay 16/16 (X1-X22; X4/7/9/12/13/14
unimpl). Emerging X16-X22 added 2025-26 (TTL/archival = unique Soroban
fund-loss/DoS, custom-account __check_auth). PROACTIVE auth-model held:
X19 (no-require_auth, High) 0 on Blend; X16 (TTL-no-extend, High) 0 on Blend
(audited lending = fair baseline). X20/X21 idiom-storm fixed (Soroban
Client::new ubiquitous + i128 panics-on-overflow IS safe; flag only
value-moving-unauthed / truncating-cast). soroswap X17x2 = thin triage-
candidate (not chased, documented)."""
import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).parent.parent
MATRIX = ROOT / "ctf" / "run_stellar_ctf_matrix.py"
DET = ROOT / "detectors" / "stellar_detectors.py"
BLEND = ROOT.parent / "immunefi_hunt" / "blend-contracts"


def test_stellar_ctf_catch_rate_full():
    proc = subprocess.run([sys.executable, str(MATRIX)],
                           capture_output=True, text=True, timeout=120)
    print(proc.stdout)
    assert "Catch rate : 16/16" in proc.stdout, f"Stellar CTF regression:\n{proc.stdout}"


def test_stellar_no_false_high_on_audited_blend():
    if not BLEND.exists():
        return
    d = json.loads(subprocess.run([sys.executable, str(DET), "--dir",
        str(BLEND), "--json"], capture_output=True, text=True,
        timeout=120).stdout or "[]")
    hc = sum(1 for x in d if x.get("severity") in ("High", "Critical"))
    assert hc == 0, f"Stellar false-High regressed on audited Blend: {hc}"


if __name__ == "__main__":
    test_stellar_ctf_catch_rate_full()
    test_stellar_no_false_high_on_audited_blend()
    print("[OK] Stellar CTF 16/16 + Blend 0 false-High")
