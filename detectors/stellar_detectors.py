#!/usr/bin/env python3
"""slither_stellar — Soroban detectors (X1-X15)."""
import argparse, os, re, sys, json
from dataclasses import dataclass, field
from typing import Dict


@dataclass
class Fn:
    name: str
    body: str
    line: int


@dataclass
class File:
    path: str
    fns: dict = field(default_factory=dict)


def parse(root):
    files = {}
    for dp, _, fns in os.walk(root):
        parts = set(os.path.normpath(dp).replace("\\", "/").lower().split("/"))
        if parts & {"target", ".git", "__pycache__",
                    # 2026-06-08 Templar X19 storm fix: skip test-only dirs
                    "tests", "integration-tests"}:
            continue
        for fn in fns:
            if not fn.endswith(".rs"):
                continue
            # 2026-06-08: skip Rust test files (Templar 5× X19 FP)
            fn_low = fn.lower()
            if fn_low in ("tests.rs", "test.rs") or \
                    fn_low.endswith("_test.rs") or \
                    fn_low.endswith("_tests.rs"):
                continue
            full = os.path.join(dp, fn)
            try:
                src = open(full, encoding="utf-8").read()
            except Exception: continue
            if "soroban_sdk" not in src and "#[contract]" not in src:
                continue
            src_clean = re.sub(r"//[^\n]*", "", src)
            f = File(path=full)
            for fm in re.finditer(r"pub\s+fn\s+(\w+)\s*\(", src_clean):
                fname = fm.group(1)
                line = src_clean[:fm.start()].count("\n") + 1
                body_start = src_clean.find("{", fm.end())
                body = ""
                if body_start > 0:
                    depth = 0
                    i = body_start
                    while i < len(src_clean):
                        c = src_clean[i]
                        if c == "{": depth += 1
                        elif c == "}":
                            depth -= 1
                            if depth == 0:
                                body = src_clean[body_start:i+1]
                                break
                        i += 1
                f.fns[fname] = Fn(name=fname, body=body, line=line)
            files[full] = f
    return files


def _F(path, fn, pid, name, sev, rat):
    return {"pattern_id": pid, "name": name, "severity": sev,
            "function": fn.name, "file": path, "line": fn.line, "rationale": rat}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--dir", required=True)
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    files = parse(a.dir)
    findings = []
    for path, f in files.items():
        for fname, fn in f.fns.items():
            b = fn.body
            # X1 auth confusion
            if ".require_auth_for_args" in b and ".require_auth(" in b:
                findings.append(_F(path, fn, "X1", "Auth mix args+plain", "Medium", "Choose specific auth"))
            # X2 cross-contract auth scope : only flag invoke-BEFORE-auth
            if "invoke_contract" in b and "require_auth" in b:
                inv_idx = b.find("invoke_contract")
                auth_idx = b.find("require_auth")
                if inv_idx < auth_idx:
                    findings.append(_F(path, fn, "X2", "Auth in CPI (after invoke)", "Medium", "Verify auth before invoke_contract"))
            # X3 TTL no extend
            if "storage().persistent()" in b and "extend_ttl" not in b:
                findings.append(_F(path, fn, "X3", "TTL no extend", "Low", "Add extend_ttl calls"))
            # X5 XDR
            if "ToXdr" in b or "FromXdr" in b:
                findings.append(_F(path, fn, "X5", "XDR codec", "Informational", "Verify schema version"))
            # X6 i128 vs u128 : only flag when both i128 AND u128 mix in same fn
            if re.search(r"as\s+i128", b) and re.search(r"as\s+u128", b):
                findings.append(_F(path, fn, "X6", "i128/u128 sign mix", "Low", "Verify sign handling"))
            # X8 timestamp : flag only when used in deadline/expiry compare (security-critical)
            if "ledger().timestamp" in b and re.search(r"timestamp\(\)\s*[<>]=?|[<>]=?\s*[a-z_]*timestamp", b):
                findings.append(_F(path, fn, "X8", "ledger timestamp compare", "Low", "Prefer sequence for finality on deadline checks"))
            # X10 upgrade no multisig
            if "update_current_contract_wasm" in b or "set_code" in b:
                findings.append(_F(path, fn, "X10", "Contract upgrade", "Medium", "Multisig + timelock"))
            # X11 event topic injection : only flag emit-without-auth (auth-before-publish = OK)
            if "env.events().publish" in b and "require_auth" not in b:
                findings.append(_F(path, fn, "X11", "Event publish no auth", "Low", "Add require_auth before emit"))
            # X14 fee bump (hard to detect statically)
            # X15 storage tier mix
            if "storage().instance()" in b and "storage().persistent()" in b:
                findings.append(_F(path, fn, "X15", "Storage tier mix", "Low", "Document tier per key"))

            # ===== X16-X22 emerging 2025-26 Soroban (TTL/archival = the
            # unique Soroban fund-loss/DoS class; custom-account __check_auth).
            # PROACTIVE auth-model (institutionalized): require_auth /
            # require_auth_for_args / stored-admin-compare / __check_auth
            # context = auth, recognised BEFORE breadth (no over-broad storm).
            authed = bool(re.search(
                r"require_auth(_for_args)?\s*\(|\.require_auth|admin\s*==|"
                r"==\s*admin|read_admin|get_admin|Self::admin|is_admin|"
                r"check_admin|__check_auth|assert\s*\(|panic_with_error|"
                # 2026-06-08 Templar share-token / blend-adapter / governance
                # helper-delegated auth idiom (same FP family as EVM-E30,
                # AA-A3, polkadot-Q1, clarity-K1, solana-S31): helper named
                # require_admin / require_*_admin / ensure_admin / assert_admin
                # / check_authorized — the dominant Soroban auth pattern.
                r"require_admin\w*\s*\(|require_authorized\s*\(|"
                r"require_owner\s*\(|require_\w*_admin\s*\(|"
                r"ensure_admin\s*\(|ensure_authorized\s*\(|"
                r"assert_admin\s*\(|check_authorized\s*\(", b))
            persists_value = bool(re.search(
                r"storage\(\)\.persistent\(\)[^;]*\.(set|update)\s*\(", b)) and \
                bool(re.search(r"balance|amount|deposit|share|reserve|total|"
                               r"position|debt|collateral", b, re.I))

            # X16 persistent value write without TTL extension (archival ->
            # permanent fund/state loss = the canonical Soroban bug)
            if persists_value and "extend_ttl" not in b and \
               "bump" not in b and "extend_persistent" not in b:
                findings.append(_F(path, fn, "X16",
                    "Persistent balance/value write without extend_ttl",
                    "High",
                    "value-bearing persistent entry stored with no "
                    "extend_ttl/bump; on TTL expiry the entry is archived "
                    "-> funds/state permanently inaccessible."))

            # X17 temporary storage holding value (expires fast -> loss)
            if re.search(r"storage\(\)\.temporary\(\)[^;]*\.set\s*\(", b) and \
               re.search(r"balance|amount|deposit|share|owner|allowance|"
                         r"position", b, re.I):
                findings.append(_F(path, fn, "X17",
                    "Value/ownership in temporary storage", "High",
                    "balance/ownership stored in temporary storage which "
                    "expires quickly -> state/fund loss after TTL."))

            # X18 custom-account __check_auth without real verification
            if fname == "__check_auth":
                if not re.search(
                        r"verify|ed25519|secp256|recover|Signature|sig\b|"
                        r"nonce|hash|crypto\(\)|require_auth|"
                        r"signature_payload|auth_context", b):
                    findings.append(_F(path, fn, "X18",
                        "Custom account __check_auth without signature/"
                        "nonce verification", "Critical",
                        "__check_auth does not verify a signature / nonce / "
                        "auth-context -> arbitrary transaction authorization."))

            # X19 public state-mutating fn with no auth (proactive-auth gate)
            mutates = bool(re.search(
                r"storage\(\)\.(persistent|instance|temporary)\(\)[^;]*"
                r"\.(set|update|remove)\s*\(", b))
            priv = re.search(r"^(set_|update_|configure|pause|mint|burn|"
                             r"withdraw|deposit|transfer|set_admin|upgrade|"
                             r"init\w*|claim|swap|borrow|repay|liquidat)",
                             fname)
            if mutates and priv and not authed and \
               fname not in ("constructor",):
                findings.append(_F(path, fn, "X19",
                    "State-mutating fn without require_auth", "High",
                    fname + " writes storage + privileged-named with no "
                    "require_auth / admin check (Soroban access-control)."))

            # X20 cross-contract VALUE-moving call without auth. Generated
            # XxxClient::new is the ubiquitous Soroban idiom (reads/internal) —
            # institutionalized: flag only a value-moving sub-call in a fn that
            # is itself unauthed (idiom-storm fix, Cairo-C50/Solana-S39 class).
            if re.search(r"invoke_contract|\w*Client::new\s*\(", b) and \
               re.search(r"\.\s*(transfer|transfer_from|withdraw|deposit|mint|"
                         r"burn|send|move|borrow|repay)\s*\(", b) and \
               not authed and \
               not re.search(r"authorize_\w*|with_auth|set_auths|"
                             r"InvokerContractAuth|require_auth", b):
                findings.append(_F(path, fn, "X20",
                    "Cross-contract value transfer without auth-context",
                    "Medium",
                    "a value-moving cross-contract call in an unauthed fn "
                    "with no auth-context; sub-invocation may run "
                    "unauthorized."))

            # X21 amount TRUNCATION / wrapping. Raw i128 +/-/* in Soroban
            # PANICS on overflow = safe fail-stop (NOT a bug — institutionalized
            # idiom-storm fix, cf Cairo bare-unwrap). Real bug = truncating
            # `as iN`/`as uN` cast or explicit wrapping_ on an amount.
            if re.search(r"\b\w*(amount|balance|total|share|reserve)\w*\s*"
                         r"\bas\s+[ui](8|16|32|64)\b|"
                         r"\.wrapping_(add|sub|mul)\s*\(|"
                         r"as\s+u32\s*[^;]*\b(amount|balance)", b, re.I):
                findings.append(_F(path, fn, "X21",
                    "Amount truncating cast / wrapping arithmetic", "Medium",
                    "`as uN`/wrapping_ on an amount silently truncates/wraps "
                    "(raw i128 +/-/* safely panics; the cast does not)."))

            # X22 unbounded Map/Vec persisted (archival-cost / DoS)
            if re.search(r"(Map|Vec)<[^>]+>", b) and \
               re.search(r"storage\(\)\.(persistent|instance)\(\)[^;]*\.set",
                         b) and \
               re.search(r"\.push_back\s*\(|\.set\s*\(\s*\w+\s*,|for\s+\w+\s+in",
                         b) and \
               not re.search(r"\.len\(\)\s*[<>]|MAX_|require\w*\([^;]*len|"
                             r"assert\s*\([^;]*len", b):
                findings.append(_F(path, fn, "X22",
                    "Unbounded Map/Vec in persistent storage", "Low",
                    "growing a Map/Vec stored persistently with no size cap "
                    "-> archival cost blow-up / write DoS."))

            # X23 emerging 2026: temporary-storage value cached across an
            # auth-yielding cross-contract call (env.invoke_contract / .into()
            # on another client) without re-reading after the call. Soroban
            # `temporary` storage entries can be MUTATED by the called
            # contract via env.storage().temporary().set(...) on a value the
            # caller assumes is unchanged -- read-after-cross-call invariant
            # is a known Soroban footgun (Phoenix v2 audit Dec 2024).
            if re.search(r"env\.storage\(\)\.temporary\(\)\.get|"
                         r"storage\.temporary\(\)\.get|"
                         r"TempStore|temporary_storage\.get", b):
                # find a cross-contract invocation after the get
                m_get = re.search(r"\.temporary\(\)\.get\s*\(", b)
                if m_get:
                    after = b[m_get.end():]
                    if re.search(r"invoke_contract|::new\s*\([^)]*env\.|"
                                 r"Client::new\s*\(|cross_contract|"
                                 r"\.try_invoke\b", after):
                        # cached but no re-read after
                        if not re.search(r"\.temporary\(\)\.get\s*\(",
                                         after[200:]):
                            findings.append(_F(path, fn, "X23",
                                "Soroban temp value cached across cross-call",
                                "High",
                                "temporary-storage value read once then "
                                "consumed AFTER a cross-contract invocation; "
                                "the called contract can mutate the same "
                                "temporary entry and the caller acts on a "
                                "stale local copy. Re-read after every "
                                "cross-call or use persistent storage with "
                                "explicit version."))

    if a.json:
        print(json.dumps(findings, indent=2))
    else:
        from collections import Counter
        print(f"[*] {len(findings)} findings ; pat={dict(Counter(x['pattern_id'] for x in findings))}")
    return 0 if not findings else 1

if __name__ == "__main__":
    sys.exit(main())
