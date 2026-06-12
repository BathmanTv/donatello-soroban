# Donatello — Soroban static linter

A deterministic static-analysis kit for **Soroban** (Stellar) smart contracts. Specialized in the
**Soroban-native fund-loss classes** that general tools and many auditors don't model — above all
the **TTL / archival** class that is unique to Soroban's storage model.

## Why Soroban needs its own linter

Soroban removes some EVM bug classes by design (no reentrancy), but introduces its own:

- **TTL / archival of persistent state.** A value-bearing persistent entry that isn't TTL-extended
  is **archived on expiry → funds/state become permanently inaccessible.** Catastrophic, easy to
  miss, and has no analog on EVM.
- **`require_auth` / custom-account `__check_auth`** authorization gaps.
- **Saturating-vs-checked arithmetic** and floor-rounding precision in value math.
- **Temporary-storage misuse** holding value that expires.

There is no Slither for Soroban. This kit is a fast, deterministic, CI-ready linter focused on
exactly these classes.

## What it detects

| ID | Class |
|----|-------|
| X16 | Persistent value write without `extend_ttl` — **the archival fund-loss class** |
| X17 | Value/ownership held in temporary storage (expires → loss) |
| X18 | Custom-account `__check_auth` without signature/nonce verification (Critical) |
| X19 | State-mutating fn without `require_auth` |
| X20–X23 | Soroban CPI/auth, integer truncation, unbounded-loop classes |
| X1–X15 | Auth mixing, cross-contract auth ordering, storage-tier misuse, event/auth, etc. |

17 rules total, **CTF-validated 17/17**.

## Precision is the point

A linter that cries wolf is worse than none. Every rule is gated against the recurring
false-positive idioms, so it does not storm on well-written Soroban:

- **Helper-delegated auth** — `require_admin(&env, &caller)`, `require_authorized(...)` recognized
  as authorization, not flagged as missing.
- **Macro-gated auth** — `#[only_owner]` and friends.
- **Cross-function TTL extension** — recognizes when a key written in one function is TTL-extended
  in the contract's central refresh path (the most common false-positive on real oracle/AMM code).

FP-sanity-checked against audited production Soroban (Blend, Soroswap). A clean scan is reported
honestly as `PATTERN-ONLY` — the kit surfaces leads, it does not replace a manual audit.

## Usage

```bash
python detectors/stellar_detectors.py --dir path/to/soroban/repo            # summary
python detectors/stellar_detectors.py --dir path/to/soroban/repo --json     # findings JSON
```

## Design

- **Deterministic.** Pure pattern + AST, no LLM in the analysis loop. Milliseconds; free to re-run
  over every commit.
- **Honest verdicts.** Never reports a clean scan as a proven audit.

## Status

Part of Donatello (a 24-ecosystem, 322-detector static-analysis suite). The Soroban kit is the
focus of ongoing open-source work — issues and real-world false-positive reports welcome.

*Not a substitute for a professional audit. Findings are leads for manual verification. MIT
licensed.*
