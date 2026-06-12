#!/usr/bin/env python3
"""Gen Stellar/Soroban CTF vuln_xNN_*.rs. Parser needs `soroban_sdk` in src +
`pub fn NAME(` + braced body. Comments stripped."""
import pathlib
OUT = pathlib.Path(__file__).parent
HEAD = "use soroban_sdk::{contract, contractimpl, Env, Address};\n#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n"

C = {
 "x1_auth_mix":   "env.foo.require_auth_for_args(&args); env.bar.require_auth();",
 "x2_auth_in_cpi":"invoke_contract(&env, &target); user.require_auth();",
 "x3_ttl_noext":  "let _v = env.storage().persistent().get(&key); env.storage().persistent().set(&key, &1);",
 "x5_xdr":        "let _x = val.to_xdr(env.clone()); let _y = ToXdr::to_xdr(val, env);",
 "x6_sign_mix":   "let a = x as i128; let b = y as u128; let _ = a;",
 "x8_timestamp":  "if env.ledger().timestamp() < deadline { panic!() }",
 "x10_upgrade":   "env.deployer().update_current_contract_wasm(new_hash);",
 "x11_event_noauth":"env.events().publish((symbol_short!(\"ev\"),), data);",
 "x15_tier_mix":  "let _a = env.storage().instance().get(&k1); let _b = env.storage().persistent().get(&k2);",
 "x16_ttl_value": "let balance = 100i128; env.storage().persistent().set(&k, &balance);",
 "x17_temp_value":"let balance = 50i128; env.storage().temporary().set(&k, &balance);",
 "x18_checkauth": "let _ = env; ()",
 "x19_no_auth":   "env.storage().persistent().set(&k, &1i128);",
 "x20_cpi_noauth":"let c = TokenClient::new(&env, &id); c.transfer(&a, &b, &amt);",
 "x21_unchecked": "let amount = 100i128; let small = amount as u32; let _ = small;",
 "x22_unbounded": "let mut v: Vec<u32> = Vec::new(&env); v.push_back(1); env.storage().persistent().set(&k, &v);",
}
_FNMAP = {"x18_checkauth": "__check_auth", "x19_no_auth": "withdraw"}
for key, body in C.items():
    xid = "X" + key.split("_")[0][1:]
    fname = _FNMAP.get(key, f"h_{key}")
    src = HEAD + f"    pub fn {fname}(env: Env) {{ {body} }}\n}}\n"
    (OUT / f"vuln_{key}.rs").write_text(src, encoding="utf-8")
print(f"generated {len(C)} stellar CTF files")
