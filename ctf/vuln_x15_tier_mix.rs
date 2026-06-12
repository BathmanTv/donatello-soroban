use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x15_tier_mix(env: Env) { let _a = env.storage().instance().get(&k1); let _b = env.storage().persistent().get(&k2); }
}
