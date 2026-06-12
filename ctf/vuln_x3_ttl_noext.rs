use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x3_ttl_noext(env: Env) { let _v = env.storage().persistent().get(&key); env.storage().persistent().set(&key, &1); }
}
