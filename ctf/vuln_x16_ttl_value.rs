use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x16_ttl_value(env: Env) { let balance = 100i128; env.storage().persistent().set(&k, &balance); }
}
