use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x17_temp_value(env: Env) { let balance = 50i128; env.storage().temporary().set(&k, &balance); }
}
