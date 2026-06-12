use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x22_unbounded(env: Env) { let mut v: Vec<u32> = Vec::new(&env); v.push_back(1); env.storage().persistent().set(&k, &v); }
}
