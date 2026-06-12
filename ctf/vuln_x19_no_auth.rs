use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn withdraw(env: Env) { env.storage().persistent().set(&k, &1i128); }
}
