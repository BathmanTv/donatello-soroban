use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x8_timestamp(env: Env) { if env.ledger().timestamp() < deadline { panic!() } }
}
