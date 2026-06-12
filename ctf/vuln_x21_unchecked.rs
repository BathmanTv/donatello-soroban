use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x21_unchecked(env: Env) { let amount = 100i128; let small = amount as u32; let _ = small; }
}
