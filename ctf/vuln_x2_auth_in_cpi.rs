use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x2_auth_in_cpi(env: Env) { invoke_contract(&env, &target); user.require_auth(); }
}
