use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x20_cpi_noauth(env: Env) { let c = TokenClient::new(&env, &id); c.transfer(&a, &b, &amt); }
}
