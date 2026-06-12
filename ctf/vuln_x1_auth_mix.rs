use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x1_auth_mix(env: Env) { env.foo.require_auth_for_args(&args); env.bar.require_auth(); }
}
