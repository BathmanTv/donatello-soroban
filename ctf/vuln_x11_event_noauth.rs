use soroban_sdk::{contract, contractimpl, Env, Address};
#[contract]
pub struct C;
#[contractimpl]
impl C {
    pub fn h_x11_event_noauth(env: Env) { env.events().publish((symbol_short!("ev"),), data); }
}
