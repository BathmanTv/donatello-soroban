// CTF X23 -- Soroban temp storage cached across cross-contract call.
// Vulnerable: caller reads from temporary storage, then invokes another
// contract, then acts on the cached value without re-reading.
use soroban_sdk::{contractimpl, contract, Env, Symbol, Address};

#[contract]
pub struct VulnX23;

#[contractimpl]
impl VulnX23 {
    pub fn transfer_and_settle(env: Env, callee: Address, user: Address) -> u64 {
        // 1) read a temp value (e.g., a price oracle entry)
        let cached_price: u64 = env.storage().temporary().get(&Symbol::short("PR"))
            .unwrap_or(0);

        // 2) cross-contract call -- callee can mutate the same temp entry
        let _client = soroban_sdk::token::Client::new(&env, &callee);
        // simulate invoke
        env.invoke_contract::<u64>(&callee, &Symbol::short("settle"),
            soroban_sdk::vec![&env, user.to_val()]);

        // 3) act on stale cached_price (NO re-read after the cross-call)
        cached_price * 2  // BUG: caller assumes value unchanged
    }
}
