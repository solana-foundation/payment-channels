//! Solana payment channels program.
//!
//! Unidirectional payment channels over SPL Token and Token-2022, built on
//! Pinocchio. Codama drives IDL + client generation.

#![no_std]

#[cfg(all(feature = "no-entrypoint", not(target_os = "solana")))]
extern crate std;

#[cfg(feature = "idl")]
extern crate alloc;

#[cfg(all(feature = "idl", target_os = "solana"))]
compile_error!("the `idl` feature is host-only; do not enable it for SBF builds");

use pinocchio::{AccountView, Address, ProgramResult};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
#[cfg(any(not(feature = "no-entrypoint"), target_os = "solana"))]
pinocchio::no_allocator!();
#[cfg(any(not(feature = "no-entrypoint"), target_os = "solana"))]
pinocchio::nostd_panic_handler!();

pub mod constants;
pub use constants::*;

pub mod errors;
pub use errors::*;

pub mod event_engine;
pub mod events;

pub mod instructions;
pub use instructions::helpers::ed25519;
pub use instructions::*;

pub mod state;
pub use state::*;

mod hook_guard;
pub mod hooks;

// Program id of the channel being built (Solex.toml, `SOLEX_CHANNEL`).
solex::declare_id!();

// The `pq` feature (the `pq` channel, edgenet only) is a deployment of its
// own for SIMD-0759 typed signers: `settle` and `settleAndSeal` take a typed
// voucher (scheme byte and signature in the instruction data) instead of an
// Ed25519 precompile instruction, `allocateSignerKey` / `registerSigner`
// store the signer's key, and `settleMetered` accepts a cached or inline cap. No Ed25519
// voucher path remains, by design: it is a new address with no Ed25519
// channels to stay compatible with.
//
// The V2 lifecycle-hook instructions are the `hooks` Cargo feature, enabled
// on the `canary` channel by Solex.toml. A `stable` build has no dispatch
// arm, variant or discriminator for them; `solex features` shows the whole
// feature as one row.
#[cfg_attr(feature = "no-entrypoint", allow(dead_code))]
fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    // Check all supplied channel accounts, including aliases. Internal operation
    // code can load guarded state, but no callback may start another entrypoint.
    hooks::check_entry(accounts)?;
    match PaymentChannelsInstruction::from_bytes(instruction_data)? {
        PaymentChannelsInstruction::Open(args) => open::process(program_id, accounts, &args),
        #[cfg(feature = "hooks")]
        PaymentChannelsInstruction::OpenWithHooks(args) => {
            open::process(program_id, accounts, &args)
        }
        #[cfg(feature = "hooks")]
        PaymentChannelsInstruction::TopUpWithHooks(args) => {
            top_up::process_with_hooks(program_id, accounts, args)
        }
        #[cfg(feature = "hooks")]
        PaymentChannelsInstruction::DistributeWithHooks(args) => {
            distribute::process_with_hooks(program_id, accounts, &args)
        }
        #[cfg(feature = "hooks")]
        PaymentChannelsInstruction::WithdrawPayerWithHooks => {
            withdraw_payer::process_with_hooks(program_id, accounts)
        }
        #[cfg(not(feature = "pq"))]
        PaymentChannelsInstruction::Settle => settle::process(program_id, accounts),
        #[cfg(feature = "pq")]
        PaymentChannelsInstruction::SettleTyped(typed) => {
            settle::process_typed(program_id, accounts, &typed)
        }
        PaymentChannelsInstruction::TopUp(args) => top_up::process(program_id, accounts, args),
        #[cfg(not(feature = "pq"))]
        PaymentChannelsInstruction::SettleAndSeal(args) => {
            settle_and_seal::process(program_id, accounts, args)
        }
        #[cfg(feature = "pq")]
        PaymentChannelsInstruction::SettleAndSealTyped(args) => {
            settle_and_seal::process_typed(program_id, accounts, &args)
        }
        PaymentChannelsInstruction::RequestClose => request_close::process(program_id, accounts),
        PaymentChannelsInstruction::Seal => seal::process(program_id, accounts),
        PaymentChannelsInstruction::Distribute(args) => {
            distribute::process(program_id, accounts, &args)
        }
        PaymentChannelsInstruction::WithdrawPayer => withdraw_payer::process(program_id, accounts),
        PaymentChannelsInstruction::Reclaim => reclaim::process(program_id, accounts),
        #[cfg(not(feature = "pq"))]
        PaymentChannelsInstruction::SettleMetered => settle_metered::process(program_id, accounts),
        #[cfg(feature = "pq")]
        PaymentChannelsInstruction::SettleMeteredTyped(data) => {
            pq_metered::settle(program_id, accounts, data)
        }
        #[cfg(feature = "pq")]
        PaymentChannelsInstruction::StoreMeteredCap(data) => {
            pq_metered::store(program_id, accounts, data)
        }
        #[cfg(feature = "pq")]
        PaymentChannelsInstruction::CloseMeteredCap => pq_metered::close(program_id, accounts),
        PaymentChannelsInstruction::EmitEvent => emit_event::process(program_id, accounts),
        #[cfg(feature = "pq")]
        PaymentChannelsInstruction::AllocateSignerKey(args) => {
            allocate_signer_key::process(program_id, accounts, args)
        }
        #[cfg(feature = "pq")]
        PaymentChannelsInstruction::RegisterSigner(args) => {
            register_signer::process(program_id, accounts, &args)
        }
    }
}
