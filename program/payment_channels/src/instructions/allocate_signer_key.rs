//! `allocateSignerKey` (feature `pq`): create or grow a signer's key account
//! toward its scheme's full length, ahead of `registerSigner`.
//!
//! An instruction can grow an account by at most 10 KiB (the runtime's
//! `MAX_PERMITTED_DATA_INCREASE`), whether through a System Program CPI or a
//! resize, and an ML-DSA-44 key account is 20,584 bytes. So registration is
//! `allocate` repeated [`allocate_calls`] times, then `register`, in one
//! transaction.

use core::mem::size_of;
use pinocchio::{
    AccountView, Address, ProgramResult, Resize,
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{Sysvar, rent::Rent},
};
use pinocchio_system::instructions::{Allocate, Assign, Transfer as SystemTransfer};

use crate::errors::PaymentChannelsError;
use crate::instructions::helpers::typed_signer::{SYSTEM_PROGRAM_ID, SignatureScheme};
use crate::state::signer_key::{SIGNER_KEY_SEED, SignerKeyHeader, find_signer_key_address};
use crate::state::{Transmutable, load};

/// Instruction discriminator byte for `allocateSignerKey`.
pub const DISCRIMINATOR: u8 = 15;

/// Growth per call: the runtime's per-instruction limit on account growth
/// (`MAX_PERMITTED_DATA_INCREASE`, 10 KiB, in solana-account-view).
pub const ALLOCATE_STEP_LEN: usize = 10 * 1024;

/// Calls a full allocation for `scheme` takes.
pub const fn allocate_calls(scheme: SignatureScheme) -> usize {
    SignerKeyHeader::account_len(scheme).div_ceil(ALLOCATE_STEP_LEN)
}

const _: () = assert!(allocate_calls(SignatureScheme::MlDsa44) == 3);

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "idl", derive(codama::CodamaType))]
pub struct AllocateSignerKeyArgs {
    /// The typed-signer address whose key account this is (a PDA seed).
    pub signer: Address,
    /// [`SignatureScheme`] byte; sets the full length.
    pub scheme: u8,
}

unsafe impl Transmutable for AllocateSignerKeyArgs {
    const LEN: usize = size_of::<Self>();
}

impl AllocateSignerKeyArgs {
    pub fn load(data: &[u8]) -> Result<&Self, ProgramError> {
        if data.len() != Self::LEN {
            return Err(ProgramError::InvalidInstructionData);
        }
        unsafe { load::<Self>(data) }
    }
}

/// Permissionless; `[rent_payer (s, w), signer_key (w), system_program]`.
/// Growing an account nobody registers only costs whoever paid its rent.
pub fn process(
    program_id: &Address,
    accounts: &mut [AccountView],
    args: &AllocateSignerKeyArgs,
) -> ProgramResult {
    let [rent_payer, signer_key, system_program] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !rent_payer.is_signer() {
        return Err(PaymentChannelsError::MissingRequiredSignature.into());
    }
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let scheme = SignatureScheme::try_from(args.scheme)?;
    let (expected, bump) = find_signer_key_address(&args.signer, program_id);
    if signer_key.address() != &expected {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }

    let full_len = SignerKeyHeader::account_len(scheme);
    let current_len = signer_key.data_len();
    if current_len >= full_len {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }
    let new_len = (current_len + ALLOCATE_STEP_LEN).min(full_len);
    assert!(new_len > current_len && new_len - current_len <= ALLOCATE_STEP_LEN);

    let min_rent = Rent::get()?.try_minimum_balance(new_len)?;
    let pending = min_rent.saturating_sub(signer_key.lamports());
    if pending > 0 {
        SystemTransfer {
            from: rent_payer,
            to: signer_key,
            lamports: pending,
        }
        .invoke()?;
    }

    if signer_key.owned_by(program_id) {
        // Registration sets the discriminator; a registered key never grows.
        if signer_key.try_borrow()?.first() != Some(&0) {
            return Err(PaymentChannelsError::SignerKeyInvalid.into());
        }
        return signer_key.resize(new_len);
    }
    if current_len != 0 {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }
    let bump_byte = [bump];
    let seeds = [
        Seed::from(SIGNER_KEY_SEED),
        Seed::from(args.signer.as_ref()),
        Seed::from(bump_byte.as_ref()),
    ];
    let signers = [Signer::from(&seeds)];
    Allocate {
        account: signer_key,
        space: new_len as u64,
    }
    .invoke_signed(&signers)?;
    Assign {
        account: signer_key,
        owner: program_id,
    }
    .invoke_signed(&signers)
}
