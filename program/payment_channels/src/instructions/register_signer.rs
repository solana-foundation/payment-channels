//! `registerSigner` (feature `pq`): bind a typed signer's public key to its
//! SIMD-0759 address, stored for verification at `["signer-key", signer]`.

use pinocchio::{AccountView, Address, ProgramResult, error::ProgramError};

use crate::errors::PaymentChannelsError;
use crate::instructions::helpers::typed_signer::SignatureScheme;
use crate::state::signer_key::{SignerKeyHeader, find_signer_key_address, init_header};

/// Instruction discriminator byte for `registerSigner`.
pub const DISCRIMINATOR: u8 = 16;

/// Codama shape of [`RegisterSignerArgs`]: the public key runs to the end
/// of the data (its length is the scheme's).
#[cfg(feature = "idl")]
#[allow(dead_code)]
#[derive(codama::CodamaType)]
#[codama(name = "register_signer_args")]
pub struct RegisterSignerArgsWire {
    /// SIMD-0759 scheme byte (1: ML-DSA-44).
    pub scheme: u8,
    pub typed_signer_bump: u8,
    #[codama(type = bytes)]
    pub public_key: alloc::vec::Vec<u8>,
}

/// `scheme (1) || typed_signer_bump (1) || public_key (scheme's length)`.
#[derive(Debug, Clone, Copy)]
pub struct RegisterSignerArgs<'a> {
    pub scheme: SignatureScheme,
    /// Any bump that derives an off-curve address is a valid SIMD-0759
    /// signer, so the canonical one is not required; the derived address is
    /// what gets bound.
    pub typed_signer_bump: u8,
    pub public_key: &'a [u8],
}

impl<'a> RegisterSignerArgs<'a> {
    pub fn load(data: &'a [u8]) -> Result<Self, ProgramError> {
        let [scheme, typed_signer_bump, public_key @ ..] = data else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let scheme = SignatureScheme::try_from(*scheme)?;
        if public_key.len() != scheme.public_key_len() {
            return Err(ProgramError::InvalidInstructionData);
        }
        Ok(Self {
            scheme,
            typed_signer_bump: *typed_signer_bump,
            public_key,
        })
    }
}

/// Permissionless; `[rent_payer (s), signer_key (w)]`. Derives the
/// typed-signer address from scheme, public key and bump, and stores the
/// key in its account, which `allocateSignerKey` grew to full length earlier
/// in the transaction. ML-DSA-44 preparation costs ~1.09M CU, and its
/// 1,312-byte key needs a version-1 or version-2 transaction.
pub fn process(
    program_id: &Address,
    accounts: &mut [AccountView],
    args: &RegisterSignerArgs<'_>,
) -> ProgramResult {
    let [rent_payer, signer_key] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !rent_payer.is_signer() {
        return Err(PaymentChannelsError::MissingRequiredSignature.into());
    }
    let signer = args
        .scheme
        .derive_address(args.public_key, args.typed_signer_bump)?;
    let (expected_key_address, bump) = find_signer_key_address(&signer, program_id);
    if signer_key.address() != &expected_key_address || !signer_key.owned_by(program_id) {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }

    let mut data = signer_key.try_borrow_mut()?;
    if data.len() != SignerKeyHeader::account_len(args.scheme) {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }
    let stored = init_header(
        &mut data,
        args.scheme,
        bump,
        args.typed_signer_bump,
        &signer,
    )?;
    args.scheme.prepare(args.public_key, stored)
}
