//! Registered voucher signer key (feature `pq`).
//!
//! A typed signer's address is 32 bytes, so it fits every existing seed and
//! field, but it does not carry the public key a verifier needs. This account
//! carries it, stored in the form its scheme verifies fastest (ML-DSA-44: the
//! prepared key, ~261k CU per signature against ~1.33M CU from the raw key).
//!
//! One account per signer, at `["signer-key", signer]`, shared by every
//! channel that names the signer as `authorized_signer`. Registration is
//! permissionless: the address commits to scheme and public key, so whoever
//! registers can only register the key the address already names.

use core::mem::size_of;
use pinocchio::{AccountView, Address, account::Ref, error::ProgramError};

use crate::errors::PaymentChannelsError;
use crate::instructions::helpers::typed_signer::SignatureScheme;
use crate::state::common::AccountDiscriminator;
use crate::state::{Transmutable, load, load_mut};

/// PDA seed prefix of the signer key account.
pub const SIGNER_KEY_SEED: &[u8] = b"signer-key";

/// Layout version stamped at registration.
pub const SIGNER_KEY_VERSION: u8 = 1;

/// Fixed header in front of the stored key.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SignerKeyHeader {
    /// [`AccountDiscriminator::SignerKey`]; zero until registration.
    pub discriminator: u8,
    /// [`SIGNER_KEY_VERSION`].
    pub version: u8,
    /// [`SignatureScheme`] byte.
    pub scheme: u8,
    /// Canonical bump of this account's PDA.
    pub bump: u8,
    /// Bump of the typed-signer address, as registered.
    pub typed_signer_bump: u8,
    /// Keeps the stored key 8-byte aligned in account data
    /// (`PreparedVerifyingKey::ref_from_bytes` needs 4).
    pub reserved: [u8; 3],
    /// The typed-signer address this key verifies for.
    pub signer: Address,
}

unsafe impl Transmutable for SignerKeyHeader {
    const LEN: usize = size_of::<Self>();
}

const _: () = assert!(SignerKeyHeader::LEN == 40);
const _: () = assert!(SignerKeyHeader::LEN % 8 == 0);

impl SignerKeyHeader {
    /// Account length for `scheme`: header plus stored key.
    pub const fn account_len(scheme: SignatureScheme) -> usize {
        Self::LEN + scheme.stored_key_len()
    }
}

/// Read-only view of a registered signer key.
pub struct SignerKey<'a> {
    data: Ref<'a, [u8]>,
    scheme: SignatureScheme,
}

impl<'a> SignerKey<'a> {
    /// Load a registered key account. Checks owner, discriminator, version
    /// and that the length matches the scheme; the caller checks
    /// [`Self::signer`] against what it expects.
    pub fn from_account(account: &'a AccountView) -> Result<Self, ProgramError> {
        if !account.owned_by(&crate::ID) {
            return Err(PaymentChannelsError::SignerKeyInvalid.into());
        }
        let data = account.try_borrow()?;
        if data.len() < SignerKeyHeader::LEN {
            return Err(PaymentChannelsError::SignerKeyInvalid.into());
        }
        let header = unsafe { load::<SignerKeyHeader>(&data[..SignerKeyHeader::LEN]) }?;
        if header.discriminator != AccountDiscriminator::SignerKey as u8
            || header.version != SIGNER_KEY_VERSION
        {
            return Err(PaymentChannelsError::SignerKeyInvalid.into());
        }
        let scheme = SignatureScheme::try_from(header.scheme)?;
        if data.len() != SignerKeyHeader::account_len(scheme) {
            return Err(PaymentChannelsError::SignerKeyInvalid.into());
        }
        Ok(Self { data, scheme })
    }

    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    pub fn signer(&self) -> &Address {
        // SAFETY: `from_account` checked the length.
        let header = unsafe { load::<SignerKeyHeader>(&self.data[..SignerKeyHeader::LEN]) }
            .expect("header length checked at load");
        &header.signer
    }

    /// The stored key, in the form [`SignatureScheme::verify`] reads.
    pub fn stored_key(&self) -> &[u8] {
        &self.data[SignerKeyHeader::LEN..]
    }
}

/// Write the header into an allocated, unregistered key account; returns
/// the stored-key region for the caller to fill.
pub fn init_header<'a>(
    data: &'a mut [u8],
    scheme: SignatureScheme,
    bump: u8,
    typed_signer_bump: u8,
    signer: &Address,
) -> Result<&'a mut [u8], ProgramError> {
    if data.len() != SignerKeyHeader::account_len(scheme) {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }
    let (header_bytes, stored) = data.split_at_mut(SignerKeyHeader::LEN);
    let header = unsafe { load_mut::<SignerKeyHeader>(header_bytes) }?;
    if header.discriminator != 0 {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }
    header.discriminator = AccountDiscriminator::SignerKey as u8;
    header.version = SIGNER_KEY_VERSION;
    header.scheme = scheme as u8;
    header.bump = bump;
    header.typed_signer_bump = typed_signer_bump;
    header.reserved = [0; 3];
    header.signer = *signer;
    Ok(stored)
}

/// PDA of the key account for `signer` under `program_id`.
pub fn find_signer_key_address(signer: &Address, program_id: &Address) -> (Address, u8) {
    Address::find_program_address(&[SIGNER_KEY_SEED, signer.as_ref()], program_id)
}
