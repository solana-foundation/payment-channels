//! Typed voucher verification (feature `pq`).
//!
//! There is no precompile for post-quantum schemes to read back through the
//! Instructions sysvar, so the voucher and its signature ride in the
//! instruction data and are verified here against the channel signer's
//! registered key:
//!
//! ```text
//! typed_voucher = message || scheme (1) || signature (scheme's length)
//! ```
//!
//! The message is the same 50-byte ordinary voucher, 82-byte cap, or
//! 50-byte claim used in the Ed25519 deployment. A metered pair carries
//! two consecutive typed vouchers with different magic bytes.
//! Domain separation comes from the signing context,
//! [`VOUCHER_CONTEXT_PREFIX`] followed by this program's id: a transaction
//! signature from the same key uses the signer address as context
//! (SIMD-0759), so a voucher never verifies as a transaction or the other way
//! round, and a voucher for one deployment never verifies on another.

use pinocchio::{AccountView, Address, error::ProgramError};

use super::typed_signer::SignatureScheme;
use super::voucher::validate_v1_voucher;
use crate::errors::PaymentChannelsError;
use crate::instructions::{
    CAP_VOUCHER_MAGIC, CLAIM_VOUCHER_MAGIC, CapVoucherArgs, ClaimVoucherArgs, VOUCHER_MAGIC,
    VoucherArgs,
};
use crate::state::channel::Channel;
use crate::state::signer_key::SignerKey;
use crate::state::{Transmutable, load};

/// First part of the signing context of every voucher; the program id follows.
pub const VOUCHER_CONTEXT_PREFIX: &[u8] = b"solana-payment-channels:voucher:v1";

/// Length of the full context: prefix, then the 32-byte program id.
pub const VOUCHER_CONTEXT_LEN: usize = VOUCHER_CONTEXT_PREFIX.len() + 32;

// FIPS 204 caps the context at 255 bytes.
const _: () = assert!(VOUCHER_CONTEXT_LEN <= 255);

/// The context `program_id`'s vouchers are signed under.
pub fn voucher_context(program_id: &Address) -> [u8; VOUCHER_CONTEXT_LEN] {
    let mut context = [0u8; VOUCHER_CONTEXT_LEN];
    let (prefix, id) = context.split_at_mut(VOUCHER_CONTEXT_PREFIX.len());
    prefix.copy_from_slice(VOUCHER_CONTEXT_PREFIX);
    id.copy_from_slice(program_id.as_ref());
    context
}

/// Codama shape of [`TypedVoucherArgs`]: the voucher, the scheme byte, then the
/// signature to the end of the data (its length is the scheme's).
#[cfg(feature = "idl")]
#[allow(dead_code)]
#[derive(codama::CodamaType)]
#[codama(name = "typed_voucher_args")]
pub struct TypedVoucherArgsWire {
    pub voucher: VoucherArgs,
    /// SIMD-0759 scheme byte (1: ML-DSA-44).
    pub scheme: u8,
    #[codama(type = bytes)]
    pub signature: alloc::vec::Vec<u8>,
}

/// A typed voucher as carried in instruction data, length-checked against
/// its scheme.
#[derive(Debug, Clone, Copy)]
pub struct TypedVoucherArgs<'a, T = VoucherArgs> {
    pub voucher: &'a T,
    pub message: &'a [u8],
    pub scheme: SignatureScheme,
    pub signature: &'a [u8],
}

impl<'a> TypedVoucherArgs<'a> {
    pub fn load(data: &'a [u8]) -> Result<Self, ProgramError> {
        Self::exact(data, VOUCHER_MAGIC)
    }
}

impl<'a> TypedVoucherArgs<'a, CapVoucherArgs> {
    pub(crate) fn cap(data: &'a [u8]) -> Result<(Self, &'a [u8]), ProgramError> {
        Self::split(data, CAP_VOUCHER_MAGIC)
    }
}

impl<'a> TypedVoucherArgs<'a, ClaimVoucherArgs> {
    pub(crate) fn claim(data: &'a [u8]) -> Result<Self, ProgramError> {
        Self::exact(data, CLAIM_VOUCHER_MAGIC)
    }
}

impl<'a, T: Transmutable> TypedVoucherArgs<'a, T> {
    fn exact(data: &'a [u8], magic: [u8; 2]) -> Result<Self, ProgramError> {
        let (signed, rest) = Self::split(data, magic)?;
        if !rest.is_empty() {
            return Err(PaymentChannelsError::TypedVoucherMalformed.into());
        }
        Ok(signed)
    }

    // Only the three byte-array voucher layouts above call this parser.
    fn split(data: &'a [u8], magic: [u8; 2]) -> Result<(Self, &'a [u8]), ProgramError> {
        let (message, rest) = data
            .split_at_checked(T::LEN)
            .ok_or(PaymentChannelsError::TypedVoucherMalformed)?;
        let (scheme, signature) = rest
            .split_first()
            .ok_or(PaymentChannelsError::TypedVoucherMalformed)?;
        let scheme = SignatureScheme::try_from(*scheme)?;
        let (signature, tail) = signature
            .split_at_checked(scheme.signature_len())
            .ok_or(PaymentChannelsError::TypedVoucherMalformed)?;
        if !message.starts_with(&magic) {
            return Err(PaymentChannelsError::VoucherBadMagic.into());
        }
        // SAFETY: the private callers use only alignment-one, all-bit-pattern layouts.
        let voucher = unsafe { load::<T>(message) }?;
        Ok((
            Self {
                voucher,
                message,
                scheme,
                signature,
            },
            tail,
        ))
    }

    pub(crate) fn verify(
        &self,
        program_id: &Address,
        key: &SignerKey<'_>,
    ) -> Result<(), ProgramError> {
        if key.scheme() != self.scheme {
            return Err(PaymentChannelsError::UnsupportedSignatureScheme.into());
        }
        self.scheme.verify(
            key.stored_key(),
            self.message,
            &voucher_context(program_id),
            self.signature,
        )
    }
}

/// Verify a typed voucher against the channel and its registered signer
/// key. Returns the new watermark.
pub fn verify_typed_voucher(
    program_id: &Address,
    channel_address: &Address,
    channel: &Channel,
    signer_key: &AccountView,
    typed: &TypedVoucherArgs<'_>,
    now_unix: i64,
) -> Result<u64, ProgramError> {
    let key = SignerKey::from_account(signer_key)?;
    if key.signer() != &channel.authorized_signer {
        return Err(PaymentChannelsError::SignerKeyInvalid.into());
    }

    // Cheap state checks first; an ML-DSA-44 verification costs ~261k CU.
    let watermark = validate_v1_voucher(
        channel_address,
        channel,
        key.signer().as_array(),
        typed.voucher,
        now_unix,
    )?;
    typed.verify(program_id, &key)?;
    Ok(watermark)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;
    use crate::instructions::helpers::typed_signer::{SYSTEM_PROGRAM_ID, TYPED_SIGNER_SEED};
    use ml_dsa::{MlDsa44, SigningKey};

    fn keypair() -> SigningKey<MlDsa44> {
        SigningKey::<MlDsa44>::from_seed(&[7u8; 32].into())
    }

    fn public_key(key: &SigningKey<MlDsa44>) -> Vec<u8> {
        key.expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec()
    }

    fn sign(key: &SigningKey<MlDsa44>, message: &[u8], context: &[u8]) -> Vec<u8> {
        key.expanded_key()
            .sign_deterministic(message, context)
            .unwrap()
            .encode()
            .as_slice()
            .to_vec()
    }

    fn voucher_bytes() -> Vec<u8> {
        let voucher = VoucherArgs::new(Address::new_from_array([3; 32]), 10, 0);
        voucher.as_bytes().to_vec()
    }

    fn typed(scheme: u8, signature: &[u8]) -> Vec<u8> {
        let mut data = voucher_bytes();
        data.push(scheme);
        data.extend_from_slice(signature);
        data
    }

    #[test]
    fn ml_dsa_voucher_verifies_only_under_its_program_context() {
        let key = keypair();
        let pk = public_key(&key);
        let scheme = SignatureScheme::MlDsa44;
        // `PreparedVerifyingKey` needs 4-byte alignment, as in account data;
        // a Vec<u32> gives it.
        let mut aligned = std::vec![0u32; scheme.stored_key_len() / 4];
        let stored_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                aligned.as_mut_ptr().cast::<u8>(),
                scheme.stored_key_len(),
            )
        };
        scheme.prepare(&pk, stored_bytes).unwrap();

        let program = Address::new_from_array([9; 32]);
        let message = voucher_bytes();
        let signature = sign(&key, &message, &voucher_context(&program));
        scheme
            .verify(
                stored_bytes,
                &message,
                &voucher_context(&program),
                &signature,
            )
            .unwrap();

        let other = Address::new_from_array([8; 32]);
        assert!(
            scheme
                .verify(stored_bytes, &message, &voucher_context(&other), &signature)
                .is_err()
        );
        let mut tampered = message.clone();
        tampered[20] ^= 1;
        assert!(
            scheme
                .verify(
                    stored_bytes,
                    &tampered,
                    &voucher_context(&program),
                    &signature
                )
                .is_err()
        );
        assert!(
            scheme
                .verify(
                    stored_bytes,
                    &message,
                    &voucher_context(&program),
                    &signature[1..]
                )
                .is_err()
        );
    }

    #[test]
    fn derived_address_is_the_simd_0759_typed_signer() {
        let pk = public_key(&keypair());
        let hash = crate::instructions::helpers::hash::sha256(&pk);
        let (expected, bump) =
            Address::find_program_address(&[TYPED_SIGNER_SEED, &[1], &hash], &SYSTEM_PROGRAM_ID);
        let derived = SignatureScheme::MlDsa44.derive_address(&pk, bump).unwrap();
        assert_eq!(derived, expected);
        assert!(!derived.is_on_curve());
        assert!(
            SignatureScheme::MlDsa44
                .derive_address(&pk[1..], bump)
                .is_err()
        );
    }

    #[test]
    fn typed_voucher_parsing_rejects_bad_scheme_length_and_magic() {
        let signature = std::vec![0u8; 2420];
        assert!(TypedVoucherArgs::load(&typed(1, &signature)).is_ok());
        // Ed25519 (0) has no voucher path in this build; unknown bytes neither.
        assert!(TypedVoucherArgs::load(&typed(0, &[0; 64])).is_err());
        assert!(TypedVoucherArgs::load(&typed(2, &signature)).is_err());
        assert!(TypedVoucherArgs::load(&typed(1, &signature[1..])).is_err());
        assert!(TypedVoucherArgs::load(&voucher_bytes()).is_err());
        let mut bad_magic = typed(1, &signature);
        bad_magic[1] = 0x02;
        assert!(TypedVoucherArgs::load(&bad_magic).is_err());
    }
}
