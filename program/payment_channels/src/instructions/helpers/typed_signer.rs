//! Signature schemes of typed voucher signers (feature `pq`).
//!
//! A typed signer is a SIMD-0759 address: the System Program PDA
//! `["typed-signer", [scheme], sha256(public_key), [bump]]`. Its key is
//! registered once in a [`SignerKey`](crate::state::signer_key) account, in
//! whatever form the scheme verifies fastest, and every voucher it signs
//! carries the scheme byte in front of the signature. This module is the one
//! place that knows what each scheme is:
//!
//! | Scheme | Byte | Public key | Signature | Stored key |
//! | --- | ---: | ---: | ---: | ---: |
//! | ML-DSA-44 (FIPS 204) | 1 | 1,312 B | 2,420 B | 20,544 B prepared |
//!
//! Byte 0 is Ed25519 in SIMD-0759; this build has no Ed25519 voucher path
//! (the `pq` deployment does not need one), so it is rejected.
//!
//! Adding a scheme (Falcon/FN-DSA-512 is the expected next one, once a SIMD
//! assigns its byte and an SBF verifier exists): a [`SignatureScheme`]
//! variant and its byte, its four lengths below, a `prepare` and a `verify`
//! arm. Accounts, instructions and voucher wire format stay as they are.

use pinocchio::{Address, error::ProgramError};
use solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, Signature as MlDsaSignature, VerifyingKey};

use crate::errors::PaymentChannelsError;
use crate::instructions::helpers::hash::sha256;

/// SIMD-0759 seed prefix of a typed-signer address.
pub const TYPED_SIGNER_SEED: &[u8] = b"typed-signer";

/// System Program id: typed-signer addresses are its PDAs.
pub const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

/// A voucher signature scheme, by its SIMD-0759 byte.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    /// FIPS 204 ML-DSA-44, pure mode, verified by `solana-ml-dsa`.
    MlDsa44 = 1,
}

impl TryFrom<u8> for SignatureScheme {
    type Error = ProgramError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::MlDsa44),
            _ => Err(PaymentChannelsError::UnsupportedSignatureScheme.into()),
        }
    }
}

impl SignatureScheme {
    /// Length of the public key registration takes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => VerifyingKey::<false>::BYTE_LEN,
        }
    }

    /// Length of a voucher signature.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => MlDsaSignature::BYTE_LEN,
        }
    }

    /// Length of the key as stored for verification.
    pub const fn stored_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => PreparedVerifyingKey::<false>::BYTE_LEN,
        }
    }

    /// The SIMD-0759 address `public_key` and `bump` derive, rejecting an
    /// on-curve result as SIMD-0759 does.
    pub fn derive_address(self, public_key: &[u8], bump: u8) -> Result<Address, ProgramError> {
        if public_key.len() != self.public_key_len() {
            return Err(PaymentChannelsError::SignerAddressMismatch.into());
        }
        let address = Address::create_program_address(
            &[
                TYPED_SIGNER_SEED,
                &[self as u8],
                &sha256(public_key),
                &[bump],
            ],
            &SYSTEM_PROGRAM_ID,
        )
        .map_err(|_| PaymentChannelsError::SignerAddressMismatch)?;
        assert!(
            !address.is_on_curve(),
            "create_program_address returns off-curve addresses"
        );
        Ok(address)
    }

    /// Write `public_key` into `stored` in the form [`Self::verify`] reads.
    pub fn prepare(self, public_key: &[u8], stored: &mut [u8]) -> Result<(), ProgramError> {
        if public_key.len() != self.public_key_len() || stored.len() != self.stored_key_len() {
            return Err(PaymentChannelsError::SignerKeyInvalid.into());
        }
        match self {
            Self::MlDsa44 => {
                let key = VerifyingKey::<false>::ref_from_bytes(public_key)
                    .map_err(|_| PaymentChannelsError::SignerKeyInvalid)?;
                let prepared = PreparedVerifyingKey::<false>::mut_from_bytes(stored)
                    .map_err(|_| PaymentChannelsError::SignerKeyInvalid)?;
                key.prepare_into(prepared);
            }
        }
        Ok(())
    }

    /// Verify `signature` over `message` under `context` with a key stored by
    /// [`Self::prepare`].
    pub fn verify(
        self,
        stored: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), ProgramError> {
        if signature.len() != self.signature_len() {
            return Err(PaymentChannelsError::TypedVoucherMalformed.into());
        }
        match self {
            Self::MlDsa44 => {
                let key = PreparedVerifyingKey::<false>::ref_from_bytes(stored)
                    .map_err(|_| PaymentChannelsError::SignerKeyInvalid)?;
                let signature = MlDsaSignature::ref_from_bytes(signature)
                    .map_err(|_| PaymentChannelsError::TypedVoucherMalformed)?;
                key.verify_with_context(message, context, signature)
                    .map_err(|_| PaymentChannelsError::VoucherSignatureInvalid.into())
            }
        }
    }
}
