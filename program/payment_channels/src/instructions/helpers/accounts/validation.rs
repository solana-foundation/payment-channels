use pinocchio::{AccountView, Address};

use crate::helpers::{
    accounts::view::{TokenContext, TokenProgramKind},
    token::{TokenExtensionError, base_layout, scan_tlv_extensions, tlv},
    token_extensions::TokenAccountExtensionPolicy,
};

pub(crate) enum AccountValidationError {
    AddressMismatch,
    OwnerMismatch,
    AccountNotInitialized,
    MalformedTokenAccountData,
    TokenExtensionError(TokenExtensionError),
}

pub(crate) trait AccountValidator {
    /// Validates that `self` is an associated token account created via seeds (`owner`, `token_program`, `mint`).
    /// Does not check any safety pre-conditions, or if the account is `Initialized`.
    fn validate_as_ata_unchecked(
        &self,
        owner: &Address,
        token_program: &Address,
        mint: &Address,
    ) -> Result<(), AccountValidationError>;

    /// Validates that `self` is an associated token account owned by `token_program`, holds
    /// `expected_mint`, is owned by `expected_owner`, and is in the `Initialized`
    /// state. Token-2022 extensions are checked by `TokenAccountExtensionPolicy`.
    fn validate_as_ata_checked(
        &self,
        owner: &Address,
        token_ctx: &TokenContext,
    ) -> Result<(), AccountValidationError>;
}

impl AccountValidator for AccountView {
    fn validate_as_ata_unchecked(
        &self,
        owner: &Address,
        token_program: &Address,
        mint: &Address,
    ) -> Result<(), AccountValidationError> {
        let (expected_address, _) = Address::find_program_address(
            &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
            &crate::constants::ASSOCIATED_TOKEN_PROGRAM_ID,
        );
        if self.address() != &expected_address {
            return Err(AccountValidationError::AddressMismatch);
        }

        Ok(())
    }

    fn validate_as_ata_checked(
        &self,
        owner: &Address,
        token_ctx: &TokenContext,
    ) -> Result<(), AccountValidationError> {
        let (expected_address, _) = Address::find_program_address(
            &[
                owner.as_ref(),
                token_ctx.token_program.address().as_ref(),
                token_ctx.mint.address().as_ref(),
            ],
            &crate::constants::ASSOCIATED_TOKEN_PROGRAM_ID,
        );
        if self.address() != &expected_address {
            return Err(AccountValidationError::AddressMismatch);
        }

        let (mint_addr, owner_addr, initialized) = match token_ctx.kind {
            TokenProgramKind::Spl => {
                let acc = pinocchio_token::state::Account::from_account_view(self)
                    .map_err(|_| AccountValidationError::MalformedTokenAccountData)?;
                let initialized = matches!(
                    acc.state(),
                    pinocchio_token::state::AccountState::Initialized
                );
                (*acc.mint(), *acc.owner(), initialized)
            }
            TokenProgramKind::Token2022 => {
                let acc = pinocchio_token_2022::state::Account::from_account_view(self)
                    .map_err(|_| AccountValidationError::MalformedTokenAccountData)?;
                let initialized = matches!(
                    acc.state(),
                    pinocchio_token_2022::state::AccountState::Initialized
                );
                (*acc.mint(), *acc.owner(), initialized)
            }
        };

        // The canonical ATA address already matched above, so a non-initialized
        // account here is the recipient's own closed/frozen/uninitialized ATA
        // (forfeitable to treasury), not a wrong account passed by the cranker.
        if !initialized {
            return Err(AccountValidationError::AccountNotInitialized);
        }
        // The canonical ATA address already matched above, so a mismatching
        // `owner` is the recipient's own self-inflicted reassignment (a
        // `SetAuthority(AccountOwner)` call), forfeitable to treasury rather
        // than a wrong account passed by the cranker. The `mint` comparison is
        // purely defensive: a token account's mint is fixed at initialization
        // and can never be reassigned, so that half of the condition is
        // unreachable on an account that parsed above.
        if &mint_addr != token_ctx.mint.address() || &owner_addr != owner {
            return Err(AccountValidationError::OwnerMismatch);
        }

        if token_ctx.kind == TokenProgramKind::Token2022 {
            let data = self
                .try_borrow()
                .map_err(|_| AccountValidationError::MalformedTokenAccountData)?;
            if data.len() > base_layout::TOKEN_ACCOUNT_LEN {
                // No padding between token-account base and AccountType offset;
                // walk the TLV trailer against `TokenAccountExtensionPolicy` (ADR-007).
                scan_tlv_extensions(&TokenAccountExtensionPolicy, &data[tlv::START..])
                    .map_err(AccountValidationError::from)?;
            }
        }

        Ok(())
    }
}

impl From<TokenExtensionError> for AccountValidationError {
    fn from(value: TokenExtensionError) -> Self {
        AccountValidationError::TokenExtensionError(value)
    }
}
