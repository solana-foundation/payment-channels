#[cfg(feature = "idl")]
use codama::CodamaErrors;
use pinocchio::error::ProgramError;
use thiserror::Error;

impl From<PaymentChannelsError> for ProgramError {
    fn from(e: PaymentChannelsError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

#[derive(Debug, Copy, Clone, Error)]
#[cfg_attr(feature = "idl", derive(CodamaErrors))]
#[repr(u32)]
pub enum PaymentChannelsError {
    // generel channel validation errors
    #[error("Not implemented")]
    NotImplemented = 0,
    #[error("A signature was required but not found")]
    MissingRequiredSignature = 1,
    #[error("Invalid channel status")]
    InvalidChannelStatus = 2,
    #[error("Invalid account discriminator")]
    InvalidAccountDiscriminator = 3,
    #[error("Unsupported channel version")]
    UnsupportedChannelVersion = 4,
    #[error("Account does not match channel payer")]
    InvalidChannelPayer = 5,
    #[error("Account does not match channel payee")]
    InvalidChannelPayee = 6,
    #[error("Account does not match channel mint")]
    InvalidChannelMint = 7,
    #[error("Invalid event authority")]
    InvalidEventAuthority = 8,
    #[error("Not enough accounts were provided")]
    NotEnoughAccountKeys = 9,
    #[error("Account does not match channel rent_payer")]
    InvalidChannelRentPayer = 10,

    // general account validations
    #[error("Channel account does not match derived PDA")]
    ChannelAccountMismatch = 50,
    #[error("Channel token account is not ATA(channel, mint, token_program)")]
    InvalidChannelTokenAccount = 51,
    #[error("Channel token account has invalid extensions")]
    InvalidChannelTokenExtensions = 52,
    #[error("Mint account does not match channel.mint")]
    MintAccountMismatch = 53,
    #[error("Token program must be SPL Token or Token-2022")]
    InvalidMintTokenProgram = 54,
    #[error("Token-2022 mint padding before the account type is not zeroed")]
    MalformedMintTokenAccountData = 55,
    #[error("Token-2022 mint TLV trailer is malformed")]
    MalformedMintTokenExtensions = 56,
    #[error("Payer token account is not ATA(payer, token_program, mint)")]
    PayerAccountMismatch = 57,
    #[error("Payer token account is invalid")]
    InvalidPayerTokenAccount = 58,
    #[error("Payer token account has invalid extensions")]
    InvalidPayerTokenExtensions = 59,
    #[error("Payee token account is not ATA(payee, token_program, mint)")]
    PayeeAccountMismatch = 60,
    #[error("Payee token account is invalid")]
    InvalidPayeeTokenAccount = 61,
    #[error("Payee token account has invalid extensions")]
    InvalidPayeeTokenExtensions = 62,
    #[error("Token-2022 mint carries an extension outside the allow-list")]
    UnsupportedMintTokenExtensions = 63,
    #[error("Token-2022 mint has a live transfer fee or an installed transfer hook")]
    ActiveMintTokenExtension = 64,
    #[error("Clock sysvar could not be read while evaluating the mint policy")]
    ClockSysvarUnavailable = 65,

    // general object validations
    #[error("Deposit must be non-zero")]
    DepositMustBeNonZero = 200,
    #[error("Grace period must be non-zero")]
    GracePeriodMustBeNonZero = 201,

    // voucher validation
    #[error("Missing Ed25519 precompile ix at current-1")]
    MissingEd25519Verification = 230,
    #[error("Malformed Ed25519 precompile instruction")]
    MalformedEd25519Instruction = 231,
    #[error("Voucher channel_id does not match channel PDA")]
    VoucherChannelMismatch = 232,
    #[error("Voucher expired")]
    VoucherExpired = 233,
    #[error("Voucher watermark not strictly monotonic")]
    VoucherWatermarkNotMonotonic = 234,
    #[error("Voucher cumulative_amount exceeds channel deposit")]
    VoucherOverDeposit = 235,
    /// Reserved. Formerly returned when a caller-supplied voucher copy in the
    /// instruction data disagreed with the Ed25519-signed message. The voucher
    /// is now read directly from that message, so there is no second copy and
    /// this code is never emitted; the discriminant is retained so existing
    /// error codes stay stable.
    #[error("Reserved (formerly: Ed25519 message does not match Borsh voucher payload)")]
    VoucherMessageMismatch = 236,
    #[error("Voucher signer does not match channel authorized_signer")]
    VoucherSignerMismatch = 237,
    #[error("Voucher payload magic prefix is invalid")]
    VoucherBadMagic = 238,
    #[error("Metered voucher operator pubkey mismatch")]
    VoucherOperatorMismatch = 239,
    #[error("Metered claim exceeds signed cap")]
    ClaimExceedsCap = 240,
    #[error("Missing Ed25519 precompile ix at current-2")]
    MissingSecondEd25519Verification = 241,
    #[error("Typed voucher signature does not verify")]
    VoucherSignatureInvalid = 242,
    #[error("Signer key account is not a registered key for this signer")]
    SignerKeyInvalid = 243,
    #[error("Public key and bump do not derive the signer address")]
    SignerAddressMismatch = 244,
    #[error("Typed voucher instruction data is malformed")]
    TypedVoucherMalformed = 245,
    #[error("Signature scheme is not supported by this deployment")]
    UnsupportedSignatureScheme = 246,

    // distribution validation
    #[error("num_recipients outside [0, 32]")]
    InvalidRecipientCount = 260,
    #[error("Each shareBps must be non-zero and Σbps must be at most 10_000")]
    InvalidSplitConfig = 261,
    #[error("num_recipients outside [0, 32]")]
    DistributionPartsOverflow = 262,
    #[error("Distribution plan contains a duplicate recipient address")]
    DuplicateRecipient = 263,
    #[error("num_recipients outside [0, 32]")]
    DistributionAmountOverflow = 264,
    #[error("Distribution preimage length calculation overflow")]
    DistributionPreimageLengthOverflow = 265,

    // ix open
    #[error("Derived channel account address does not match the user provided address")]
    ChannelAddressMismatch = 2000,
    #[error("Payer and payee must be different accounts")]
    PayerPayeeMustDiffer = 2001,
    #[error("authorized_signer must be a valid Ed25519 public key")]
    InvalidAuthorizedSigner = 2002,
    #[error("open_slot is in the future or older than the allowed slot window")]
    OpenSlotOutOfWindow = 2003,

    // ix top_up
    #[error("Deposit must be non-zero")]
    TopUpDepositOverflow = 2100,

    // ix seal
    #[error("Deadline overflow on grace period")]
    SealDeadlineOverflow = 2200,
    #[error("Grace period has not elapsed yet")]
    SealGracePeriodNotElapsed = 2201,

    // ix withdraw_payer
    #[error("Payer refund has already been claimed")]
    PayerAlreadyWithdrawn = 2300,
    #[error("Payer refund amount calculation underflow")]
    RefundCalculationOverflow = 2301,

    // ix distribute
    #[error("Channel is not in OPEN or SEALED")]
    ChannelNotDistributable = 2400,
    #[error("Treasury token account is not ATA(TREASURY_OWNER, mint, token_program)")]
    TreasuryAccountMismatch = 2401,
    #[error("Treasury token account is invalid")]
    InvalidTreasuryTokenAccount = 2402,
    #[error("Treasury token account has invalid extensions")]
    InvalidTreasuryTokenExtensions = 2403,
    #[error("Recipient token account is not ATA(recipient, token_program, mint)")]
    RecipientAccountMismatch = 2404,
    #[error("Recipient token account is invalid")]
    InvalidRecipientTokenAccount = 2405,
    #[error("Recipient token account has invalid extensions")]
    InvalidRecipientTokenExtensions = 2406,
    #[error("Distribution hash mismatch")]
    InvalidDistributionHash = 2407,
    #[error("No newly settled funds to distribute")]
    NothingToDistribute = 2408,
    #[error("Recipient ATA tail length does not match the committed plan's entry count")]
    RecipientAccountCountMismatch = 2409,
    #[error("Distribution pool calculation underflow")]
    DistributePoolOverflow = 2410,
    #[error("Channel rent rebalance calculation underflow")]
    DistributeBalanceCalculationOverflow = 2411,
    #[error("Rent payer lamports overflow on channel deallocation")]
    RentPayerBalanceOverflow = 2412,
    #[error("Transfer queue capacity exceeded")]
    DistributeTransferQueueOverflow = 2413,
    #[error("Channel cannot be fully closed until clock.slot > open_slot + OPEN_SLOT_WINDOW")]
    ChannelCloseTooEarly = 2414,
    #[error("Lifecycle callback changed protected channel custody")]
    HookInvariantViolation = 2500,
}
