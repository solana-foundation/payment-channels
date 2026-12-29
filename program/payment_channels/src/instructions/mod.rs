#[cfg(feature = "pq")]
pub mod allocate_signer_key;
pub mod distribute;
pub mod emit_event;
pub mod helpers;
pub mod open;
#[cfg(feature = "pq")]
pub mod pq_metered;
pub mod reclaim;
#[cfg(feature = "pq")]
pub mod register_signer;
pub mod request_close;
pub mod seal;
pub mod settle;
pub mod settle_and_seal;
#[cfg(not(feature = "pq"))]
pub mod settle_metered;
pub mod top_up;
pub mod withdraw_payer;

#[cfg(feature = "idl")]
use codama::{CodamaInstructions, CodamaPda, CodamaType};
use pinocchio::{Address, error::ProgramError};

use crate::state::Transmutable;

/// Domain-separation prefix of the voucher payload: a fixed tag byte
/// (`'V'` = 0x56, constant across all payload versions) plus a
/// format-version byte (`0x01`). Separation strength comes from the exact
/// message-length pin plus the `channel_id` PDA binding, not tag entropy:
/// the tag only needs to differ from the first byte of anything else an
/// Ed25519 session key plausibly signs (legacy tx messages start with a
/// small signature count, versioned txs with `0x80`, offchain messages
/// with `0xff`). Two bytes buy that while keeping the payload compact.
pub const VOUCHER_MAGIC: [u8; 2] = [0x56, 0x01];

/// On-chain wire encoding of the voucher. Field order matches
/// Borsh(`{ magic, channel_id, cumulative_amount, expires_at }`), so
/// the struct's raw bytes ARE the ed25519-signed payload — no repack.
/// Ed25519-only; signature verification is offloaded to a caller-bundled
/// Ed25519 native-program ix whose message bytes are read back via the
/// Instructions sysvar.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "idl", derive(CodamaType))]
pub struct VoucherArgs {
    /// Must equal [`VOUCHER_MAGIC`] (`tag || version`).
    pub magic: [u8; 2],
    /// Replay scope; must equal the [`Channel`](crate::Channel) PDA.
    /// Because `open_slot` is a PDA seed, the address itself is
    /// per-incarnation — binding it also binds the epoch, so no separate
    /// epoch field is needed.
    pub channel_id: Address,
    /// Monotonic watermark. Must satisfy
    /// [`settled`](crate::Channel::settled) `< cumulative_amount ≤`
    /// [`deposit`](crate::Channel::deposit); the strict increase also
    /// serves as the implicit nonce.
    #[cfg_attr(feature = "idl", codama(type = number(u64)))]
    cumulative_amount: [u8; 8],
    /// Unix-seconds TTL; `0` means no expiry. Freshness:
    /// `expires_at == 0 || now < expires_at`.
    #[cfg_attr(feature = "idl", codama(type = number(i64)))]
    expires_at: [u8; 8],
}

impl VoucherArgs {
    pub fn new(channel_id: Address, cumulative_amount: u64, expires_at: i64) -> Self {
        Self {
            magic: VOUCHER_MAGIC,
            channel_id,
            cumulative_amount: cumulative_amount.to_le_bytes(),
            expires_at: expires_at.to_le_bytes(),
        }
    }

    #[inline(always)]
    pub fn cumulative_amount(&self) -> u64 {
        u64::from_le_bytes(self.cumulative_amount)
    }
    #[inline(always)]
    pub fn expires_at(&self) -> i64 {
        i64::from_le_bytes(self.expires_at)
    }
}

/// Byte length of the signed voucher payload — `magic (2) || channel_id
/// (32) || cumulative_amount (8 LE) || expires_at (8 LE)`,
/// which is exactly the in-memory layout of [`VoucherArgs`]. Also the
/// canonical `message_data_size` every Ed25519 precompile ix must declare;
/// pinned against a layout where an attacker has the precompile verify a
/// truncated or extended message.
pub const VOUCHER_PAYLOAD_SIZE: usize = core::mem::size_of::<VoucherArgs>();

/// Domain-separation prefix of the signed cap: tag `'V'` plus format `0x03`.
pub const CAP_VOUCHER_MAGIC: [u8; 2] = [0x56, 0x03];

/// Signed cap: `magic || channel_id || cap_cumulative || expires_at || operator`.
/// Signed by [`Channel::authorized_signer`](crate::Channel::authorized_signer);
/// the struct bytes ARE the 82-byte Ed25519 message.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "idl", derive(CodamaType))]
pub struct CapVoucherArgs {
    /// Must equal [`CAP_VOUCHER_MAGIC`].
    pub magic: [u8; 2],
    /// Must equal the [`Channel`](crate::Channel) PDA.
    pub channel_id: Address,
    /// Ceiling on the claim: `claim_cumulative <= cap_cumulative <=`
    /// [`deposit`](crate::Channel::deposit). One cap can cover several
    /// increasing claims.
    #[cfg_attr(feature = "idl", codama(type = number(u64)))]
    cap_cumulative: [u8; 8],
    /// Unix-seconds TTL; `0` means no expiry.
    #[cfg_attr(feature = "idl", codama(type = number(i64)))]
    expires_at: [u8; 8],
    /// Ed25519 pubkey authorized to sign the claim.
    pub operator: Address,
}

impl CapVoucherArgs {
    pub fn new(
        channel_id: Address,
        cap_cumulative: u64,
        expires_at: i64,
        operator: Address,
    ) -> Self {
        Self {
            magic: CAP_VOUCHER_MAGIC,
            channel_id,
            cap_cumulative: cap_cumulative.to_le_bytes(),
            expires_at: expires_at.to_le_bytes(),
            operator,
        }
    }

    #[inline(always)]
    pub fn cap_cumulative(&self) -> u64 {
        u64::from_le_bytes(self.cap_cumulative)
    }

    #[inline(always)]
    pub fn expires_at(&self) -> i64 {
        i64::from_le_bytes(self.expires_at)
    }
}

/// Domain-separation prefix of the signed claim: tag `'V'` plus format `0x04`.
pub const CLAIM_VOUCHER_MAGIC: [u8; 2] = [0x56, 0x04];

/// Signed claim: `magic || channel_id || claim_cumulative || expires_at`.
/// Signed by the cap's [`operator`](CapVoucherArgs::operator); the struct bytes
/// ARE the 50-byte Ed25519 message.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "idl", derive(CodamaType))]
pub struct ClaimVoucherArgs {
    /// Must equal [`CLAIM_VOUCHER_MAGIC`].
    pub magic: [u8; 2],
    /// Must equal the [`Channel`](crate::Channel) PDA.
    pub channel_id: Address,
    /// New [`settled`](crate::Channel::settled) watermark:
    /// `settled < claim_cumulative <= cap_cumulative`.
    #[cfg_attr(feature = "idl", codama(type = number(u64)))]
    claim_cumulative: [u8; 8],
    /// Unix-seconds TTL; `0` means no expiry.
    #[cfg_attr(feature = "idl", codama(type = number(i64)))]
    expires_at: [u8; 8],
}

impl ClaimVoucherArgs {
    pub fn new(channel_id: Address, claim_cumulative: u64, expires_at: i64) -> Self {
        Self {
            magic: CLAIM_VOUCHER_MAGIC,
            channel_id,
            claim_cumulative: claim_cumulative.to_le_bytes(),
            expires_at: expires_at.to_le_bytes(),
        }
    }

    #[inline(always)]
    pub fn claim_cumulative(&self) -> u64 {
        u64::from_le_bytes(self.claim_cumulative)
    }

    #[inline(always)]
    pub fn expires_at(&self) -> i64 {
        i64::from_le_bytes(self.expires_at)
    }
}

/// Canonical `message_data_size` of a cap precompile instruction.
pub const CAP_VOUCHER_PAYLOAD_SIZE: usize = core::mem::size_of::<CapVoucherArgs>();

/// Canonical `message_data_size` of a claim precompile instruction.
pub const CLAIM_VOUCHER_PAYLOAD_SIZE: usize = core::mem::size_of::<ClaimVoucherArgs>();

/// Pins payload widths to the Ed25519 precompile's `u16` `message_data_size`
/// field so the `as u16` casts at ix-build sites can't silently truncate,
/// and pins the exact byte width the off-chain signer contract depends on.
const _: () = {
    assert!(VOUCHER_PAYLOAD_SIZE <= u16::MAX as usize);
    assert!(VOUCHER_PAYLOAD_SIZE == 50);
    assert!(CAP_VOUCHER_PAYLOAD_SIZE == 82);
    assert!(CLAIM_VOUCHER_PAYLOAD_SIZE == VOUCHER_PAYLOAD_SIZE);
    assert!(CAP_VOUCHER_MAGIC[0] == VOUCHER_MAGIC[0] && CAP_VOUCHER_MAGIC[1] == 0x03);
    assert!(CLAIM_VOUCHER_MAGIC[0] == VOUCHER_MAGIC[0] && CLAIM_VOUCHER_MAGIC[1] == 0x04);
    assert!(VOUCHER_MAGIC[1] == 0x01);
    assert!(core::mem::offset_of!(CapVoucherArgs, channel_id) == 2);
    assert!(core::mem::offset_of!(CapVoucherArgs, cap_cumulative) == 34);
    assert!(core::mem::offset_of!(CapVoucherArgs, expires_at) == 42);
    assert!(core::mem::offset_of!(CapVoucherArgs, operator) == 50);
    assert!(core::mem::offset_of!(ClaimVoucherArgs, channel_id) == 2);
    assert!(core::mem::offset_of!(ClaimVoucherArgs, claim_cumulative) == 34);
    assert!(core::mem::offset_of!(ClaimVoucherArgs, expires_at) == 42);
};

unsafe impl Transmutable for VoucherArgs {
    const LEN: usize = VOUCHER_PAYLOAD_SIZE;
}

unsafe impl Transmutable for CapVoucherArgs {
    const LEN: usize = CAP_VOUCHER_PAYLOAD_SIZE;
}

unsafe impl Transmutable for ClaimVoucherArgs {
    const LEN: usize = CLAIM_VOUCHER_PAYLOAD_SIZE;
}

/// PDA signer for Anchor-compatible self-CPI event emission.
///
/// Runtime code derives the same address from
/// [`EVENT_AUTHORITY_SEED`](crate::event_engine::EVENT_AUTHORITY_SEED); this
/// IDL-only marker lets generated clients derive it for `open` and
/// `emitEvent`.
#[cfg(feature = "idl")]
#[allow(dead_code)]
#[derive(CodamaPda)]
#[codama(seed(type = string(utf8), value = "event_authority"))]
pub(crate) struct EventAuthority;

/// Byte-0-dispatched instruction codomain. Each variant's discriminant
/// matches the `DISCRIMINATOR` const in the corresponding sibling module;
/// [`from_bytes`](Self::from_bytes) peels the first byte and routes to the
/// matching `Args::load`.
#[derive(Debug)]
#[cfg_attr(feature = "idl", derive(CodamaInstructions))]
#[repr(u8)]
pub enum PaymentChannelsInstruction<'a> {
    /// Payer-signed; creates the channel PDA, locks the deposit, and
    /// commits the distribution hash. `NONEXISTENT → OPEN`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer, writable)),
        codama(account(name = "rent_payer", signer, writable)),
        codama(account(name = "payee")),
        codama(account(name = "mint")),
        codama(account(name = "authorized_signer")),
        codama(account(name = "channel", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "token_program")),
        codama(account(name = "system_program", default_value = program("system"))),
        codama(account(name = "rent")),
        codama(account(name = "associated_token_program")),
        codama(account(name = "event_authority", default_value = pda("eventAuthority"))),
        codama(account(name = "self_program"))
    )]
    Open(#[cfg_attr(feature = "idl", codama(name = "open_args"))] open::OpenArgs<'a>) = 1,

    /// Permissionless crank: advances the on-chain
    /// [`settled`](crate::Channel::settled) watermark against a voucher
    /// signed by [`Channel::authorized_signer`](crate::Channel::authorized_signer).
    /// `OPEN → OPEN`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel", writable)),
        codama(account(name = "instructions_sysvar"))
    )]
    #[cfg(not(feature = "pq"))]
    Settle = 2,
    /// `pq` build's `settle`: a typed voucher in the instruction data,
    /// verified against the signer's registered key. Named `settle` in the
    /// `pq` IDL (the Rust name only keeps Codama, which reads source rather
    /// than cfg-expanded code, from merging it with the Ed25519 `settle`).
    #[cfg(feature = "pq")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel", writable)),
        codama(account(name = "signer_key"))
    )]
    SettleTyped(
        #[cfg_attr(feature = "idl", codama(name = "typed_voucher_args"))]
        crate::instructions::helpers::typed_voucher::TypedVoucherArgs<'a>,
    ) = 2,

    /// Extends [`deposit`](crate::Channel::deposit) while `OPEN` and
    /// pre-`requestClose`. `OPEN → OPEN`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer, writable)),
        codama(account(name = "channel", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "mint")),
        codama(account(name = "token_program"))
    )]
    TopUp(#[cfg_attr(feature = "idl", codama(name = "top_up_args"))] &'a top_up::TopUpArgs) = 3,

    /// Payee-signed cooperative close: optionally applies a final
    /// voucher, locks the watermark, and moves to `SEALED`. `OPEN →
    /// SEALED` leaves
    /// [`closure_started_at`](crate::Channel::closure_started_at) at 0;
    /// `CLOSING → SEALED` is only valid mid-grace and resets
    /// [`closure_started_at`](crate::Channel::closure_started_at) to 0.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payee", signer)),
        codama(account(name = "channel", writable)),
        codama(account(name = "instructions_sysvar"))
    )]
    #[cfg(not(feature = "pq"))]
    SettleAndSeal(
        #[cfg_attr(feature = "idl", codama(name = "settle_and_seal_args"))]
        &'a settle_and_seal::SettleAndSealArgs,
    ) = 4,
    /// Final typed settlement. For a metered claim, signer_key is the receipt
    /// (tag 2) or client key (tag 3), followed by the operator key.
    #[cfg(feature = "pq")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payee", signer)),
        codama(account(name = "channel", writable)),
        codama(account(name = "signer_key", optional)),
        codama(account(name = "operator_signer_key", optional))
    )]
    SettleAndSealTyped(
        #[cfg_attr(feature = "idl", codama(name = "typed_settle_and_seal_args"))]
        settle_and_seal::TypedSettleAndSealArgs<'a>,
    ) = 4,

    /// Payer-signed: starts the grace period by setting
    /// [`closure_started_at`](crate::Channel::closure_started_at) to `now`.
    /// `OPEN → CLOSING`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer)),
        codama(account(name = "channel", writable))
    )]
    RequestClose = 5,

    /// Permissionless post-grace crank: freezes the watermark and moves
    /// `CLOSING → SEALED` once the grace has elapsed; resets
    /// [`closure_started_at`](crate::Channel::closure_started_at) to 0.
    #[cfg_attr(feature = "idl", codama(account(name = "channel", writable)))]
    Seal = 6,

    /// Permissionless crank. Verifies the committed preimage and pays
    /// cumulative floor deltas between
    /// [`payout_watermark`](crate::Channel::payout_watermark) and
    /// [`settled`](crate::Channel::settled) across recipients (per-bps) +
    /// payee's implicit remainder share. In `OPEN`, residual dust remains
    /// claimable by future cumulative deltas while
    /// [`payout_watermark`](crate::Channel::payout_watermark) advances to
    /// [`settled`](crate::Channel::settled). From `SEALED`, final floor
    /// residual is swept to treasury, the payer receives the unspent
    /// [`deposit`](crate::Channel::deposit) `−`
    /// [`settled`](crate::Channel::settled) headroom (if not already
    /// withdrawn), closes the escrow ATA, and closes the Channel PDA
    /// (deallocated in place past the epoch window, else marked
    /// [`Distributed`](crate::ChannelStatus::Distributed) for `reclaim`).
    /// Recipient token accounts are appended as remaining accounts in the
    /// same order as the`DistributionEntry`s in the preimage.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel", writable)),
        codama(account(name = "payer", writable)),
        codama(account(name = "rent_payer", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "payee_token_account", writable)),
        codama(account(name = "treasury_token_account", writable)),
        codama(account(name = "mint")),
        codama(account(name = "token_program")),
        codama(account(name = "event_authority", default_value = pda("eventAuthority"))),
        codama(account(name = "self_program"))
    )]
    Distribute(
        #[cfg_attr(feature = "idl", codama(name = "distribute_args"))]
        distribute::DistributeArgs<'a>,
    ) = 7,

    /// Payer-signed one-shot refund of [`deposit`](crate::Channel::deposit)
    /// `−` [`settled`](crate::Channel::settled) during `SEALED`;
    /// records [`payer_withdrawn_at`](crate::Channel::payer_withdrawn_at)
    /// `= now`. Does not close the PDA.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer)),
        codama(account(name = "channel", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "mint")),
        codama(account(name = "token_program"))
    )]
    WithdrawPayer = 8,

    /// Permissionless crank: deallocates a fully-drained
    /// [`Distributed`](crate::ChannelStatus::Distributed) channel PDA and returns all
    /// its lamports to the recorded `rent_payer`, once
    /// `clock.slot > open_slot + OPEN_SLOT_WINDOW`. Two accounts, no
    /// signers — batch many per sweep transaction.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel", writable)),
        codama(account(name = "rent_payer", writable))
    )]
    Reclaim = 9,

    /// Permissionless crank: advances [`settled`](crate::Channel::settled)
    /// to an operator-signed claim, bounded by a client-signed cap. The pair
    /// rides in the two Ed25519 precompile ixs immediately before, in either
    /// order: the cap is signed by
    /// [`authorized_signer`](crate::Channel::authorized_signer), the claim by
    /// the cap's `operator`, and `settled < claim <= cap <= deposit`.
    /// Account shape matches [`Settle`]. `OPEN → OPEN`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel", writable)),
        codama(account(name = "instructions_sysvar"))
    )]
    #[cfg(not(feature = "pq"))]
    SettleMetered = 14,

    /// Apply a typed claim under a cached (0) or inline (1) signed cap.
    #[cfg(feature = "pq")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel", writable)),
        codama(account(name = "receipt_or_signer_key")),
        codama(account(name = "operator_signer_key"))
    )]
    SettleMeteredTyped(
        #[cfg_attr(feature = "idl", codama(name = "typed_metered_payload"), codama(type = bytes))]
        &'a [u8],
    ) = 14,

    /// Register an immutable, reusable signed cap for this channel.
    #[cfg(feature = "pq")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "rent_payer", signer, writable)),
        codama(account(name = "channel")),
        codama(account(name = "signer_key")),
        codama(account(name = "receipt", writable)),
        codama(account(name = "system_program", default_value = program("system")))
    )]
    StoreMeteredCap(
        #[cfg_attr(feature = "idl", codama(name = "signed_cap"), codama(type = bytes))] &'a [u8],
    ) = 17,

    /// Reclaim an unusable receipt's rent for its original funder.
    #[cfg(feature = "pq")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel")),
        codama(account(name = "receipt", writable)),
        codama(account(name = "rent_payer", writable))
    )]
    CloseMeteredCap = 18,

    /// Self-CPI target for the event pipeline; not part of the public
    /// instruction set. `228 = EVENT_IX_TAG_LE[0]`: self-CPI event data
    /// starts with this byte, so byte-0 dispatch routes straight to
    /// [`emit_event::process`](crate::instructions::emit_event::process).
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "event_authority", signer, default_value = pda("eventAuthority")))
    )]
    EmitEvent = 228,

    /// Creates a V2 channel with immutable callback configuration.
    #[cfg(feature = "hooks")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer, writable)),
        codama(account(name = "rent_payer", signer, writable)),
        codama(account(name = "payee")),
        codama(account(name = "mint")),
        codama(account(name = "authorized_signer")),
        codama(account(name = "channel", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "token_program")),
        codama(account(name = "system_program", default_value = program("system"))),
        codama(account(name = "rent")),
        codama(account(name = "associated_token_program")),
        codama(account(name = "event_authority", default_value = pda("eventAuthority"))),
        codama(account(name = "self_program"))
    )]
    OpenWithHooks(
        #[cfg_attr(feature = "idl", codama(name = "open_with_hooks_args"))] open::OpenArgs<'a>,
    ) = 10,
    /// Funds a V2 channel with its mandatory funding callbacks.
    #[cfg(feature = "hooks")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer, writable)),
        codama(account(name = "channel", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "mint")),
        codama(account(name = "token_program"))
    )]
    TopUpWithHooks(
        #[cfg_attr(feature = "idl", codama(name = "top_up_args"))] &'a top_up::TopUpArgs,
    ) = 11,
    /// Distributes a V2 channel with its mandatory payout callbacks.
    #[cfg(feature = "hooks")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "channel", writable)),
        codama(account(name = "payer", writable)),
        codama(account(name = "rent_payer", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "payee_token_account", writable)),
        codama(account(name = "treasury_token_account", writable)),
        codama(account(name = "mint")),
        codama(account(name = "token_program")),
        codama(account(name = "event_authority", default_value = pda("eventAuthority"))),
        codama(account(name = "self_program"))
    )]
    DistributeWithHooks(
        #[cfg_attr(feature = "idl", codama(name = "distribute_args"))]
        distribute::DistributeArgs<'a>,
    ) = 12,
    /// Refunds a V2 payer with its mandatory payout callbacks.
    #[cfg(feature = "hooks")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer)),
        codama(account(name = "channel", writable)),
        codama(account(name = "channel_token_account", writable)),
        codama(account(name = "payer_token_account", writable)),
        codama(account(name = "mint")),
        codama(account(name = "token_program"))
    )]
    WithdrawPayerWithHooks = 13,
    /// Permissionless: creates or grows a signer's key account by up to
    /// 10 KiB toward its scheme's full length; `registerSigner` then fills
    /// it. `[rent_payer (s, w), signer_key (w), system_program]`.
    #[cfg(feature = "pq")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "rent_payer", signer, writable)),
        codama(account(name = "signer_key", writable)),
        codama(account(name = "system_program", default_value = program("system")))
    )]
    AllocateSignerKey(
        #[cfg_attr(feature = "idl", codama(name = "allocate_signer_key_args"))]
        &'a allocate_signer_key::AllocateSignerKeyArgs,
    ) = 15,
    /// Permissionless: binds a typed signer's public key to the SIMD-0759
    /// address it derives, stored for voucher verification.
    /// `[rent_payer (s), signer_key (w)]`.
    #[cfg(feature = "pq")]
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "rent_payer", signer)),
        codama(account(name = "signer_key", writable))
    )]
    RegisterSigner(
        #[cfg_attr(feature = "idl", codama(name = "register_signer_args"))]
        register_signer::RegisterSignerArgs<'a>,
    ) = 16,
}

impl<'a> PaymentChannelsInstruction<'a> {
    /// Stable, lowercase-snake-case label for this variant. Used by the
    /// integration test CU tracker so report labels are derived from the
    /// instruction enum rather than a hand-rolled mapping in test code. The
    /// exhaustive `match` here means adding a variant without extending this method
    /// fails to compile.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Open(_) => "open",
            #[cfg(not(feature = "pq"))]
            Self::Settle => "settle",
            #[cfg(feature = "pq")]
            Self::SettleTyped(_) => "settle",
            Self::TopUp(_) => "top_up",
            #[cfg(not(feature = "pq"))]
            Self::SettleAndSeal(_) => "settle_and_seal",
            #[cfg(feature = "pq")]
            Self::SettleAndSealTyped(_) => "settle_and_seal",
            Self::RequestClose => "request_close",
            Self::Seal => "seal",
            Self::Distribute(_) => "distribute",
            Self::WithdrawPayer => "withdraw_payer",
            Self::Reclaim => "reclaim",
            #[cfg(not(feature = "pq"))]
            Self::SettleMetered => "settle_metered",
            #[cfg(feature = "pq")]
            Self::SettleMeteredTyped(_) => "settle_metered",
            #[cfg(feature = "pq")]
            Self::StoreMeteredCap(_) => "store_metered_cap",
            #[cfg(feature = "pq")]
            Self::CloseMeteredCap => "close_metered_cap",
            Self::EmitEvent => "emit_event",
            #[cfg(feature = "hooks")]
            Self::OpenWithHooks(_) => "open_with_hooks",
            #[cfg(feature = "hooks")]
            Self::TopUpWithHooks(_) => "top_up_with_hooks",
            #[cfg(feature = "hooks")]
            Self::DistributeWithHooks(_) => "distribute_with_hooks",
            #[cfg(feature = "hooks")]
            Self::WithdrawPayerWithHooks => "withdraw_payer_with_hooks",
            #[cfg(feature = "pq")]
            Self::AllocateSignerKey(_) => "allocate_signer_key",
            #[cfg(feature = "pq")]
            Self::RegisterSigner(_) => "register_signer",
        }
    }

    pub fn from_bytes(data: &'a [u8]) -> Result<Self, ProgramError> {
        let (disc, rest) = data
            .split_first()
            .ok_or(ProgramError::InvalidInstructionData)?;

        match *disc {
            open::DISCRIMINATOR => Ok(Self::Open(open::OpenArgs::load(rest)?)),
            #[cfg(not(feature = "pq"))]
            settle::DISCRIMINATOR => Ok(Self::Settle),
            #[cfg(feature = "pq")]
            settle::DISCRIMINATOR => Ok(Self::SettleTyped(
                crate::instructions::helpers::typed_voucher::TypedVoucherArgs::load(rest)?,
            )),
            top_up::DISCRIMINATOR => Ok(Self::TopUp(top_up::TopUpArgs::load(rest)?)),
            #[cfg(not(feature = "pq"))]
            settle_and_seal::DISCRIMINATOR => Ok(Self::SettleAndSeal(
                settle_and_seal::SettleAndSealArgs::load(rest)?,
            )),
            #[cfg(feature = "pq")]
            settle_and_seal::DISCRIMINATOR => Ok(Self::SettleAndSealTyped(
                settle_and_seal::TypedSettleAndSealArgs::load(rest)?,
            )),
            request_close::DISCRIMINATOR => Ok(Self::RequestClose),
            seal::DISCRIMINATOR => Ok(Self::Seal),
            distribute::DISCRIMINATOR => {
                Ok(Self::Distribute(distribute::DistributeArgs::load(rest)?))
            }
            withdraw_payer::DISCRIMINATOR => Ok(Self::WithdrawPayer),
            reclaim::DISCRIMINATOR => Ok(Self::Reclaim),
            #[cfg(not(feature = "pq"))]
            settle_metered::DISCRIMINATOR => Ok(Self::SettleMetered),
            #[cfg(feature = "pq")]
            pq_metered::SETTLE => Ok(Self::SettleMeteredTyped(rest)),
            #[cfg(feature = "pq")]
            pq_metered::STORE => Ok(Self::StoreMeteredCap(rest)),
            #[cfg(feature = "pq")]
            pq_metered::CLOSE if rest.is_empty() => Ok(Self::CloseMeteredCap),
            emit_event::DISCRIMINATOR => Ok(Self::EmitEvent),
            #[cfg(feature = "hooks")]
            open::WITH_HOOKS_DISCRIMINATOR => {
                Ok(Self::OpenWithHooks(open::OpenArgs::load_with_hooks(rest)?))
            }
            #[cfg(feature = "hooks")]
            top_up::WITH_HOOKS_DISCRIMINATOR => {
                Ok(Self::TopUpWithHooks(top_up::TopUpArgs::load(rest)?))
            }
            #[cfg(feature = "hooks")]
            distribute::WITH_HOOKS_DISCRIMINATOR => Ok(Self::DistributeWithHooks(
                distribute::DistributeArgs::load(rest)?,
            )),
            #[cfg(feature = "hooks")]
            withdraw_payer::WITH_HOOKS_DISCRIMINATOR if rest.is_empty() => {
                Ok(Self::WithdrawPayerWithHooks)
            }
            #[cfg(feature = "pq")]
            allocate_signer_key::DISCRIMINATOR => Ok(Self::AllocateSignerKey(
                allocate_signer_key::AllocateSignerKeyArgs::load(rest)?,
            )),
            #[cfg(feature = "pq")]
            register_signer::DISCRIMINATOR => Ok(Self::RegisterSigner(
                register_signer::RegisterSignerArgs::load(rest)?,
            )),
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }
}

// The typed deployment has its own settlement payloads and dispatch tests.
#[cfg(all(test, not(feature = "pq")))]
mod tests {
    use super::*;

    // `#[repr(u8)]` lays the discriminant as the leading byte; reading
    // it back requires a raw-pointer cast because `mem::discriminant`
    // is opaque and variants with payloads can't `as u8`.
    fn tag(v: &PaymentChannelsInstruction<'_>) -> u8 {
        unsafe { *core::ptr::from_ref(v).cast::<u8>() }
    }

    #[test]
    fn discriminators_match_variants() {
        let top_up: top_up::TopUpArgs = unsafe { core::mem::zeroed() };
        let saf: settle_and_seal::SettleAndSealArgs = unsafe { core::mem::zeroed() };

        let open_data = [0u8; 28 + 4];
        let open = open::OpenArgs::load(&open_data).unwrap();
        let distribute_data = 0u32.to_le_bytes();
        let distribute = distribute::DistributeArgs::load(&distribute_data).unwrap();

        assert_eq!(
            tag(&PaymentChannelsInstruction::Open(open)),
            open::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::Settle),
            settle::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::TopUp(&top_up)),
            top_up::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::SettleAndSeal(&saf)),
            settle_and_seal::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::RequestClose),
            request_close::DISCRIMINATOR,
        );
        assert_eq!(tag(&PaymentChannelsInstruction::Seal), seal::DISCRIMINATOR,);
        assert_eq!(
            tag(&PaymentChannelsInstruction::Distribute(distribute)),
            distribute::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::WithdrawPayer),
            withdraw_payer::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::Reclaim),
            reclaim::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::SettleMetered),
            settle_metered::DISCRIMINATOR,
        );
        assert_eq!(
            tag(&PaymentChannelsInstruction::EmitEvent),
            emit_event::DISCRIMINATOR,
        );
    }
}
