#[cfg(feature = "idl")]
use codama::CodamaType;
use core::mem::size_of;
use pinocchio::{
    AccountView, Address, ProgramResult,
    error::ProgramError,
    sysvars::{Sysvar, clock::Clock},
};

use crate::errors::PaymentChannelsError;
#[cfg(feature = "pq")]
use crate::instructions::helpers::typed_voucher::{TypedVoucherArgs, verify_typed_voucher};
#[cfg(not(feature = "pq"))]
use crate::instructions::helpers::voucher::{verify_metered_pair, verify_voucher};
use crate::state::channel::{Channel, ChannelStatus};
use crate::state::{Transmutable, load};

/// Instruction discriminator byte for `settleAndSeal`.
pub const DISCRIMINATOR: u8 = 4;

/// [`SettleAndSealArgs::has_voucher`] value that skips voucher verification.
pub const NO_VOUCHER: u8 = 0;

/// [`SettleAndSealArgs::has_voucher`] value that applies the v1 voucher in
/// the slot immediately before this instruction, as in `settle`.
#[cfg(not(feature = "pq"))]
pub const V1_VOUCHER: u8 = 1;

/// [`SettleAndSealArgs::has_voucher`] value that selects the metered
/// cap/claim pair in the two slots immediately before this instruction (cap
/// first, claim second), as in `settle_metered`.
#[cfg(not(feature = "pq"))]
pub const METERED_VOUCHER: u8 = 2;

/// Cooperative-close payload: a single option-tag byte. When a voucher is
/// applied it is read from the bundled Ed25519 precompile ix(s) — the same
/// source as `settle` / `settle_metered` — so it is never duplicated in this
/// instruction's data.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "idl", derive(CodamaType))]
pub struct SettleAndSealArgs {
    /// Voucher tag: `0` skips the voucher (lock whatever is already in
    /// [`settled`](crate::Channel::settled)); `1` applies the v1 voucher
    /// carried by the preceding Ed25519 precompile ix first, under the same
    /// freshness and monotonicity rules as `settle`; `2` applies the metered
    /// cap/claim precompile pair in the two slots immediately before this
    /// instruction (cap first, claim second) first, advancing `settled` to the claim
    /// under `settled < claim <= cap <= deposit`. Any other value is rejected
    /// with `InvalidInstructionData`.
    pub has_voucher: u8,
}

impl SettleAndSealArgs {
    pub const LEN: usize = size_of::<Self>();

    pub fn load(data: &[u8]) -> Result<&Self, ProgramError> {
        unsafe { load::<Self>(data) }.map_err(|_| ProgramError::InvalidInstructionData)
    }
}

unsafe impl Transmutable for SettleAndSealArgs {
    const LEN: usize = size_of::<Self>();
}

#[cfg(not(feature = "pq"))]
pub struct SettleAndSealAccounts<'a> {
    pub payee: &'a AccountView,
    /// [`settled`](crate::Channel::settled),
    /// [`status`](crate::Channel::status), and
    /// [`closure_started_at`](crate::Channel::closure_started_at) all get
    /// written.
    pub channel: &'a mut AccountView,
    /// Consulted only when
    /// [`SettleAndSealArgs::has_voucher`] != [`NO_VOUCHER`].
    pub instructions_sysvar: &'a AccountView,
}

#[cfg(not(feature = "pq"))]
impl<'a> TryFrom<&'a mut [AccountView]> for SettleAndSealAccounts<'a> {
    type Error = ProgramError;

    fn try_from(accounts: &'a mut [AccountView]) -> Result<Self, Self::Error> {
        let [payee, channel, instructions_sysvar] = accounts else {
            return Err(PaymentChannelsError::NotEnoughAccountKeys.into());
        };
        Ok(Self {
            payee,
            channel,
            instructions_sysvar,
        })
    }
}

/// Payee-signed cooperative close: optionally commits a final
/// voucher, locks the watermark, and moves to `SEALED`. From `OPEN`,
/// [`closure_started_at`](crate::Channel::closure_started_at) stays 0.
/// From `CLOSING`, callable only mid-grace and resets
/// [`closure_started_at`](crate::Channel::closure_started_at) to 0.
#[cfg(not(feature = "pq"))]
pub fn process(
    _program_id: &Address,
    accounts: &mut [AccountView],
    args: &SettleAndSealArgs,
) -> ProgramResult {
    let accs = SettleAndSealAccounts::try_from(accounts)?;

    if !accs.payee.is_signer() {
        return Err(PaymentChannelsError::MissingRequiredSignature.into());
    }

    // Capture before mutable borrow of channel below.
    let channel_address = *accs.channel.address();
    let now = Clock::get()?.unix_timestamp;

    let mut ch = Channel::from_account_mut(accs.channel)?;

    check_seal_preconditions(accs.payee, &ch, now)?;

    match args.has_voucher {
        NO_VOUCHER => {}
        V1_VOUCHER => {
            let new_watermark =
                verify_voucher(&channel_address, &ch, accs.instructions_sysvar, now)?;
            ch.set_settled(new_watermark);
        }
        METERED_VOUCHER => {
            let new_watermark =
                verify_metered_pair(&channel_address, &ch, accs.instructions_sysvar, now)?;
            ch.set_settled(new_watermark);
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    }

    seal(&mut ch);
    Ok(())
}

/// Status and payee checks shared by every cooperative close: `OPEN`, or
/// `CLOSING` before the grace deadline, and `payee` is the channel's.
pub(crate) fn check_seal_preconditions(
    payee: &AccountView,
    ch: &Channel,
    now: i64,
) -> ProgramResult {
    check_seal_window(ch, now)?;
    if payee.address() != &ch.payee {
        return Err(PaymentChannelsError::InvalidChannelPayee.into());
    }
    Ok(())
}

pub(super) fn check_seal_window(ch: &Channel, now: i64) -> ProgramResult {
    if seal_window_open(ch, now)? {
        Ok(())
    } else {
        Err(PaymentChannelsError::InvalidChannelStatus.into())
    }
}

pub(super) fn seal_window_open(ch: &Channel, now: i64) -> Result<bool, ProgramError> {
    match ChannelStatus::try_from(ch.status)? {
        ChannelStatus::Open => Ok(true),
        ChannelStatus::Closing => {
            let deadline = ch
                .closure_started_at()
                .checked_add(ch.grace_period() as i64)
                .ok_or(ProgramError::ArithmeticOverflow)?;
            Ok(now < deadline)
        }
        ChannelStatus::Sealed | ChannelStatus::Distributed => Ok(false),
    }
}

/// Lock the watermark: `SEALED`, grace cleared.
pub(crate) fn seal(ch: &mut Channel) {
    ch.status = ChannelStatus::Sealed as u8;
    ch.set_closure_started_at(0);
}

/// [`TypedSettleAndSealArgs`] tag of a typed voucher (`pq` build).
#[cfg(feature = "pq")]
pub const TYPED_VOUCHER: u8 = 1;

/// `pq` build payload: `has_voucher (1)`, then the typed voucher when it is
/// [`TYPED_VOUCHER`], a cached claim (2), or an inline cap/claim pair (3).
#[cfg(feature = "pq")]
#[derive(Debug, Clone, Copy)]
pub enum TypedSettleAndSealArgs<'a> {
    None,
    Voucher(TypedVoucherArgs<'a>),
    Metered { inline: bool, data: &'a [u8] },
}

#[cfg(feature = "pq")]
impl<'a> TypedSettleAndSealArgs<'a> {
    pub fn load(data: &'a [u8]) -> Result<Self, ProgramError> {
        match data.split_first() {
            Some((&NO_VOUCHER, [])) => Ok(Self::None),
            Some((&TYPED_VOUCHER, typed)) => Ok(Self::Voucher(TypedVoucherArgs::load(typed)?)),
            Some((&mode @ (2 | 3), data)) => Ok(Self::Metered {
                inline: mode == 3,
                data,
            }),
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }
}

/// The typed IDL visitor expands this original option into all four wire tags.
#[cfg(all(feature = "idl", feature = "pq"))]
#[allow(dead_code)]
#[derive(CodamaType)]
#[codama(name = "typed_settle_and_seal_args")]
pub struct TypedSettleAndSealArgsWire {
    pub voucher: Option<crate::instructions::helpers::typed_voucher::TypedVoucherArgs<'static>>,
}

/// `pq` build of the payee-signed cooperative close:
/// Payee and channel, plus the ordinary signer key or the two metered accounts.
#[cfg(feature = "pq")]
pub fn process_typed(
    program_id: &Address,
    accounts: &mut [AccountView],
    args: &TypedSettleAndSealArgs<'_>,
) -> ProgramResult {
    let [payee, channel, extra @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payee.is_signer() {
        return Err(PaymentChannelsError::MissingRequiredSignature.into());
    }
    let channel_address = *channel.address();
    let now = Clock::get()?.unix_timestamp;
    let mut ch = Channel::from_account_mut(channel)?;
    check_seal_preconditions(payee, &ch, now)?;

    let watermark = match (args, extra) {
        (TypedSettleAndSealArgs::None, []) => ch.settled(),
        (TypedSettleAndSealArgs::Voucher(typed), [signer_key]) => {
            verify_typed_voucher(program_id, &channel_address, &ch, signer_key, typed, now)?
        }
        (TypedSettleAndSealArgs::Metered { inline, data }, keys) => {
            super::pq_metered::verify(program_id, &channel_address, &ch, keys, *inline, data, now)?
        }
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    ch.set_settled(watermark);
    seal(&mut ch);
    Ok(())
}
