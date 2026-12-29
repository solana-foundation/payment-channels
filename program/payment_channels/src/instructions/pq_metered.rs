//! Metered settlement for the typed deployment. A receipt is a verified,
//! immutable copy of one signed cap. It carries no mutable balance. All caps
//! for a channel compete against the same cumulative watermark on Channel.

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{Sysvar, clock::Clock},
};
use pinocchio_system::create_account_with_minimum_balance_signed;

use super::{
    CAP_VOUCHER_MAGIC, CapVoucherArgs,
    helpers::{
        refund_and_close,
        typed_signer::SYSTEM_PROGRAM_ID,
        typed_voucher::TypedVoucherArgs,
        voucher::{validate_channel_and_expiry, validate_metered_claim},
    },
    settle_and_seal::{check_seal_window, seal_window_open},
};
use crate::{
    errors::PaymentChannelsError as Error,
    state::{
        Transmutable,
        channel::{Channel, ChannelStatus},
        load, load_mut,
        signer_key::SignerKey,
    },
};

pub const SETTLE: u8 = 14;
pub const STORE: u8 = 17;
pub const CLOSE: u8 = 18;
const PREFIX: &[u8] = b"metered_cap";
const VERSION: u8 = 1;
// Reserved in the typed deployment only. Channel, tombstone and signer key use 1..=3.
const RECEIPT_TAG: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Receipt {
    tag: u8,
    version: u8,
    rent_payer: Address,
    cap: CapVoucherArgs,
}

// SAFETY: all fields have alignment one and accept every bit pattern.
unsafe impl Transmutable for Receipt {
    const LEN: usize = core::mem::size_of::<Self>();
}
const _: () = assert!(Receipt::LEN == 116);

fn seeds(cap: &CapVoucherArgs) -> [&[u8]; 5] {
    [
        PREFIX,
        cap.channel_id.as_ref(),
        cap.operator.as_ref(),
        &cap.cap_cumulative,
        &cap.expires_at,
    ]
}

pub fn find_receipt_address(program_id: &Address, cap: &CapVoucherArgs) -> (Address, u8) {
    Address::find_program_address(&seeds(cap), program_id)
}

impl Receipt {
    fn read(account: &AccountView, program_id: &Address) -> Result<Self, ProgramError> {
        if !account.owned_by(program_id) {
            return Err(ProgramError::InvalidAccountOwner);
        }
        let data = account.try_borrow()?;
        // SAFETY: exact size checked by load, the layout is entirely bytes.
        let receipt = unsafe { load::<Self>(&data) }?;
        if receipt.tag != RECEIPT_TAG
            || receipt.version != VERSION
            || receipt.cap.magic != CAP_VOUCHER_MAGIC
            || *account.address() != find_receipt_address(program_id, &receipt.cap).0
        {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(*receipt)
    }
}

/// Anyone may fund registration. The verified authority is fixed for the lifetime
/// of this channel address, which includes its unique opening slot.
pub fn store(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, channel, client, receipt, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(Error::MissingRequiredSignature.into());
    }
    if system.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (signed, rest) = TypedVoucherArgs::cap(data)?;
    if !rest.is_empty() {
        return Err(Error::TypedVoucherMalformed.into());
    }
    let cap = signed.voucher;
    let (expected, bump) = find_receipt_address(program_id, cap);
    if receipt.address() != &expected {
        return Err(ProgramError::InvalidSeeds);
    }
    let now = Clock::get()?.unix_timestamp;
    {
        let ch = Channel::from_account(channel)?;
        // During grace the payee can still present a final claim.
        check_seal_window(&ch, now)?;
        validate_channel_and_expiry(&cap.channel_id, channel.address(), cap.expires_at(), now)?;
        if cap.cap_cumulative() > ch.deposit() {
            return Err(Error::VoucherOverDeposit.into());
        }
        if cap.cap_cumulative() <= ch.settled() {
            return Err(Error::VoucherWatermarkNotMonotonic.into());
        }
        let key = SignerKey::from_account(client)?;
        if key.signer() != &ch.authorized_signer {
            return Err(Error::VoucherSignerMismatch.into());
        }
        signed.verify(program_id, &key)?;
    }
    if receipt.owned_by(program_id) {
        // A retry cannot redirect the previous funder's refund.
        let existing = Receipt::read(receipt, program_id)?;
        if existing.cap.as_bytes() != cap.as_bytes() {
            return Err(ProgramError::InvalidAccountData);
        }
        return Ok(());
    }
    if !receipt.owned_by(&SYSTEM_PROGRAM_ID) || receipt.data_len() != 0 {
        return Err(ProgramError::InvalidAccountData);
    }
    let bump = [bump];
    let [prefix, address, operator, limit, expiry] = seeds(cap).map(Seed::from);
    let pda = [
        prefix,
        address,
        operator,
        limit,
        expiry,
        Seed::from(bump.as_ref()),
    ];
    create_account_with_minimum_balance_signed(
        receipt,
        Receipt::LEN,
        program_id,
        payer,
        None,
        &[Signer::from(&pda)],
    )?;
    let mut bytes = receipt.try_borrow_mut()?;
    // SAFETY: allocated exactly Receipt::LEN above, all fields are bytes.
    let value = unsafe { load_mut::<Receipt>(&mut bytes) }?;
    *value = Receipt {
        tag: RECEIPT_TAG,
        version: VERSION,
        rent_payer: *payer.address(),
        cap: *cap,
    };
    Ok(())
}

/// Both settlement routes check the same signed claim and channel bounds.
/// The inline route also verifies the original cap inside this invocation.
pub(super) fn verify(
    program_id: &Address,
    address: &Address,
    channel: &Channel,
    accounts: &[AccountView],
    inline: bool,
    data: &[u8],
    now: i64,
) -> Result<u64, ProgramError> {
    let [source, operator] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let operator = SignerKey::from_account(operator)?;
    let (cap, proof, claim_data) = if inline {
        let (signed, tail) = TypedVoucherArgs::cap(data)?;
        let client = SignerKey::from_account(source)?;
        if client.signer() != &channel.authorized_signer {
            return Err(Error::VoucherSignerMismatch.into());
        }
        (*signed.voucher, Some((signed, client)), tail)
    } else {
        (Receipt::read(source, program_id)?.cap, None, data)
    };
    let claim = TypedVoucherArgs::claim(claim_data)?;
    validate_channel_and_expiry(&cap.channel_id, address, cap.expires_at(), now)?;
    let watermark = validate_metered_claim(
        address,
        channel,
        &cap,
        operator.signer().as_array(),
        claim.voucher,
        now,
    )?;
    if let Some((signed, client)) = proof {
        signed.verify(program_id, &client)?;
    }
    claim.verify(program_id, &operator)?;
    Ok(watermark)
}

pub fn settle(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [channel, keys @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (inline, data) = match data.split_first() {
        Some((0, tail)) => (false, tail),
        Some((1, tail)) => (true, tail),
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    let address = *channel.address();
    let mut ch = Channel::from_account_mut(channel)?;
    if ch.status != ChannelStatus::Open as u8 {
        return Err(Error::InvalidChannelStatus.into());
    }
    let watermark = verify(
        program_id,
        &address,
        &ch,
        keys,
        inline,
        data,
        Clock::get()?.unix_timestamp,
    )?;
    ch.set_settled(watermark);
    Ok(())
}

/// Refund only the original payer, even after channel distribution has
/// deallocated the channel. A still usable authorization cannot be evicted.
pub fn close(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [channel, receipt, payer] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let saved = Receipt::read(receipt, program_id)?;
    if payer.address() != &saved.rent_payer {
        return Err(Error::InvalidChannelRentPayer.into());
    }
    let cap = &saved.cap;
    if channel.address() != &cap.channel_id {
        return Err(Error::VoucherChannelMismatch.into());
    }
    let now = Clock::get()?.unix_timestamp;
    if !(channel.owned_by(&SYSTEM_PROGRAM_ID) && channel.data_len() == 0) {
        let ch = Channel::from_account(channel)?;
        let expired = cap.expires_at() != 0 && now >= cap.expires_at();
        let spent = ch.settled() >= cap.cap_cumulative();
        if !expired && !spent && seal_window_open(&ch, now)? {
            return Err(Error::ChannelCloseTooEarly.into());
        }
    }
    refund_and_close(receipt, payer)
}
