//! Execute the program in Mollusk (SBPFv0) and LiteSVM (SBPFv3).
//! The local transaction wrapper is for program execution only. The v2
//! envelope sizes are measured separately in scripts/pq_metered_wire.py.
#![cfg(feature = "pq")]

mod common;

use std::collections::BTreeMap;

use common::{ChannelBuilder, PROGRAM_ID, ProgramLoader, SYSTEM_PROGRAM};
use litesvm::LiteSVM;
use ml_dsa::{MlDsa44, SigningKey};
use mollusk_svm::{
    Mollusk,
    program::keyed_account_for_system_program,
    result::{InstructionResult, ProgramResult, types::TransactionResult},
};
use payment_channels::{
    CapVoucherArgs, Channel, ChannelStatus, ClaimVoucherArgs, PaymentChannelsError as Error,
    Transmutable,
    instructions::{
        helpers::{
            typed_signer::{SignatureScheme, TYPED_SIGNER_SEED},
            typed_voucher::voucher_context,
        },
        pq_metered::find_receipt_address,
    },
    state::{
        load,
        signer_key::{SignerKeyHeader, find_signer_key_address, init_header},
    },
};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction, error::InstructionError};
use solana_keypair::Keypair;
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

const NOW: i64 = 10_000;
const CHANNEL: Pubkey = Pubkey::new_from_array([13; 32]);
const PAYER: Pubkey = Pubkey::new_from_array([14; 32]);
const SCHEME: SignatureScheme = SignatureScheme::MlDsa44;
const FUNDS: u64 = 1_000_000_000;

fn account(data: Vec<u8>) -> Account {
    Account {
        lamports: FUNDS,
        data,
        owner: PROGRAM_ID,
        ..Account::default()
    }
}

struct Authority {
    key: SigningKey<MlDsa44>,
    address: Pubkey,
    registered: Pubkey,
}

impl Authority {
    // Prepare once outside the measurements, as registerSigner does on chain.
    fn new(seed: u8, accounts: &mut BTreeMap<Pubkey, Account>) -> Self {
        let key = SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
        let pk = key.expanded_key().verifying_key().encode();
        let digest = const_crypto::sha2::Sha256::new()
            .update(pk.as_slice())
            .finalize();
        let (address, typed_bump) = Pubkey::find_program_address(
            &[TYPED_SIGNER_SEED, &[SCHEME as u8], &digest],
            &SYSTEM_PROGRAM,
        );
        let (registered, bump) = find_signer_key_address(&address, &PROGRAM_ID);
        let mut data = vec![0; SignerKeyHeader::account_len(SCHEME)];
        let stored = init_header(&mut data, SCHEME, bump, typed_bump, &address).unwrap();
        SCHEME.prepare(pk.as_slice(), stored).unwrap();
        accounts.insert(registered, account(data));
        Self {
            key,
            address,
            registered,
        }
    }

    fn sign(&self, voucher: &impl Transmutable) -> Vec<u8> {
        let payload = voucher.as_bytes();
        let signature = self
            .key
            .expanded_key()
            .sign_deterministic(payload, &voucher_context(&PROGRAM_ID))
            .unwrap()
            .encode();
        [payload, &[SCHEME as u8], signature.as_slice()].concat()
    }
}

struct Fixture {
    svm: Mollusk,
    accounts: BTreeMap<Pubkey, Account>,
    client: Authority,
    operator: Authority,
    receipt: Pubkey,
    signed_cap: Vec<u8>,
}

fn read(key: Pubkey) -> AccountMeta {
    AccountMeta::new_readonly(key, false)
}

fn write(key: Pubkey) -> AccountMeta {
    AccountMeta::new(key, false)
}

fn ix(accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
    Instruction {
        program_id: PROGRAM_ID,
        accounts,
        data,
    }
}

impl Fixture {
    fn new() -> Self {
        let mut svm = Mollusk::load_program();
        svm.sysvars.clock.unix_timestamp = NOW;
        let mut accounts = BTreeMap::from([
            keyed_account_for_system_program(),
            (
                PAYER,
                Account {
                    lamports: FUNDS,
                    ..Account::default()
                },
            ),
        ]);
        let client = Authority::new(1, &mut accounts);
        let operator = Authority::new(2, &mut accounts);
        let channel = ChannelBuilder::new()
            .deposit(100)
            .authorized_signer(client.address)
            .payee(PAYER)
            .grace_period(60)
            .build();
        accounts.insert(CHANNEL, account(channel));
        let cap = CapVoucherArgs::new(CHANNEL, 80, NOW + 120, operator.address);
        let signed_cap = client.sign(&cap);
        let receipt = find_receipt_address(&PROGRAM_ID, &cap).0;
        accounts.insert(receipt, Account::default());
        Self {
            svm,
            accounts,
            client,
            operator,
            receipt,
            signed_cap,
        }
    }

    fn channel(&self) -> &Channel {
        // SAFETY: Channel stores only byte arrays and address bytes.
        unsafe { load::<Channel>(&self.accounts[&CHANNEL].data) }.unwrap()
    }

    fn store(&self) -> Instruction {
        ix(
            vec![
                AccountMeta::new(PAYER, true),
                read(CHANNEL),
                read(self.client.registered),
                write(self.receipt),
                read(SYSTEM_PROGRAM),
            ],
            [&[17][..], &self.signed_cap].concat(),
        )
    }

    fn close(&self) -> Instruction {
        ix(
            vec![read(CHANNEL), write(self.receipt), write(PAYER)],
            vec![18],
        )
    }

    fn settle(&self, amount: u64, inline: bool, seal: bool) -> Instruction {
        let mut accounts = vec![
            write(CHANNEL),
            read(if inline {
                self.client.registered
            } else {
                self.receipt
            }),
            read(self.operator.registered),
        ];
        let mut data = if seal {
            accounts.insert(0, AccountMeta::new_readonly(PAYER, true));
            vec![4, 2 + u8::from(inline)]
        } else {
            vec![14, u8::from(inline)]
        };
        if inline {
            data.extend_from_slice(&self.signed_cap);
        }
        let claim = ClaimVoucherArgs::new(CHANNEL, amount, 0);
        data.extend(self.operator.sign(&claim));
        ix(accounts, data)
    }

    fn execute(&self, ix: &Instruction) -> InstructionResult {
        let input: Vec<_> = ix
            .accounts
            .iter()
            .map(|m| (m.pubkey, self.accounts[&m.pubkey].clone()))
            .collect();
        self.svm.process_instruction(ix, &input)
    }

    fn apply(&mut self, ix: Instruction) -> u64 {
        let result = self.execute(&ix);
        assert_eq!(result.program_result, ProgramResult::Success);
        self.accounts.extend(result.resulting_accounts);
        result.compute_units_consumed
    }

    fn bundle(&self, instructions: &[Instruction]) -> TransactionResult {
        let input: Vec<_> = self.accounts.clone().into_iter().collect();
        self.svm
            .process_transaction_instructions(instructions, &input)
    }

    fn reject(&self, ix: Instruction, error: Error) {
        let result = self.execute(&ix);
        assert_eq!(
            result.program_result,
            ProgramResult::Failure(ProgramError::Custom(error as u32))
        );
        for (key, after) in result.resulting_accounts {
            assert_eq!(after, self.accounts[&key]);
        }
    }
}

#[test]
fn bundled_registration_is_atomic_and_final_settlement_can_return_rent() {
    let mut f = Fixture::new();
    let rejected = f.bundle(&[f.store(), f.settle(81, false, false)]);
    assert_eq!(
        rejected.raw_result,
        Err(TransactionError::InstructionError(
            1,
            InstructionError::Custom(Error::ClaimExceedsCap as u32)
        ))
    );
    for (key, after) in rejected.resulting_accounts {
        assert_eq!(after, f.accounts[&key]);
    }

    let first = f.bundle(&[f.store(), f.settle(10, false, false)]);
    assert_eq!(first.raw_result, Ok(()));
    f.accounts.extend(first.resulting_accounts);
    assert_eq!(f.channel().settled(), 10);
    assert!(f.accounts[&f.receipt].lamports > 0);
    let last = f.bundle(&[f.settle(80, false, false), f.close()]);
    assert_eq!(last.raw_result, Ok(()));
    f.accounts.extend(last.resulting_accounts);
    assert_eq!(f.channel().settled(), 80);
    assert_eq!(f.accounts[&f.receipt].lamports, 0);
    assert_eq!(f.accounts[&PAYER].lamports, FUNDS);
    println!(
        "PQ_METERED store_and_claim_cu={} claim_and_cleanup_cu={}",
        first.compute_units_consumed, last.compute_units_consumed
    );
}

// LiteSVM 0.13 can load the deployment ISA but has no typed v2 transport.
// Simulate a synthetic local carrier with a test-only payer. Both ML-DSA
// vouchers are verified on the real program path. No RPC or network submission.
fn simulate(svm: &mut LiteSVM, payer: &Keypair, ixs: &mut [Instruction]) -> u64 {
    for m in ixs.iter_mut().flat_map(|ix| ix.accounts.iter_mut()) {
        if m.pubkey == PAYER {
            m.pubkey = payer.pubkey();
        }
    }
    let instructions = [common::compute_budget_ix(1_400_000)];
    let tx = Transaction::new_signed_with_payer(
        &[&instructions[..], ixs].concat(),
        Some(&payer.pubkey()),
        &[payer],
        svm.latest_blockhash(),
    );
    let result = svm.simulate_transaction(tx).expect("local v3 execution");
    for (address, account) in result.post_accounts {
        svm.set_account(address, account.into()).unwrap();
    }
    result.meta.compute_units_consumed
}

#[test]
fn v3_complete_workloads() {
    let path = std::env::var("PAYMENT_CHANNELS_V3_SO")
        .unwrap_or_else(|_| "../../target/deploy-pq-v3/payment_channels.so".into());
    let mut f = Fixture::new();
    let payer = Keypair::new_from_array([88; 32]);
    let mut base = LiteSVM::load_program_at(&path);
    common::set_clock(&mut base, NOW);
    for (address, entry) in &f.accounts {
        if *address != SYSTEM_PROGRAM && *address != f.receipt {
            let key = if *address == PAYER {
                payer.pubkey()
            } else {
                *address
            };
            base.set_account(key, entry.clone()).unwrap();
        }
    }
    // Hold the final amount fixed. Vary both claims per cap and the number of caps.
    for (n, caps) in [
        (1, 1),
        (2, 1),
        (3, 1),
        (4, 1),
        (8, 1),
        (8, 2),
        (8, 4),
        (8, 8),
    ] {
        for plan in ["inline", "split", "bundled"] {
            let mut svm = base.clone();
            let mut units = Vec::new();
            let span = n / caps;
            for group in 0..caps {
                let limit = (group + 1) * 80 / caps;
                let cap = CapVoucherArgs::new(CHANNEL, limit, NOW + 120, f.operator.address);
                f.signed_cap = f.client.sign(&cap);
                f.receipt = find_receipt_address(&PROGRAM_ID, &cap).0;
                if plan == "split" {
                    units.push(simulate(&mut svm, &payer, &mut [f.store()]));
                }
                for i in 1..=span {
                    let amount = 80 * (group * span + i) / n;
                    let mut ixs = Vec::with_capacity(3);
                    if plan == "bundled" && i == 1 {
                        ixs.push(f.store());
                    }
                    ixs.push(f.settle(amount, plan == "inline", false));
                    if plan != "inline" && i == span {
                        ixs.push(f.close());
                    }
                    units.push(simulate(&mut svm, &payer, &mut ixs));
                    assert_eq!(
                        common::read_channel(&svm, &CHANNEL, Channel::settled),
                        amount
                    );
                }
                assert_eq!(svm.get_balance(&f.receipt).unwrap_or(0), 0);
            }
            println!(
                "PQ_V3 claims={n} caps={caps} plan={plan} total_cu={} tx_cu={units:?}",
                units.iter().sum::<u64>()
            );
        }
    }
}

#[test]
fn cached_and_inline_have_the_same_watermarks_and_close() {
    let mut cache = Fixture::new();
    let mut direct = Fixture::new();
    let store_cu = cache.apply(cache.store());
    let receipt = &cache.accounts[&cache.receipt];
    assert_eq!(receipt.owner, PROGRAM_ID);
    assert!(receipt.lamports > 0);
    assert_eq!(cache.accounts[&PAYER].lamports + receipt.lamports, FUNDS);
    println!(
        "PQ_METERED store_cu={store_cu} bytes={} rent_lamports={}",
        receipt.data.len(),
        receipt.lamports
    );
    let mut cached_total = store_cu;
    let mut inline_total = 0;
    for n in 1..=8 {
        let amount = n * 10;
        let cached_cu = cache.apply(cache.settle(amount, false, false));
        let inline_cu = direct.apply(direct.settle(amount, true, false));
        cached_total += cached_cu;
        inline_total += inline_cu;
        assert_eq!(cache.channel().settled(), amount);
        assert_eq!(cache.accounts[&CHANNEL], direct.accounts[&CHANNEL]);
        println!(
            "PQ_METERED n={n} cached_cu={cached_cu} inline_cu={inline_cu} cached_with_store={cached_total} inline_total={inline_total}"
        );
    }
    let cleanup = cache.apply(cache.close());
    assert_eq!(cache.accounts[&PAYER].lamports, FUNDS);
    assert_eq!(cache.accounts[&cache.receipt].lamports, 0);
    assert!(cache.accounts[&cache.receipt].data.is_empty());
    println!("PQ_METERED cleanup_cu={cleanup}");
}

#[test]
fn final_claim_during_grace_is_payee_signed_and_seals_the_channel() {
    for inline in [false, true] {
        let mut f = Fixture::new();
        if !inline {
            f.apply(f.store());
        }
        let data = &mut f.accounts.get_mut(&CHANNEL).unwrap().data;
        // SAFETY: the fixture's channel was constructed by ChannelBuilder.
        let ch = unsafe { payment_channels::load_mut::<Channel>(data) }.unwrap();
        ch.status = ChannelStatus::Closing as u8;
        ch.set_closure_started_at(NOW);
        let mut unsigned = f.settle(50, inline, true);
        unsigned.accounts[0].is_signer = false;
        f.reject(unsigned, Error::MissingRequiredSignature);
        f.reject(f.settle(50, inline, false), Error::InvalidChannelStatus);
        f.svm.sysvars.clock.unix_timestamp = NOW + 60;
        f.reject(f.settle(50, inline, true), Error::InvalidChannelStatus);
        f.svm.sysvars.clock.unix_timestamp = NOW + 59;
        let cu = f.apply(f.settle(50, inline, true));
        assert_eq!(f.channel().status, ChannelStatus::Sealed as u8);
        assert_eq!(f.channel().settled(), 50);
        assert_eq!(f.channel().closure_started_at(), 0);
        println!("PQ_METERED seal_inline={inline} cu={cu}");
        if !inline {
            f.apply(f.close());
            assert_eq!(f.accounts[&PAYER].lamports, FUNDS);
        }
    }
}

#[test]
fn rejects_invalid_cap_or_claim_and_rechecks_expiry() {
    let mut f = Fixture::new();
    let mut bad_cap = f.store();
    bad_cap.data[1 + CapVoucherArgs::LEN + 1] ^= 1;
    f.reject(bad_cap, Error::VoucherSignatureInvalid);
    f.apply(f.store());
    f.apply(f.settle(10, false, false));
    for inline in [false, true] {
        f.reject(
            f.settle(10, inline, false),
            Error::VoucherWatermarkNotMonotonic,
        );
        f.reject(f.settle(81, inline, false), Error::ClaimExceedsCap);
        let mut forged = f.settle(20, inline, false);
        let signature = forged.data.len() - SCHEME.signature_len();
        forged.data[signature] ^= 1;
        f.reject(forged, Error::VoucherSignatureInvalid);
    }
    f.svm.sysvars.clock.unix_timestamp = NOW + 120;
    for inline in [false, true] {
        f.reject(f.settle(20, inline, false), Error::VoucherExpired);
    }
    f.apply(f.close());
    assert_eq!(f.accounts[&PAYER].lamports, FUNDS);
}

#[test]
fn independent_receipts_share_a_single_channel_watermark() {
    let mut f = Fixture::new();
    f.apply(f.store());
    let first = f.receipt;
    let second = CapVoucherArgs::new(CHANNEL, 100, 0, f.operator.address);
    f.receipt = find_receipt_address(&PROGRAM_ID, &second).0;
    assert_ne!(first, f.receipt);
    f.accounts.insert(f.receipt, Account::default());
    f.signed_cap = f.client.sign(&second);
    f.apply(f.store());

    // The first cap remains valid after publication of the second one.
    let mut original = f.settle(80, false, false);
    original.accounts[1] = read(first);
    f.apply(original);
    f.reject(
        f.settle(80, false, false),
        Error::VoucherWatermarkNotMonotonic,
    );
    f.apply(f.settle(100, false, false));
    assert_eq!(f.channel().settled(), 100);
    f.apply(f.close());
    f.receipt = first;
    f.apply(f.close());
    assert_eq!(f.accounts[&PAYER].lamports, FUNDS);
}

#[test]
fn a_store_retry_cannot_take_over_the_original_refund() {
    let mut f = Fixture::new();
    let other = Pubkey::new_from_array([15; 32]);
    f.accounts.insert(other, f.accounts[&PAYER].clone());
    f.apply(f.store());
    let original_receipt = f.accounts[&f.receipt].clone();
    let mut retry = f.store();
    retry.accounts[0] = AccountMeta::new(other, true);
    f.apply(retry);
    assert_eq!(f.accounts[&f.receipt], original_receipt);
    assert_eq!(f.accounts[&other].lamports, FUNDS);
    assert_eq!(
        f.accounts[&PAYER].lamports,
        FUNDS - original_receipt.lamports
    );
    f.reject(f.close(), Error::ChannelCloseTooEarly);

    // Distribution may already have reclaimed the channel before the cap expires.
    f.accounts.insert(CHANNEL, Account::default());
    let mut redirected = f.close();
    redirected.accounts[2] = write(other);
    f.reject(redirected, Error::InvalidChannelRentPayer);
    f.apply(f.close());
    assert_eq!(f.accounts[&PAYER].lamports, FUNDS);
    assert_eq!(f.accounts[&other].lamports, FUNDS);
    assert_eq!(f.accounts[&f.receipt].lamports, 0);
}

#[test]
fn claim_deadline_operator_and_wire_lengths_are_checked_in_both_modes() {
    let mut f = Fixture::new();
    let other = Authority::new(3, &mut f.accounts);
    let claim = ClaimVoucherArgs::new(CHANNEL, 10, 0);
    let wrong_operator = other.sign(&claim);
    let expired = f.operator.sign(&ClaimVoucherArgs::new(CHANNEL, 10, NOW));
    let mut bad_cap = f.store();
    bad_cap.data.push(0);
    f.reject(bad_cap, Error::TypedVoucherMalformed);
    f.apply(f.store());

    for inline in [false, true] {
        let valid = f.settle(10, inline, false);
        let claim_start = valid.data.len() - expired.len();
        let mut stale = valid.clone();
        stale.data[claim_start..].copy_from_slice(&expired);
        f.reject(stale, Error::VoucherExpired);

        let mut mismatch = valid.clone();
        mismatch.accounts[2] = read(other.registered);
        mismatch.data[claim_start..].copy_from_slice(&wrong_operator);
        f.reject(mismatch, Error::VoucherOperatorMismatch);

        let mut truncated = valid.clone();
        truncated.data.pop();
        f.reject(truncated, Error::TypedVoucherMalformed);
        let mut trailing = valid;
        trailing.data.push(0);
        f.reject(trailing, Error::TypedVoucherMalformed);
    }
}

#[test]
fn deposit_bound_is_checked_at_registration_and_at_settlement() {
    let mut f = Fixture::new();
    f.apply(f.store());
    // Synthetic state: ordinary top-ups can only increase the deposit.
    // Lower it here to prove that even an existing receipt rechecks this bound.
    let data = &mut f.accounts.get_mut(&CHANNEL).unwrap().data;
    // SAFETY: the fixture's channel was constructed by ChannelBuilder.
    let channel = unsafe { payment_channels::load_mut::<Channel>(data) }.unwrap();
    channel.set_deposit(79);
    f.reject(f.store(), Error::VoucherOverDeposit);
    for inline in [false, true] {
        f.reject(f.settle(10, inline, false), Error::VoucherOverDeposit);
    }
}

#[test]
fn store_during_grace_preserves_the_payees_final_claim() {
    let mut f = Fixture::new();
    let data = &mut f.accounts.get_mut(&CHANNEL).unwrap().data;
    // SAFETY: the fixture's channel was constructed by ChannelBuilder.
    let channel = unsafe { payment_channels::load_mut::<Channel>(data) }.unwrap();
    channel.payer = PAYER;
    let request = ix(
        vec![AccountMeta::new_readonly(PAYER, true), write(CHANNEL)],
        vec![payment_channels::request_close::DISCRIMINATOR],
    );
    f.apply(request);
    assert_eq!(f.channel().status, ChannelStatus::Closing as u8);
    f.svm.sysvars.clock.unix_timestamp = NOW + 59;
    f.apply(f.store());
    f.reject(f.close(), Error::ChannelCloseTooEarly);
    f.apply(f.settle(50, false, true));
    assert_eq!(f.channel().settled(), 50);
    assert_eq!(f.channel().status, ChannelStatus::Sealed as u8);
    f.apply(f.close());
    assert_eq!(f.accounts[&PAYER].lamports, FUNDS);
}
