# Metered settlement on the pq build

The `pq` build uses the typed signers from [#114](https://github.com/solana-foundation/payment-channels/pull/114)
for the metered vouchers described in [#110](https://github.com/solana-foundation/payment-channels/pull/110).
The client signs a cumulative ceiling for an operator. The operator signs a
cumulative claim for actual usage. An accepted claim advances the channel's
settled amount. Distribution remains a separate step.

## Choosing a transaction layout

Count how often the same signed cap will appear **on chain**. A thousand
requests that result in one claim count as one use.

* At 8,192 bytes, store the cap first, then submit the claim in a separate
  transaction. A single ML-DSA-44 fee payer also funds the receipt.
* At 12,288 bytes, submit both vouchers inline for a one-off settlement.
  This avoids the receipt account and rent entirely.
* When the same cap covers multiple on-chain claims and 12,288 bytes are
  available, bundle registration with the first claim. Subsequent claims
  reuse the receipt. Include cleanup with the final claim if eligible.

The larger limit is a [draft proposal](https://github.com/solana-foundation/solana-improvement-documents/pull/791/files).
Check the cluster's active rules. Budget for any additional instructions and
signers separately. Keep the authorization amount and lifetime driven by the
payment agreement, regardless of transaction layout.

## Instruction format

Only the `pq` build consumes these encodings. The stable IDL and channel
layout are unchanged. The program uses the existing registered signer keys,
voucher signing context and verifier. Register the client and operator keys
before settling. The context is the ASCII prefix
`solana-payment-channels:voucher:v1` followed by the 32-byte program address.

* A signed cap contains the 82-byte cap message (magic `56 03` in hex),
  scheme byte `01` and a 2,420-byte ML-DSA-44 signature.
* A signed claim contains the 50-byte claim message (magic `56 04` in hex),
  the same scheme byte and its own 2,420-byte signature.
* The signed fields have no length prefix. Both expirations are independent.
  Zero means no expiry. Otherwise the current timestamp must be strictly
  earlier than the signed expiration.

Instruction tags below are decimal. W marks a writable account and S marks
a transaction signer. Key accounts hold the registered verification keys.

| Instruction | Data in order | Accounts in order |
| --- | --- | --- |
| storeMeteredCap | 17, signed cap | rent payer WS, channel, client key, receipt W, system program |
| settleMetered, cached | 14, 0, signed claim | channel W, receipt, operator key |
| settleMetered, inline | 14, 1, signed cap, signed claim | channel W, client key, operator key |
| settleAndSeal, cached | 4, 2, signed claim | payee S, channel W, receipt, operator key |
| settleAndSeal, inline | 4, 3, signed cap, signed claim | payee S, channel W, client key, operator key |
| closeMeteredCap | 18 | channel, receipt W, original rent payer W |

The existing seal modes 0 and 1 keep their encodings. For cached mode, the
first optional key slot on `settleAndSeal` holds the receipt. See the
[PQ IDL](../program/payment_channels/idl/payment_channels_pq.json) and
[instruction handlers](../program/payment_channels/src/instructions/pq_metered.rs).

## State and lifetime

A receipt is a program-owned PDA derived from the following ordered seeds
and the canonical bump.

```text
"metered_cap", channel[32], operator[32], cap_cumulative(u64 LE), expires_at(i64 LE)
```

Its 116 bytes are tag 4, version 1, original rent payer (32 bytes), and the
verified cap message (82 bytes). The receipt is immutable. A repeated store
of the same valid cap preserves the refund address. A second distinct cap
does not cancel the first. Both compete against the same settled amount.

Each claim must name the channel and be signed by the operator in the cap.
Both modes recheck the deadlines and the shared bound
`settled < claim <= cap <= deposit`. Ordinary settlement requires an open
channel. Registration and a payee-signed final settlement also work while
the closing grace period is still active.

Anyone can submit cleanup once the cap is spent or expired, the seal window
has ended, or the channel has been deallocated. Only the original funder
receives the refund. An unused, non-expiring cap may keep its rent locked for
the life of an open channel. The test rent schedule required 849,120 lamports
per active receipt. Query the target cluster for its actual minimum balance.

## Results

Each row starts with an open channel and registered keys. All plans end at
the same cumulative amount of 80. Each group spends its cap in full. The
split and bundled plans close that receipt with the last claim of the group.
For N claims and C distinct caps, inline checks 2N voucher signatures. The
other plans check N + C. Split sends N + C transactions, the other two send N.

Each cell shows total serialized bytes / simulated compute units. Sizes use
one typed fee payer. CU include receipt creation and cleanup where applicable.

| Claims | Caps | Inline | Split | Bundled |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 8,927 / 539,976 | 12,921 / 556,349 | 9,009 / 556,199 |
| 2 | 1 | 17,854 / 1,080,081 | 19,345 / 831,305 | 15,433 / 831,155 |
| 3 | 1 | 26,781 / 1,620,223 | 25,769 / 1,106,298 | 21,857 / 1,106,148 |
| 4 | 1 | 35,708 / 2,160,533 | 32,193 / 1,381,459 | 28,281 / 1,381,309 |
| 8 | 1 | 71,416 / 4,321,443 | 57,889 / 2,481,773 | 53,977 / 2,481,623 |
| 8 | 2 | 71,416 / 4,321,347 | 64,386 / 2,745,271 | 56,562 / 2,744,971 |
| 8 | 4 | 71,416 / 4,321,823 | 77,380 / 3,302,529 | 61,732 / 3,301,929 |
| 8 | 8 | 71,416 / 4,322,081 | 103,368 / 4,403,565 | 72,072 / 4,402,365 |

The size limit applies per transaction. The largest split transaction is
6,489 bytes. A cached claim uses 6,424 bytes or 6,432 with cleanup. A bundled
first claim uses 9,001 bytes or 9,009 with immediate cleanup.

A separate ML-DSA-44 signer adds 3,766 bytes including its address. If the
payee and fee payer differ, the inline final settlement grows from 8,928 to
12,694 bytes and cached final settlement grows from 6,425 to 10,191. A separate
rent funder increases registration to 10,255 bytes. None of these two-signer
examples fits 8,192 bytes.

## Measurement scope

The [integration tests](../program/payment_channels/tests/pq_metered.rs) run real
voucher verification using deterministic test keys. LiteSVM 0.13.1 executes
SBPFv3 with a local Ed25519 transaction wrapper and applies the simulated
post-state after each success. Mollusk 0.11.0 runs the instruction and
lifecycle tests with SBPFv0 because its loader rejects the v3 header.
Key registration, channel setup, token distribution, network transport,
native typed transaction signature processing and fees are outside the totals.

The [wire script](../scripts/pq_metered_wire.py) independently serializes
the layout with fixed-width stand-ins for signatures, keys and messages.
It selects CU and loaded-account limits and deduplicates account keys.
The optional [Edgenet reference](https://github.com/67-trading-io/post-quantum-research/blob/5c5e59880451e838395b9912a8bc61e4829d10d3/experiments/003-solana-edgenet-multi-signer/evidence/transaction.bin)
checks the SHA-256 and layout of a two-signer transfer at slot 1,007,431.
That transfer has a 196-byte message and two 3,734-byte signer entries.
The settlement envelopes are sizing fixtures. The repeated claims above
ran in LiteSVM.

In a [separate Edgenet deployment](https://github.com/solana-foundation/payment-channels/pull/114#issuecomment-8158720191),
storing the cap took 6,489 bytes. A subsequent `settleAndSeal` with the
operator's signed claim and receipt cleanup took 6,433 bytes. The payee
paid the transaction fee. That build also tested an alternative close
using the payee's transaction signature. This implementation requires a
separately signed operator claim for every metered settlement.

## Reproduction

Tested on Ubuntu 24.04.5 with Rust 1.101.0, cargo-build-sbf 4.6.0,
platform-tools v1.58 and Python 3.12.3. Start at the repository root.

```sh
set -eu
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
SOLEX_CHANNEL=stable cargo test --locked -p payment_channels --lib
export SOLEX_CHANNEL=pq
cargo test --locked -p payment_channels --lib --features pq
cargo test --locked -p payment_channels --lib --features pq,hooks
cargo clippy --locked -p payment_channels --features pq,hooks,no-entrypoint \
  --lib --test pq_metered -- -D warnings
for arch in v0 v3
do
  cargo build-sbf --tools-version v1.58 --arch "$arch" \
    --manifest-path program/payment_channels/Cargo.toml --features pq,hooks \
    --sbf-out-dir "$PWD/target/deploy-pq-$arch"
done
export PAYMENT_CHANNELS_SO="$PWD/target/deploy-pq-v0/payment_channels.so"
export PAYMENT_CHANNELS_V3_SO="$PWD/target/deploy-pq-v3/payment_channels.so"
RUST_LOG=error cargo test --locked -p payment_channels \
  --features pq,hooks,no-entrypoint --test pq_metered -- \
  --nocapture --test-threads=1 >integration.log 2>&1
python3 scripts/pq_metered_wire.py --execution integration.log >measurements.json
```

Add `--reference /path/to/transaction.bin` to the final command to validate
the pinned transfer. With the repository's JavaScript dependencies installed,
run `just generate-idl-pq` to regenerate the PQ IDL. Use
`SOLEX_CHANNEL=stable just generate-idl` to check the default IDL separately.
