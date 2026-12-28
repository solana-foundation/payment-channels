#!/usr/bin/env python3
"""Size experimental v2 settlement envelopes. No signing, execution or network access.

Run with Python 3.9+. Optionally pass --reference PATH to check the wire layout
against the public two-signer transfer from Edgenet slot 1007431:
https://github.com/67-trading-io/post-quantum-research/blob/5c5e59880451e838395b9912a8bc61e4829d10d3/experiments/003-solana-edgenet-multi-signer/evidence/transaction.bin

Kit 66fa2db5 uses the v1 message layout for v2 and appends typed signatures:
https://github.com/anza-xyz/kit/blob/66fa2db525945187dfb387bc5df5552ac17c0bf1/packages/transaction-messages/src/codecs/v1/message.ts#L30-L48
https://github.com/anza-xyz/kit/blob/66fa2db525945187dfb387bc5df5552ac17c0bf1/packages/transactions/src/codecs/__tests__/transaction-codec-v2-test.ts#L47-L74
"""

import argparse
import json
import re
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from

LIMITS = (8192, 12288)
REFERENCE_SHA256 = "caba178df948253ab0fc2b9e36bf84806457c50d423769ac05462c0055b7b8c3"
# The default fee payer also funds the receipt and signs a seal as payee.
# All credentials, voucher contents and addresses are placeholders of the wire widths.
SIGNATURE = bytes(2420)
CAP = bytes(82) + b"\x01" + SIGNATURE
CLAIM = bytes(50) + b"\x01" + SIGNATURE

# Each tuple lists the account names in instruction order and the instruction data.
STORE = (("rent_payer", "channel", "client_key", "receipt", "system"), bytes([17]) + CAP)
CACHED = (("channel", "receipt", "operator_key"), bytes([14, 0]) + CLAIM)
INLINE = (("channel", "client_key", "operator_key"), bytes([14, 1]) + CAP + CLAIM)
CLOSE = (("channel", "receipt", "rent_payer"), bytes([18]))
SEAL_CACHED = (("payee", *CACHED[0]), bytes([4, 2]) + CLAIM)
SEAL_INLINE = (("payee", *INLINE[0]), bytes([4, 3]) + CAP + CLAIM)


def envelope(*instructions, extra_signer=None):
    """Serialize the sizing fields, deduplicating account keys across instructions."""
    # Signers precede all unsigned accounts. The fee payer is always first.
    # A separate funding signer is writable, a separate sealing payee is read-only.
    signers = ["fee_payer"] + ([extra_signer] if extra_signer else [])
    unsigned = dict.fromkeys(name for names, _ in instructions for name in names
                             if name not in ("rent_payer", "payee"))
    writable = set()
    if STORE in instructions or CLOSE in instructions:
        writable.add("receipt")
    if any(ix in instructions for ix in (INLINE, CACHED, SEAL_INLINE, SEAL_CACHED)):
        writable.add("channel")
    ordered = signers + sorted(unsigned, key=lambda name: name not in writable) + ["program"]
    indices = {key: i for i, key in enumerate(ordered)}
    for role in ("rent_payer", "payee"):
        indices.setdefault(role, 0)
    # Explicit CU and loaded-account bytes in the configuration. No priority fee or heap override.
    header = pack("<4BI32sBB", 0x82, len(signers), int(extra_signer == "payee"),
                  len(unsigned) + 1 - len(writable), 12, b"", len(instructions), len(ordered))
    static = b"".join(pack("32s", key.encode() if key != "system" else b"") for key in ordered)
    headers, payloads = bytearray(), bytearray()
    for names, data in instructions:
        headers.extend(pack("<BBH", indices["program"], len(names), len(data)))
        payloads.extend(indices[name] for name in names)
        payloads.extend(data)
    entries = b"".join(pack("<BB1312s", 1, 255, name.encode()) + SIGNATURE for name in signers)
    return header + static + pack("<II", 1_400_000, 1_048_576) + headers + payloads + entries


def check_layout(wire):
    """Walk config, instruction headers, payloads and ML-DSA-44 signer entries."""
    version, signers, _, _, mask, _, count, keys = unpack_from("<4BI32sBB", wire)
    if (version, mask) != (0x82, 12):
        raise ValueError("expected v2 with CU and loaded-account limits")
    headers = 42 + 32 * keys + 8
    pos = headers + 4 * count
    for i in range(count):
        program, accounts, length = unpack_from("<BBH", wire, headers + i * 4)
        if program >= keys or any(a >= keys for a in wire[pos:pos + accounts]):
            raise ValueError("bad account index")
        pos += accounts + length
    if pos + signers * 3734 != len(wire) or any(wire[i] != 1 for i in range(pos, len(wire), 3734)):
        raise ValueError("unexpected typed signer layout")
    return pos


def report():
    cases = dict(inline=(INLINE,), store=(STORE,), cached=(CACHED,), close=(CLOSE,),
                 cached_close=(CACHED, CLOSE), store_cached=(STORE, CACHED),
                 store_cached_close=(STORE, CACHED, CLOSE),
                 seal_inline=(SEAL_INLINE,), seal_cached=(SEAL_CACHED,))
    sizes = {}
    for name, instructions in cases.items():
        wire = envelope(*instructions)
        check_layout(wire)
        sizes[name] = len(wire)

    for name in ("store", "seal_cached", "seal_inline"):
        role = "rent_payer" if name == "store" else "payee"
        wire = envelope(*cases[name], extra_signer=role)
        pos = check_layout(wire)
        expected_header = (2, 0, 4) if name == "store" else (2, 1, 3)
        if tuple(wire[1:4]) != expected_header or wire[42 + 32 * wire[41] + 8 + 4] != 1:
            raise ValueError(f"wrong signer flags or first instruction account for {name}")
        for i, key in enumerate(("fee_payer", role)):
            if (unpack_from("32s", wire, 42 + 32 * i)[0] != pack("32s", key.encode())
                    or not wire.startswith(key.encode(), pos + 3734 * i + 2)):
                raise ValueError(f"incorrect {key} position")
        sizes[f"{name}_distinct_{role}"] = len(wire)

    # Each group of claims exhausts one cap. Repeat under new caps in the same channel.
    # Bundles are wire-size alternatives only. Eligibility requires every tx to fit.
    rows = []
    for n, caps in ((1, 1), (2, 1), (3, 1), (4, 1), (8, 1), (8, 2), (8, 4), (8, 8)):
        span = n // caps
        tail = ["cached"] * (span - 1) + ["cached_close"]
        plans = {
            "inline": ["inline"] * span,
            "split": ["store", *tail],
            "bundled": ["store_cached", *tail[1:]] if span > 1 else ["store_cached_close"],
        }
        for scenario, names in plans.items():
            lengths = [sizes[name] for name in names] * caps
            rows.append(dict(claims=n, caps=caps, scenario=scenario, transactions=len(lengths),
                             total_bytes=sum(lengths), max_tx_bytes=max(lengths),
                             fits_bytes={limit: max(lengths) <= limit for limit in LIMITS}))
    return dict(transaction_bytes=sizes, workloads=rows)


def add_execution(rows, log):
    """Require exactly one successful LiteSVM measurement for each planned workload."""
    if "test result: ok." not in log or "test result: FAILED" in log:
        raise ValueError("expected a complete, passing integration run")
    pending = {(row["claims"], row["caps"], row["scenario"]): row for row in rows}
    pattern = r"PQ_V3 claims=(\d+) caps=(\d+) plan=(\w+) total_cu=(\d+) tx_cu=(\[[\d, ]+\])"
    for n, caps, plan, total, details in re.findall(pattern, log):
        key = int(n), int(caps), plan
        row = pending.pop(key)
        units = json.loads(details)
        if len(units) != row["transactions"] or sum(units) != int(total):
            raise ValueError(f"unexpected transaction count or CU sum for {key}")
        row.update(litesvm_cu=int(total), tx_cu=units)
    if pending:
        raise ValueError(f"missing workloads: {list(pending)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, help="Edgenet slot 1007431 transaction.bin")
    parser.add_argument("--execution", type=Path, help="pq_metered --nocapture test log")
    args = parser.parse_args()
    result = report()
    if args.execution:
        add_execution(result["workloads"], args.execution.read_text())
    if args.reference:
        fixture = args.reference.read_bytes()
        if sha256(fixture).hexdigest() != REFERENCE_SHA256:
            raise ValueError("unexpected SHA-256 for Edgenet reference")
        if len(fixture) != 7664 or check_layout(fixture) != 196:
            raise ValueError("expected a 196-byte message followed by two ML-DSA-44 entries")
        result["reference"] = dict(slot=1007431, message_bytes=196, transaction_bytes=len(fixture))
    print(json.dumps(result, indent=2))
