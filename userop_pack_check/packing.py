from typing import List, NamedTuple, Optional, Tuple

from .model import MARKER, PAYMASTER_MAGIC, UINT128, Finding, Packed, Unpacked

RULE_PACK = "ERC-4337 packed layout"


class Parts(NamedTuple):
    """What the unpacked form packs to; None where a field cannot be packed without truncation."""
    init_code: bytes
    account_gas_limits: Optional[bytes]
    gas_fees: Optional[bytes]
    paymaster_and_data: Optional[bytes]


class Halves(NamedTuple):
    high: int
    low: int


def slot(value: int) -> Optional[bytes]:
    return value.to_bytes(16, "big") if 0 <= value < UINT128 else None


def halves(raw: bytes) -> Halves:
    return Halves(int.from_bytes(raw[:16], "big"), int.from_bytes(raw[16:], "big"))


def short(raw: bytes) -> str:
    text = raw.hex()
    return "0x" + (text if len(text) <= 64 else "%s...(%d bytes)" % (text[:64], len(raw)))


def pack(op: Unpacked, version: str) -> Tuple[Parts, List[Finding]]:
    found: List[Finding] = []

    def need(name: str, value: Optional[int]) -> Optional[bytes]:
        raw = slot(value) if value is not None else None
        if value is not None and raw is None:
            found.append(Finding("round-trip", "error", "cannot pack without truncation: %s is %d, a packed slot holds 0 to 2**128-1" % (name, value), RULE_PACK))
        return raw

    ver = need("verificationGasLimit", op.verification_gas)
    call = need("callGasLimit", op.call_gas)
    prio = need("maxPriorityFeePerGas", op.max_priority_fee)
    fee = need("maxFeePerGas", op.max_fee)
    pm_ver = need("paymasterVerificationGasLimit", op.pm_verification_gas)
    pm_post = need("paymasterPostOpGasLimit", op.pm_post_op_gas)
    init = b""
    if op.factory is not None:
        init = (op.factory if len(op.factory) == 20 else MARKER + bytes(18)) + (op.factory_data or b"")
    pad: Optional[bytes] = b""
    if op.paymaster is not None:
        if pm_ver is None or pm_post is None:
            pad = None
        else:
            pad = op.paymaster + pm_ver + pm_post + (op.pm_data or b"")
            if version == "0.9" and op.pm_signature is not None:
                pad += op.pm_signature + len(op.pm_signature).to_bytes(2, "big") + PAYMASTER_MAGIC
    limits = ver + call if ver is not None and call is not None else None
    fees = prio + fee if prio is not None and fee is not None else None
    return Parts(init, limits, fees, pad), found


def diff_ints(name: str, where: str, packed_value: int, unpacked_value: int) -> Optional[Finding]:
    if packed_value == unpacked_value:
        return None
    return Finding("round-trip", "error", "%s: packed %s is %s, unpacked is %d" % (name, where, hex(packed_value), unpacked_value), RULE_PACK)


def diff_bytes(name: str, packed_value: bytes, unpacked_value: bytes) -> Optional[Finding]:
    if packed_value == unpacked_value:
        return None
    return Finding("round-trip", "error", "%s: packed is %s, unpacked packs to %s" % (name, short(packed_value), short(unpacked_value)), RULE_PACK)


def compare(op: Unpacked, parts: Parts, packed: Packed) -> List[Finding]:
    """Field by field, so each message names the field and the half of the slot."""
    out: List[Optional[Finding]] = [diff_bytes("sender", packed.sender, op.sender), diff_ints("nonce", "value", packed.nonce, op.nonce)]
    out.append(diff_bytes("initCode", packed.init_code, parts.init_code))
    out.append(diff_bytes("callData", packed.call_data, op.call_data))
    now = halves(packed.account_gas_limits)
    out.append(diff_ints("verificationGasLimit", "high half", now.high, op.verification_gas))
    out.append(diff_ints("callGasLimit", "low half", now.low, op.call_gas))
    out.append(diff_ints("preVerificationGas", "value", packed.pre_verification_gas, op.pre_verification_gas))
    fees = halves(packed.gas_fees)
    out.append(diff_ints("maxPriorityFeePerGas", "high half", fees.high, op.max_priority_fee))
    out.append(diff_ints("maxFeePerGas", "low half", fees.low, op.max_fee))
    if parts.paymaster_and_data is not None:
        out.append(diff_bytes("paymasterAndData", packed.paymaster_and_data, parts.paymaster_and_data))
    out.append(diff_bytes("signature", packed.signature, op.signature))
    return [f for f in out if f is not None]
