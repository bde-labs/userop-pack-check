from typing import Dict, List, NamedTuple, Optional

from .model import MARKER, PAYMASTER_MAGIC, UINT120, Document, Finding, Packed, Unpacked
from .packing import Parts, compare, halves, pack, short


class Report(NamedTuple):
    findings: List[Finding]
    decoded: Dict[str, object]


def gas_values(doc: Document) -> Dict[str, Optional[int]]:
    """The gas numbers the EntryPoint would read: from the packed form when present, else the unpacked one."""
    out: Dict[str, Optional[int]] = {}
    if doc.packed is not None:
        limits, fees = halves(doc.packed.account_gas_limits), halves(doc.packed.gas_fees)
        out.update({"verificationGasLimit": limits.high, "callGasLimit": limits.low, "maxPriorityFeePerGas": fees.high,
                    "maxFeePerGas": fees.low, "preVerificationGas": doc.packed.pre_verification_gas})
    elif doc.unpacked is not None:
        op = doc.unpacked
        out.update({"verificationGasLimit": op.verification_gas, "callGasLimit": op.call_gas, "maxPriorityFeePerGas": op.max_priority_fee,
                    "maxFeePerGas": op.max_fee, "preVerificationGas": op.pre_verification_gas})
    return out


def paymaster_gas(doc: Document, pad: Optional[bytes]) -> Dict[str, Optional[int]]:
    if doc.packed is None and doc.unpacked is not None:
        return {"paymasterVerificationGasLimit": doc.unpacked.pm_verification_gas, "paymasterPostOpGasLimit": doc.unpacked.pm_post_op_gas}
    if pad is not None and len(pad) >= 52:
        return {"paymasterVerificationGasLimit": int.from_bytes(pad[20:36], "big"), "paymasterPostOpGasLimit": int.from_bytes(pad[36:52], "big")}
    return {}


def check_round_trip(doc: Document, parts: Optional[Parts], packed_found: List[Finding]) -> List[Finding]:
    out = list(packed_found)
    if doc.unpacked is not None and doc.packed is not None and parts is not None:
        differences = compare(doc.unpacked, parts, doc.packed)
        out.extend(differences)
        if not differences and not packed_found:
            out.append(Finding("round-trip", "info", "unpacked and packed agree byte for byte", "ERC-4337 packed layout"))
    view = doc.packed.account_gas_limits if doc.packed is not None else (parts.account_gas_limits if parts is not None else None)
    fees = doc.packed.gas_fees if doc.packed is not None else (parts.gas_fees if parts is not None else None)
    if view is not None:
        out.append(Finding("round-trip", "info", "accountGasLimits 0x%s" % view.hex(), "ERC-4337 packed layout"))
    if fees is not None:
        out.append(Finding("round-trip", "info", "gasFees 0x%s" % fees.hex(), "ERC-4337 packed layout"))
    return out


def check_gas(doc: Document, pad: Optional[bytes]) -> List[Finding]:
    values = gas_values(doc)
    values.update(paymaster_gas(doc, pad))
    out = []
    for name, value in values.items():
        if value is not None and value > UINT120 - 1:
            out.append(Finding("gas-range", "error", "%s is %d, above 2**120-1 (AA94 gas values overflow)" % (name, value), "AA94"))
    fee, prio = values.get("maxFeePerGas"), values.get("maxPriorityFeePerGas")
    if fee is not None and prio is not None and prio > fee:
        out.append(Finding("gas-range", "warning", "maxPriorityFeePerGas %d is above maxFeePerGas %d" % (prio, fee), "ERC-4337 fee fields"))
    return out


def check_paymaster(doc: Document, pad: Optional[bytes]) -> List[Finding]:
    out: List[Finding] = []
    op: Optional[Unpacked] = doc.unpacked
    if op is not None and op.paymaster is None:
        for name, value in (("paymasterData", op.pm_data), ("paymasterVerificationGasLimit", op.pm_verification_gas),
                            ("paymasterPostOpGasLimit", op.pm_post_op_gas), ("paymasterSignature", op.pm_signature)):
            if value is not None:
                out.append(Finding("paymaster-data", "error", "%s is set but there is no paymaster" % name, "ERC-4337 paymasterAndData"))
    if op is not None and op.pm_signature is not None and doc.version != "0.9":
        out.append(Finding("paymaster-data", "error", "paymasterSignature is only defined for EntryPoint 0.9", "ERC-4337 paymasterAndData"))
    if pad is None or len(pad) == 0:
        return out
    v9 = doc.version == "0.9"
    if len(pad) < 52:
        out.append(Finding("paymaster-data", "error", "paymasterAndData is %d bytes, it must be empty or at least 52" % len(pad), "InvalidPaymasterData" if v9 else "AA93"))
        return out
    if pad[:20] == bytes(20):
        if doc.version == "0.7":
            out.append(Finding("paymaster-data", "warning", "the paymaster is the zero address (v0.8 and later reject it)", "AA98"))
        else:
            out.append(Finding("paymaster-data", "error", "the paymaster is the zero address", "InvalidPaymaster" if v9 else "AA98"))
    if len(pad) >= 62 and pad[-8:] == PAYMASTER_MAGIC:
        size = int.from_bytes(pad[-10:-8], "big")
        if not v9:
            out.append(Finding("paymaster-data", "warning", "the data ends with the v0.9 paymaster-signature magic, which is plain paymasterData before v0.9", "ERC-4337 paymasterAndData"))
        elif size > len(pad) - 62:
            out.append(Finding("paymaster-data", "error", "paymaster signature length %d is above %d, the bytes left" % (size, len(pad) - 62), "InvalidPaymasterSignatureLength"))
        else:
            out.append(Finding("paymaster-data", "info", "v0.9 paymaster signature of %d bytes" % size, "ERC-4337 paymasterAndData"))
    out.append(Finding("paymaster-data", "info", "paymasterAndData is %d bytes: paymaster 0x%s" % (len(pad), pad[:20].hex()), "ERC-4337 paymasterAndData"))
    return out


def check_init_code(doc: Document, init: bytes) -> List[Finding]:
    out: List[Finding] = []
    op = doc.unpacked
    if op is not None and op.factory is None and op.factory_data is not None:
        out.append(Finding("initcode", "error", "factoryData is set but there is no factory", "ERC-4337 initCode"))
    if len(init) == 0:
        return out
    head = init[:20] + bytes(20 - len(init[:20]))
    marker = len(init) >= 2 and head == MARKER + bytes(18)
    if marker:
        if doc.version == "0.7":
            out.append(Finding("initcode", "error", "the EIP-7702 initCode marker is not supported by EntryPoint v0.7.0", "EIP-7702 initCode"))
        else:
            rest = init[20:]
            out.append(Finding("initcode", "info", "EIP-7702 account%s" % (", init data %s" % short(rest) if rest else ""), "EIP-7702 initCode"))
    elif len(init) < 20:
        out.append(Finding("initcode", "error", "initCode is %d bytes, it must be empty or at least 20 (AA99 initCode too small)" % len(init), "AA99" if doc.version != "0.7" else "ERC-4337 initCode"))
    elif init[:2] == MARKER:
        out.append(Finding("initcode", "warning", "the factory address %s looks like the 7702 marker but is not" % short(init[:20]), "EIP-7702 initCode"))
    else:
        out.append(Finding("initcode", "info", "factory 0x%s, %d bytes of init data" % (init[:20].hex(), len(init) - 20), "ERC-4337 initCode"))
    return out


def decode(doc: Document, parts: Optional[Parts], init: Optional[bytes], pad: Optional[bytes]) -> Dict[str, object]:
    out: Dict[str, object] = {"source": "packed" if doc.packed is not None else "unpacked"}
    limits = doc.packed.account_gas_limits if doc.packed is not None else (parts.account_gas_limits if parts is not None else None)
    fees = doc.packed.gas_fees if doc.packed is not None else (parts.gas_fees if parts is not None else None)
    out["accountGasLimits"] = None if limits is None else "0x" + limits.hex()
    out["gasFees"] = None if fees is None else "0x" + fees.hex()
    out["initCode"] = None if init is None else "0x" + init.hex()
    out["paymasterAndData"] = None if pad is None else "0x" + pad.hex()
    out.update(gas_values(doc))
    out.update(paymaster_gas(doc, pad))
    if pad is not None and len(pad) >= 52:
        out["paymaster"] = "0x" + pad[:20].hex()
        out["paymasterData"] = "0x" + pad[52:].hex()
    return out


def check_document(doc: Document) -> Report:
    parts: Optional[Parts] = None
    packed_found: List[Finding] = []
    if doc.unpacked is not None:
        parts, packed_found = pack(doc.unpacked, doc.version)
    packed: Optional[Packed] = doc.packed
    init = packed.init_code if packed is not None else (parts.init_code if parts is not None else None)
    pad = packed.paymaster_and_data if packed is not None else (parts.paymaster_and_data if parts is not None else None)
    found = check_round_trip(doc, parts, packed_found) + check_gas(doc, pad) + check_paymaster(doc, pad)
    found += check_init_code(doc, init if init is not None else b"")
    return Report(found, decode(doc, parts, init, pad))
