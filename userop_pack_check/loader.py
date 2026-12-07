import json
from typing import Dict, Optional, Sequence

from .model import (LIMIT_INT, MAX_HEX_CHARS, VERSIONS, Document, InputError, Packed, Unpacked)

HEX_DIGITS = "0123456789abcdefABCDEF"
DIGITS = "0123456789"
UNPACKED_REQUIRED = ("sender", "nonce", "callData", "callGasLimit", "verificationGasLimit", "preVerificationGas",
                     "maxFeePerGas", "maxPriorityFeePerGas", "signature")
UNPACKED_OPTIONAL = ("factory", "factoryData", "paymaster", "paymasterVerificationGasLimit", "paymasterPostOpGasLimit",
                     "paymasterData", "paymasterSignature")
PACKED_KEYS = ("sender", "nonce", "initCode", "callData", "accountGasLimits", "preVerificationGas", "gasFees",
               "paymasterAndData", "signature")


def reject(name: str) -> None:
    raise ValueError("not allowed")


def parse_text(text: str) -> Dict[str, object]:
    try:
        data = json.loads(text, parse_float=reject, parse_constant=reject)
    except (ValueError, RecursionError):
        raise InputError("not valid JSON")
    if not isinstance(data, dict):
        raise InputError("the top level must be a JSON object")
    return data


def obj(value: object, where: str, allowed: Sequence[str], required: Sequence[str]) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise InputError("%s must be an object" % where)
    for key in value:
        if key not in allowed:
            raise InputError("%s has an unknown field: %s" % (where, key[:40]))
    for key in required:
        if key not in value:
            raise InputError("%s is missing %s" % (where, key))
    return value


def integer(value: object, where: str) -> int:
    """A JSON integer, a decimal string (a leading minus is allowed) or a 0x hex string; below 2**256 in size."""
    result: Optional[int] = None
    if isinstance(value, int) and not isinstance(value, bool):
        result = value
    elif isinstance(value, str) and 0 < len(value) <= 80:
        if value.startswith("0x") and len(value) > 2 and all(c in HEX_DIGITS for c in value[2:]):
            result = int(value, 16)
        else:
            body = value[1:] if value.startswith("-") else value
            if body != "" and all(c in DIGITS for c in body):
                result = int(value, 10)
    if result is None or abs(result) >= LIMIT_INT:
        raise InputError("%s must be an integer (a number, a decimal string or a 0x hex string) below 2**256 in size" % where)
    return result


def hex_bytes(value: object, where: str, size: Optional[int] = None) -> bytes:
    ok = (isinstance(value, str) and value.startswith("0x") and len(value) % 2 == 0 and len(value) <= MAX_HEX_CHARS + 2
          and all(c in HEX_DIGITS for c in value[2:]))
    if not ok or not isinstance(value, str):
        raise InputError("%s must be 0x followed by whole bytes in hex" % where)
    raw = bytes.fromhex(value[2:])
    if size is not None and len(raw) != size:
        raise InputError("%s must be exactly %d bytes" % (where, size))
    return raw


def parse_unpacked(value: object) -> Unpacked:
    data = obj(value, "unpacked", UNPACKED_REQUIRED + UNPACKED_OPTIONAL, UNPACKED_REQUIRED)

    def opt_bytes(key: str, size: Optional[int] = None) -> Optional[bytes]:
        return hex_bytes(data[key], "unpacked." + key, size) if key in data else None

    def opt_int(key: str) -> Optional[int]:
        return integer(data[key], "unpacked." + key) if key in data else None

    factory: Optional[bytes] = None
    if "factory" in data:
        factory = hex_bytes(data["factory"], "unpacked.factory")
        if len(factory) not in (2, 20) or (len(factory) == 2 and factory.hex() != "7702"):
            raise InputError("unpacked.factory must be a 20-byte address or the 2-byte marker 0x7702")
    paymaster = opt_bytes("paymaster", 20)
    if paymaster is not None and ("paymasterVerificationGasLimit" not in data or "paymasterPostOpGasLimit" not in data):
        raise InputError("unpacked has a paymaster but is missing its two gas limits")
    nonce = integer(data["nonce"], "unpacked.nonce")
    if nonce < 0:
        raise InputError("unpacked.nonce must not be negative")
    return Unpacked(hex_bytes(data["sender"], "unpacked.sender", 20), nonce, factory, opt_bytes("factoryData"),
                    hex_bytes(data["callData"], "unpacked.callData"), integer(data["callGasLimit"], "unpacked.callGasLimit"),
                    integer(data["verificationGasLimit"], "unpacked.verificationGasLimit"),
                    integer(data["preVerificationGas"], "unpacked.preVerificationGas"),
                    integer(data["maxFeePerGas"], "unpacked.maxFeePerGas"),
                    integer(data["maxPriorityFeePerGas"], "unpacked.maxPriorityFeePerGas"), paymaster,
                    opt_int("paymasterVerificationGasLimit"), opt_int("paymasterPostOpGasLimit"), opt_bytes("paymasterData"),
                    opt_bytes("paymasterSignature"), hex_bytes(data["signature"], "unpacked.signature"))


def parse_packed(value: object) -> Packed:
    data = obj(value, "packed", PACKED_KEYS, PACKED_KEYS)
    nonce = integer(data["nonce"], "packed.nonce")
    pre = integer(data["preVerificationGas"], "packed.preVerificationGas")
    if nonce < 0 or pre < 0:
        raise InputError("packed.nonce and packed.preVerificationGas must not be negative")
    return Packed(hex_bytes(data["sender"], "packed.sender", 20), nonce, hex_bytes(data["initCode"], "packed.initCode"),
                  hex_bytes(data["callData"], "packed.callData"), hex_bytes(data["accountGasLimits"], "packed.accountGasLimits", 32),
                  pre, hex_bytes(data["gasFees"], "packed.gasFees", 32),
                  hex_bytes(data["paymasterAndData"], "packed.paymasterAndData"), hex_bytes(data["signature"], "packed.signature"))


def parse_document(raw: str) -> Document:
    data = obj(parse_text(raw), "the file", ("entrypoint_version", "unpacked", "packed"), ("entrypoint_version",))
    version = data["entrypoint_version"]
    if not isinstance(version, str) or version not in VERSIONS:
        raise InputError("entrypoint_version must be one of: %s" % ", ".join(VERSIONS))
    if "unpacked" not in data and "packed" not in data:
        raise InputError("the file needs unpacked, packed or both")
    return Document(version, parse_unpacked(data["unpacked"]) if "unpacked" in data else None,
                    parse_packed(data["packed"]) if "packed" in data else None)
