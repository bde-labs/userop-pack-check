from typing import NamedTuple, Optional

MAX_FILE_BYTES = 65536
MAX_HEX_CHARS = 16384
LIMIT_INT = 2 ** 256
UINT128 = 2 ** 128
UINT120 = 2 ** 120
VERSIONS = ("0.7", "0.8", "0.9")
PAYMASTER_MAGIC = bytes.fromhex("22e325a297439656")
MARKER = bytes.fromhex("7702")


class InputError(Exception):
    """The input cannot be used: the run exits 2 with one stderr line."""


class Finding(NamedTuple):
    check: str
    severity: str
    message: str
    rule: str


class Unpacked(NamedTuple):
    sender: bytes
    nonce: int
    factory: Optional[bytes]
    factory_data: Optional[bytes]
    call_data: bytes
    call_gas: int
    verification_gas: int
    pre_verification_gas: int
    max_fee: int
    max_priority_fee: int
    paymaster: Optional[bytes]
    pm_verification_gas: Optional[int]
    pm_post_op_gas: Optional[int]
    pm_data: Optional[bytes]
    pm_signature: Optional[bytes]
    signature: bytes


class Packed(NamedTuple):
    sender: bytes
    nonce: int
    init_code: bytes
    call_data: bytes
    account_gas_limits: bytes
    pre_verification_gas: int
    gas_fees: bytes
    paymaster_and_data: bytes
    signature: bytes


class Document(NamedTuple):
    version: str
    unpacked: Optional[Unpacked]
    packed: Optional[Packed]
