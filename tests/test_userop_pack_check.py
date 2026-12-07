import io
import json
import os
import unittest
from typing import Dict, List, Optional, Tuple, Union

from userop_pack_check.cli import main
from userop_pack_check.model import InputError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")
SENDER = "0x" + "11" * 20
PAYMASTER = "0x" + "22" * 20
LIMITS = "0x000000000000000000000000000186a000000000000000000000000000030d40"
FEES = "0x0000000000000000000000003b9aca00000000000000000000000006fc23ac00"
Row = Dict[str, object]
Source = Union[Dict[str, object], str]


def half(value: int) -> str:
    return value.to_bytes(16, "big").hex()


def unpacked(**changes: object) -> Dict[str, object]:
    item: Dict[str, object] = {"sender": SENDER, "nonce": "7", "callData": "0xa9059cbb", "callGasLimit": "200000", "verificationGasLimit": "100000",
                               "preVerificationGas": "50000", "maxFeePerGas": "30000000000", "maxPriorityFeePerGas": "1000000000", "signature": "0xabcdef"}
    item.update(changes)
    return item


def packed(**changes: object) -> Dict[str, object]:
    item: Dict[str, object] = {"sender": SENDER, "nonce": "0x7", "initCode": "0x", "callData": "0xa9059cbb", "accountGasLimits": LIMITS,
                               "preVerificationGas": "50000", "gasFees": FEES, "paymasterAndData": "0x", "signature": "0xabcdef"}
    item.update(changes)
    return item


def with_paymaster(**changes: object) -> Dict[str, object]:
    item = {"paymaster": PAYMASTER, "paymasterVerificationGasLimit": "50000", "paymasterPostOpGasLimit": "30000", "paymasterData": "0xdeadbeef"}
    item.update(changes)
    return unpacked(**item)


def doc(version: str, one: Optional[Dict[str, object]] = None, two: Optional[Dict[str, object]] = None) -> Dict[str, object]:
    item: Dict[str, object] = {"entrypoint_version": version}
    if one is not None:
        item["unpacked"] = one
    if two is not None:
        item["packed"] = two
    return item


def run(sources: Dict[str, Source], extra: Optional[List[str]] = None) -> Tuple[int, List[Dict[str, object]], str]:
    """Run main on in-memory files with --json; returns the exit code, one entry per file and stderr."""
    out, err = io.StringIO(), io.StringIO()

    def reader(path: str) -> str:
        if path not in sources:
            raise InputError("cannot read the file")
        value = sources[path]
        return value if isinstance(value, str) else json.dumps(value)

    code = main(["--json"] + (extra or []) + list(sources), out, err, reader)
    return code, (json.loads(out.getvalue()) if out.getvalue() else []), err.getvalue()


def one(data: Source) -> Tuple[int, List[Row], Dict[str, object]]:
    code, files, _ = run({"f.json": data})
    return code, files[0]["findings"], files[0]["decoded"]


def has(rows: List[Row], check: str, severity: str, text: str, rule: Optional[str] = None) -> bool:
    return any(r["check"] == check and r["severity"] == severity and text in str(r["message"]) and (rule is None or r["rule"] == rule) for r in rows)


def errors(rows: List[Row]) -> int:
    return sum(1 for r in rows if r["severity"] == "error")


class UseropPackCheckTests(unittest.TestCase):
    def test_gas_limits_pack_to_the_documented_value(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked()))
        self.assertEqual((code, decoded["accountGasLimits"]), (0, LIMITS))

    def test_fees_pack_to_the_documented_value(self) -> None:
        code, rows, decoded = one(doc("0.7", unpacked()))
        self.assertEqual((code, decoded["gasFees"]), (0, FEES))

    def test_round_trip_agrees(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(), packed()))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "round-trip", "info", "unpacked and packed agree byte for byte"))

    def test_swapped_halves_name_both_fields(self) -> None:
        swapped = "0x" + half(200000) + half(100000)
        code, rows, decoded = one(doc("0.8", unpacked(), packed(accountGasLimits=swapped)))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "round-trip", "error", "verificationGasLimit: packed high half is 0x30d40, unpacked is 100000"))
        self.assertTrue(has(rows, "round-trip", "error", "callGasLimit: packed low half is 0x186a0, unpacked is 200000"))
        self.assertEqual(errors(rows), 2)

    def test_call_gas_off_by_one_names_the_low_half(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(callGasLimit="200001"), packed()))
        self.assertTrue(has(rows, "round-trip", "error", "callGasLimit: packed low half is 0x30d40, unpacked is 200001"))

    def test_fee_halves_are_named(self) -> None:
        swapped = "0x" + half(30000000000) + half(1000000000)
        code, rows, decoded = one(doc("0.8", unpacked(), packed(gasFees=swapped)))
        self.assertTrue(has(rows, "round-trip", "error", "maxPriorityFeePerGas: packed high half is"))
        self.assertTrue(has(rows, "round-trip", "error", "maxFeePerGas: packed low half is"))

    def test_other_fields_that_differ_are_named(self) -> None:
        for name, value in (("sender", "0x" + "33" * 20), ("nonce", "8"), ("callData", "0x00"), ("signature", "0x00"), ("preVerificationGas", "1"), ("initCode", "0x" + "44" * 20)):
            code, rows, decoded = one(doc("0.8", unpacked(), packed(**{name: value})))
            self.assertEqual(code, 1, name)
            self.assertTrue(has(rows, "round-trip", "error", name + ": packed"), name)

    def test_paymaster_and_data_layout(self) -> None:
        pad = "0x" + "22" * 20 + half(50000) + half(30000) + "deadbeef"
        code, rows, decoded = one(doc("0.8", with_paymaster(), packed(paymasterAndData=pad)))
        self.assertEqual(code, 0)
        self.assertEqual(decoded["paymasterAndData"], pad)
        self.assertEqual(len(pad), 2 + 2 * 56)
        self.assertTrue(has(rows, "paymaster-data", "info", "paymasterAndData is 56 bytes"))

    def test_paymaster_and_data_difference_is_an_error(self) -> None:
        pad = "0x" + "22" * 20 + half(50000) + half(30001) + "deadbeef"
        code, rows, decoded = one(doc("0.8", with_paymaster(), packed(paymasterAndData=pad)))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "round-trip", "error", "paymasterAndData: packed is"))

    def test_call_gas_2_pow_120_is_aa94_but_packs(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(callGasLimit=str(2 ** 120))))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "gas-range", "error", "callGasLimit", "AA94"))
        self.assertEqual(decoded["accountGasLimits"], "0x" + half(100000) + half(2 ** 120))
        self.assertFalse(has(rows, "round-trip", "error", "cannot pack"))

    def test_call_gas_2_pow_120_minus_1_is_fine(self) -> None:
        code, rows, decoded = one(doc("0.9", unpacked(callGasLimit=str(2 ** 120 - 1))))
        self.assertEqual(code, 0)

    def test_call_gas_2_pow_128_cannot_pack(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(callGasLimit=str(2 ** 128))))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "round-trip", "error", "cannot pack without truncation: callGasLimit"))
        self.assertIsNone(decoded["accountGasLimits"])

    def test_negative_gas_cannot_pack(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(maxFeePerGas="-1")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "round-trip", "error", "cannot pack without truncation: maxFeePerGas"))

    def test_every_gas_field_is_range_checked(self) -> None:
        big = str(2 ** 120)
        for name in ("verificationGasLimit", "preVerificationGas", "maxFeePerGas", "maxPriorityFeePerGas"):
            code, rows, decoded = one(doc("0.8", unpacked(**{name: big})))
            self.assertTrue(has(rows, "gas-range", "error", name, "AA94"), name)
        for name in ("paymasterVerificationGasLimit", "paymasterPostOpGasLimit"):
            code, rows, decoded = one(doc("0.8", with_paymaster(**{name: big})))
            self.assertTrue(has(rows, "gas-range", "error", name, "AA94"), name)

    def test_gas_range_applies_to_the_packed_form(self) -> None:
        wide = "0x" + half(100000) + half(2 ** 127)
        code, rows, decoded = one(doc("0.9", None, packed(accountGasLimits=wide)))
        self.assertTrue(has(rows, "gas-range", "error", "callGasLimit", "AA94"))

    def test_priority_fee_above_fee_is_a_warning(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(maxPriorityFeePerGas="30000000001")))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "gas-range", "warning", "is above maxFeePerGas"))

    def test_short_paymaster_data_per_version(self) -> None:
        short = packed(paymasterAndData="0x" + "22" * 51)
        for version, rule in (("0.7", "AA93"), ("0.8", "AA93"), ("0.9", "InvalidPaymasterData")):
            code, rows, decoded = one(doc(version, None, short))
            self.assertEqual(code, 1, version)
            self.assertTrue(has(rows, "paymaster-data", "error", "51 bytes", rule), version)

    def test_zero_address_paymaster_per_version(self) -> None:
        pad = packed(paymasterAndData="0x" + "00" * 20 + half(50000) + half(30000) + "ab" * 32)
        for version, code, severity, rule in (("0.7", 0, "warning", "AA98"), ("0.8", 1, "error", "AA98"), ("0.9", 1, "error", "InvalidPaymaster")):
            result, rows, decoded = one(doc(version, None, pad))
            self.assertEqual(result, code, version)
            self.assertTrue(has(rows, "paymaster-data", severity, "zero address", rule), version)

    def test_paymaster_fields_need_a_paymaster(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(paymasterData="0xaa")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "paymaster-data", "error", "paymasterData is set but there is no paymaster"))

    def test_paymaster_signature_needs_0_9(self) -> None:
        code, rows, decoded = one(doc("0.8", with_paymaster(paymasterSignature="0xaabbcc")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "paymaster-data", "error", "only defined for EntryPoint 0.9"))

    def test_v09_signature_suffix(self) -> None:
        code, rows, decoded = one(doc("0.9", with_paymaster(paymasterSignature="0xaabbcc")))
        self.assertEqual(code, 0)
        self.assertTrue(str(decoded["paymasterAndData"]).endswith("aabbcc000322e325a297439656"))
        self.assertEqual(len(str(decoded["paymasterAndData"])), 2 + 2 * 69)
        self.assertTrue(has(rows, "paymaster-data", "info", "v0.9 paymaster signature of 3 bytes"))

    def test_v09_signature_length_too_big(self) -> None:
        pad = "0x" + "22" * 20 + half(50000) + half(30000) + "deadbeef" + "aabbcc" + "0010" + "22e325a297439656"
        code, rows, decoded = one(doc("0.9", None, packed(paymasterAndData=pad)))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "paymaster-data", "error", "length 16 is above 7", "InvalidPaymasterSignatureLength"))

    def test_trailing_magic_before_v09_is_a_warning(self) -> None:
        pad = "0x" + "22" * 20 + half(50000) + half(30000) + "deadbeef" + "aabbcc" + "0003" + "22e325a297439656"
        code, rows, decoded = one(doc("0.8", None, packed(paymasterAndData=pad)))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "paymaster-data", "warning", "plain paymasterData before v0.9"))

    def test_marker_under_0_7_is_an_error(self) -> None:
        code, rows, decoded = one(doc("0.7", None, packed(initCode="0x7702")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "initcode", "error", "not supported by EntryPoint v0.7.0"))

    def test_marker_under_0_8_prints_the_account(self) -> None:
        init = "0x7702" + "00" * 18 + "abcd"
        code, rows, decoded = one(doc("0.8", None, packed(initCode=init)))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "initcode", "info", "EIP-7702 account, init data 0xabcd"))

    def test_unpacked_factory_marker_packs_to_20_bytes(self) -> None:
        code, rows, decoded = one(doc("0.9", unpacked(factory="0x7702", factoryData="0xabcd")))
        self.assertEqual(decoded["initCode"], "0x7702" + "00" * 18 + "abcd")
        self.assertTrue(has(rows, "initcode", "info", "EIP-7702 account"))

    def test_two_byte_marker_alone_is_a_marker(self) -> None:
        code, rows, decoded = one(doc("0.9", None, packed(initCode="0x7702")))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "initcode", "info", "EIP-7702 account"))

    def test_one_byte_init_code_is_not_a_marker(self) -> None:
        code, rows, decoded = one(doc("0.8", None, packed(initCode="0x77")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "initcode", "error", "1 bytes", "AA99"))

    def test_marker_followed_by_a_non_zero_byte_is_a_factory(self) -> None:
        code, rows, decoded = one(doc("0.8", None, packed(initCode="0x770201" + "00" * 17)))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "initcode", "warning", "looks like the 7702 marker but is not"))

    def test_short_init_code_per_version(self) -> None:
        short = packed(initCode="0x" + "55" * 10)
        for version, rule in (("0.7", "ERC-4337 initCode"), ("0.8", "AA99"), ("0.9", "AA99")):
            code, rows, decoded = one(doc(version, None, short))
            self.assertEqual(code, 1, version)
            self.assertTrue(has(rows, "initcode", "error", "10 bytes", rule), version)

    def test_ordinary_factory_is_described(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(factory="0x" + "66" * 20, factoryData="0x0102")))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "initcode", "info", "2 bytes of init data"))

    def test_factory_data_needs_a_factory(self) -> None:
        code, rows, decoded = one(doc("0.8", unpacked(factoryData="0x0102")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "initcode", "error", "factoryData is set but there is no factory"))

    def test_decoded_fields_are_printed_with_json(self) -> None:
        code, rows, decoded = one(doc("0.8", with_paymaster(), None))
        self.assertEqual(decoded["source"], "unpacked")
        self.assertEqual((decoded["verificationGasLimit"], decoded["callGasLimit"], decoded["maxFeePerGas"]), (100000, 200000, 30000000000))
        self.assertEqual((decoded["paymaster"], decoded["paymasterData"]), (PAYMASTER, "0xdeadbeef"))

    def test_integer_formats_are_equivalent(self) -> None:
        reference = one(doc("0.8", unpacked()))[2]
        for forms in ({"callGasLimit": 200000}, {"callGasLimit": "0x30d40"}, {"callGasLimit": "0x30D40"}):
            self.assertEqual(one(doc("0.8", unpacked(**forms)))[2], reference, forms)

    def test_bad_values_exit_2(self) -> None:
        bad = (unpacked(callGasLimit="1.5"), unpacked(callGasLimit=True), unpacked(callGasLimit="0xzz"), unpacked(callGasLimit="0x"),
               unpacked(callGasLimit=str(2 ** 256)), unpacked(sender="0x1234"), unpacked(callData="0x123"), unpacked(nonce="-1"),
               unpacked(factory="0x1234"), unpacked(extra="1"), unpacked(signature=7))
        for item in bad:
            code, files, err = run({"f.json": doc("0.8", item)})
            self.assertEqual((code, files), (2, []), item)
            self.assertTrue(err.startswith("error: f.json: unpacked"), err)

    def test_packed_needs_every_field_at_its_size(self) -> None:
        short = packed(accountGasLimits="0x00")
        self.assertIn("packed.accountGasLimits must be exactly 32 bytes", run({"f.json": doc("0.8", None, short)})[2])
        missing = packed()
        del missing["signature"]
        self.assertIn("packed is missing signature", run({"f.json": doc("0.8", None, missing)})[2])

    def test_malformed_json_exits_2(self) -> None:
        code, files, err = run({"f.json": "{" + chr(34) + "entrypoint_version"})
        self.assertEqual((code, files, err), (2, [], "error: f.json: not valid JSON" + chr(10)))

    def test_json_decimal_number_exits_2(self) -> None:
        text = json.dumps(doc("0.8", unpacked())).replace(chr(34) + "7" + chr(34), "7.5")
        self.assertEqual(run({"f.json": text})[2], "error: f.json: not valid JSON" + chr(10))

    def test_version_and_shape_errors_exit_2(self) -> None:
        self.assertIn("entrypoint_version must be one of: 0.7, 0.8, 0.9", run({"f.json": doc("0.6", unpacked())})[2])
        self.assertIn("the file is missing entrypoint_version", run({"f.json": {"unpacked": unpacked()}})[2])
        self.assertIn("the file needs unpacked, packed or both", run({"f.json": doc("0.8")})[2])
        self.assertIn("unknown field: other", run({"f.json": dict(doc("0.8", unpacked()), other=1)})[2])

    def test_paymaster_without_gas_limits_exits_2(self) -> None:
        item = unpacked(paymaster=PAYMASTER)
        self.assertIn("has a paymaster but is missing its two gas limits", run({"f.json": doc("0.8", item)})[2])

    def test_usage_errors_exit_2(self) -> None:
        usage = "error: expected [--json] FILE.json..." + chr(10)
        for argv in ([], ["--json"], ["--bogus", "f.json"], ["--json", "--json", "f.json"]):
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(main(argv, out, err, lambda path: ""), 2)
            self.assertEqual((out.getvalue(), err.getvalue()), ("", usage))

    def test_unreadable_file_exits_2(self) -> None:
        code, files, err = run({"a.json": doc("0.8", unpacked())}, ["missing.json"])
        self.assertEqual((code, files, err), (2, [], "error: missing.json: cannot read the file" + chr(10)))

    def test_no_partial_output_when_a_later_file_is_bad(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        files = {"a.json": json.dumps(doc("0.8", unpacked())), "b.json": "[]"}
        code = main(["a.json", "b.json"], out, err, lambda path: files[path])
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertEqual(err.getvalue(), "error: b.json: the top level must be a JSON object" + chr(10))

    def test_text_line_shape(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(main(["f.json"], out, err, lambda path: json.dumps(doc("0.8", unpacked()))), 0)
        self.assertEqual(out.getvalue().split(chr(10))[0], "f.json round-trip info: accountGasLimits " + LIMITS + " [ERC-4337 packed layout]")

    def test_committed_samples(self) -> None:
        expected = {"base": 0, "swapped-halves": 1, "paymaster-ok": 0, "gas-overflow": 1, "cannot-pack": 1, "short-paymaster": 1, "zero-paymaster": 1,
                    "suffix-ok": 0, "suffix-bad-length": 1, "marker-v07": 1, "marker-v08": 0, "fake-marker": 0, "malformed": 2}
        self.assertEqual(sorted(expected), sorted(n[:-5] for n in os.listdir(SAMPLES)))
        for name, code in expected.items():
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(main([os.path.join(SAMPLES, name + ".json")], out, err), code, name)
