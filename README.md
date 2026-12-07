# userop-pack-check

Catch packing bugs in ERC-4337 UserOperations (swapped gas halves, bad paymaster data) before a bundler rejects them.

[![Checks](https://github.com/bde-labs/userop-pack-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/userop-pack-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/userop-pack-check userop-pack-check FILE

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/userop-pack-check
userop-pack-check FILE

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/userop-pack-check.git && cd userop-pack-check
python3 -B -m userop_pack_check samples/base.json
bash check
```

Output of `python3 -B -m userop_pack_check samples/swapped-halves.json` (exit code 1):

```text
samples/swapped-halves.json round-trip error: verificationGasLimit: packed high half is 0x30d40, unpacked is 100000 [ERC-4337 packed layout]
samples/swapped-halves.json round-trip error: callGasLimit: packed low half is 0x186a0, unpacked is 200000 [ERC-4337 packed layout]
samples/swapped-halves.json round-trip info: accountGasLimits 0x00000000000000000000000000030d40000000000000000000000000000186a0 [ERC-4337 packed layout]
samples/swapped-halves.json round-trip info: gasFees 0x0000000000000000000000003b9aca00000000000000000000000006fc23ac00 [ERC-4337 packed layout]
```

An offline checker for made-up ERC-4337 UserOperations (the "smart wallet transaction" format). It reads a JSON file with the friendly form wallets send to bundlers (`unpacked`), the packed form the on-chain EntryPoint contract reads (`packed`), or both, and checks that the two agree byte for byte. It also flags values the EntryPoint rejects: gas numbers above 2**120-1, a `paymasterAndData` that is too short, names the zero address or carries a broken v0.9 signature suffix, and an `initCode` that looks like the EIP-7702 marker but is not, or uses it on EntryPoint v0.7. It only reads the files you name: no network, no signing, no key.

**This is an engineering demo with synthetic data. It is not security, legal or investment advice, and it promotes no project or token.**

## Run

```
python3 -B -m userop_pack_check [--json] FILE.json...
bash check
```

Output: one line per finding, `<file> <check-id> <severity>: <message> [rule]`. `[rule]` names the EntryPoint error (`AA93`, `AA94`, `AA98`, `AA99`, `InvalidPaymasterData`, `InvalidPaymaster`, `InvalidPaymasterSignatureLength`) or the ERC-4337 section. Exit 1 if any finding is an `error`, 0 otherwise, 2 (nothing on stdout, one `error:` line on stderr) for an unreadable or invalid file. `--json` prints a list with one object per file: `file`, `findings` (`check`, `severity`, `message`, `rule`) and `decoded` (the packed slots, `initCode`, `paymasterAndData` and the decoded numbers).

## File

`entrypoint_version` (`0.7`, `0.8` or `0.9`) and `unpacked`, `packed` or both. Integers are JSON integers, decimal strings or `0x` hex strings below 2**256 in size; bytes are `0x` hex. Any other field exits 2.

- `unpacked`: `sender`, `nonce`, `callData`, `callGasLimit`, `verificationGasLimit`, `preVerificationGas`, `maxFeePerGas`, `maxPriorityFeePerGas`, `signature`, and optionally `factory` (an address or `0x7702`), `factoryData`, `paymaster` (with both paymaster gas limits), `paymasterData` and `paymasterSignature` (0.9 only).
- `packed`: `sender`, `nonce`, `initCode`, `callData`, `accountGasLimits`, `preVerificationGas`, `gasFees`, `paymasterAndData`, `signature`.

## Layout used

`accountGasLimits` is `verificationGasLimit` (high 16 bytes) then `callGasLimit` (low 16). `gasFees` is `maxPriorityFeePerGas` (high 16) then `maxFeePerGas` (low 16). `paymasterAndData` is the paymaster (20 bytes), its verification gas limit (16), its post-op gas limit (16) and the paymaster data; v0.9 may append the signature, its length (2 bytes) and the magic `0x22e325a297439656`. `initCode` is the factory then its data; for the factory `0x7702` the marker is `0x7702` padded with zeros to 20 bytes.

## Checks

`round-trip` (byte differences by field and half; a value that does not fit a 128-bit slot cannot be packed), `gas-range` (above 2**120-1 is AA94 in every version; a priority fee above the fee is a warning), `paymaster-data` (empty or at least 52 bytes, zero-address paymaster, v0.9 signature length) and `initcode` (the 7702 marker, AA99 for a short non-marker, a factory that only looks like the marker).

## Not covered

userOpHash and EIP-712 hashing, signatures, gas estimation, the v0.6 format, ERC-7562 rules, EIP-7702 authorization tuples and ERC-7677 stub data.

## Contributing

Bug reports, new rule ideas and pull requests are welcome. Open an issue at https://github.com/bde-labs/userop-pack-check/issues or start a conversation at https://github.com/bde-labs/userop-pack-check/discussions. Please use invented data only in issues, samples and tests. Run `bash check` before you open a pull request.
