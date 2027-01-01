# CETH

A from-scratch Ethereum execution client in C++23, built incrementally as a
learning project. No client logic yet — the repository currently contains the
build setup and the first standalone libraries:

- **Primitives** (`libs/primitives`) — shared value aliases (`Bytes`,
  `Bytes32`, `Address`, `U256`) used across libraries.
- **Crypto** (`libs/crypto`) — Keccak-256 and secp256k1 recoverable-signature
  address recovery (EIP-2 low-s enforced).
- **RLP** (`libs/rlp`) — canonical Recursive Length Prefix encoding and
  decoding, fully unit-tested (including a Clang-only libFuzzer harness).
- **Transactions** (`libs/tx`) — EIP-2718 transaction envelope types for the
  Amsterdam-era types (legacy, 0x01 access list, 0x02 dynamic fee, 0x03 blob,
  0x04 code delegation). In progress: EIP-2930 encoding, decoding, signing
  hash and sender recovery are implemented and tested; the other types are
  still to come.

Planned modules, roughly in build order: crypto (secp256k1 + Keccak-256
signing/recovery), state (account/storage view with journaling for reverts),
EVM interpreter, chain (genesis, blocks, block executor), and the node binary
with an Engine API / JSON-RPC shell.

## Requirements

- A C++23 compiler (GCC or Clang)
- CMake ≥ 3.25 and Ninja
- A [vcpkg](https://vcpkg.io) clone (dependencies are installed via manifest
  mode)

## Build and test

Point `VCPKG_ROOT` at your vcpkg clone, then use the presets:

```bash
export VCPKG_ROOT=/path/to/vcpkg

# Debug: -g -O0 with ASan + UBSan
cmake --preset debug
cmake --build --preset debug
ctest --preset debug

# Release: RelWithDebInfo, -O3 -DNDEBUG
cmake --preset release
cmake --build --preset release
ctest --preset release
```

The debug preset enables AddressSanitizer and UndefinedBehaviorSanitizer, so
the test suite doubles as a memory-safety check.

## Dependencies

| Dependency | Fetched via | Pin |
|---|---|---|
| GoogleTest | vcpkg manifest | 1.18.0 |
| intx (256-bit integers) | vcpkg manifest | 0.16.0 |
| libsecp256k1 (with `recovery`) | vcpkg manifest | 0.7.1 |
| ethash (Keccak-256 only) | CMake FetchContent | `chfast/ethash` v1.1.0, commit `83bd5ad5` |

Only the `ethash::keccak` target is built from the ethash fetch (the pinned
vcpkg baseline has no ethash port). Strict warning flags are applied only to
this project's targets, never to dependencies.

## Layout

```
CMakeLists.txt                 top-level project: deps, warnings, exe, smoke test
CMakePresets.json              debug/release configure+build+test presets
vcpkg.json                     manifest dependencies + pinned baseline
libs/primitives/               shared primitive value aliases (header-only)
libs/rlp/                      RLP library (include/, src/, tests/)
libs/crypto/                   Keccak-256 + secp256k1 recovery (include/, src/, tests/)
libs/tx/                       transaction types + codec (include/, src/, tests/)
src/main.cpp                   entry point
tools/smoke_deps_test.cpp      one test per external dependency
.clang-format / .clang-tidy    Google style, 100 cols, C++23
```

Each library lives under `libs/<name>` with its own `include/`, `src/`, and
co-located `tests/`; its public API is the header in `include/`, and its
tests build as a separate CTest target.

## Testing

Unit tests use GoogleTest and run through `ctest`. `libs/rlp` additionally
has `rlp_fuzz`, a libFuzzer harness (built only with Clang, since GCC does
not ship libFuzzer) that checks the round-trip invariant
`encode(decode(input)) == input` for arbitrary accepted input.
