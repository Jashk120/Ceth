# CETH (pronounced "cy-eth")

A C++23 learning project: a from-scratch Ethereum execution client, built
incrementally. This repository currently contains the build skeleton and a
standalone RLP library (`libs/rlp`, `encode` implemented, `decode` next) —
no client logic yet.

## Toolchain (verified on this machine, 2026-12-24)

| Tool | Version |
|---|---|
| GCC (`g++`/`c++`) | 16.1.1 (20260430) |
| Clang (`clang++`) | 22.1.6 |
| CMake | 4.3.3 |
| Ninja | 1.13.2 |
| vcpkg | 2026-11-30 (binary `43a535d…`), user-local clone at `../vcpkg` |

`<expected>` and `<print>` verified: both GCC and Clang compile and run a
`-std=c++23 -pedantic-errors` program using them.

## Dependencies

| Dependency | How it's fetched | Version / pin |
|---|---|---|
| GoogleTest (`gtest` port) | vcpkg manifest | 1.18.0 (pinned via `builtin-baseline`) |
| intx (`intx` port) | vcpkg manifest | 0.16.0 |
| libsecp256k1 (`secp256k1` port, `recovery` feature) | vcpkg manifest | 0.7.1#1 |
| ethash (Keccak-256) | CMake FetchContent — see note below | `chfast/ethash` v1.1.0, commit `83bd5ad51acf7d7fdba215347cc805d51a194d2b` |

> **ethash note:** the pinned vcpkg baseline has no `ethash` port, so the
> skeleton fetches **chfast/ethash** (not the legacy ethereum/ethash) at the
> commit for release tag v1.1.0, with `ETHASH_BUILD_ETHASH=OFF` so only the
> `ethash::keccak` target (Keccak-256) is built. No policy-minimum workaround
> and no vendored files.

No evmone yet, per the skeleton spec.

## Configure / build / test

Prerequisite: point `VCPKG_ROOT` at a vcpkg clone. On this machine vcpkg
lives at `../vcpkg` (relative to this repo, i.e. `/home/curator/vcpkg`):

```bash
export VCPKG_ROOT=/home/curator/vcpkg   # or wherever your clone is
```

Then, from this directory:

```bash
# Debug preset: Debug build type, ASan + UBSan, -g -O0
cmake --preset debug
cmake --build --preset debug
ctest --preset debug

# Release preset: RelWithDebInfo, -O3 -DNDEBUG
cmake --preset release
cmake --build --preset release
ctest --preset release

# Run the skeleton binary
./build/debug/ceth
./build/release/ceth
```

Or by hand (equivalent to the presets):

```bash
cmake -B build/debug -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_TOOLCHAIN_FILE=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake \
  -DCMAKE_CXX_FLAGS_DEBUG="-fsanitize=address,undefined -fno-sanitize-recover=all -g -O0" \
  -DCMAKE_C_FLAGS_DEBUG="-fsanitize=address,undefined -fno-sanitize-recover=all -g -O0" \
  -DCMAKE_EXE_LINKER_FLAGS_DEBUG="-fsanitize=address,undefined" \
  -DCMAKE_SHARED_LINKER_FLAGS_DEBUG="-fsanitize=address,undefined"
cmake --build build/debug
ctest --test-dir build/debug --output-on-failure
```

Clean rebuild from scratch:

```bash
rm -rf build vcpkg_installed
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
```

## Layout

```
CMakeLists.txt          top-level project: deps, shared warning flags, exe, smoke test
CMakePresets.json       debug/release configure+build+test presets
vcpkg.json              manifest deps + pinned builtin-baseline
libs/rlp/CMakeLists.txt RLP library target (rlp) + its tests
libs/rlp/include/rlp.hpp  public RLP API (Item, encode, decode)
libs/rlp/src/rlp.cpp    RLP implementation
libs/rlp/tests/rlp_test.cpp    RLP unit tests (co-located with the library)
libs/rlp/docs/rlp-notes.md     append_header implementation walkthrough
src/main.cpp            skeleton entry point (std::print/expected smoke)
tools/smoke_deps_test.cpp one passing test per dependency (links + API)
.clang-format           Google style, 100 cols, C++23
.clang-tidy             broad checks, noisy families disabled
```

## Notes for Cargo converts

- A **preset** ≈ a different Cargo *profile* plus `--target-dir`, baked into
  JSON so everyone runs identical commands.
- `find_package(...)` + `target_link_libraries(foo PRIVATE bar)` ≈ adding a
  crate to `[dependencies]` of a bin/lib target. vcpkg is the crates.io
  replacement (it downloads *and builds* the C/C++ libraries), and the
  manifest (`vcpkg.json` + `vcpkg-configuration.json` baseline) is its
  `Cargo.lock`-equivalent pinning.
- `add_library` / `add_executable` ≈ `lib.rs` / `main.rs` targets.
  `target_include_directories(rlp PUBLIC libs/rlp/include)` makes
  `#include <rlp.hpp>` work in our code and tests; the include name is
  the public boundary, not a source-relative path.
- Strict warnings (`-Wall -Wextra -Wpedantic …`) are attached **only to our
  targets** in CMake — vcpkg/FetchContent code is never compiled with them.
