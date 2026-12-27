/// @file rlp_fuzz.cpp
/// @brief libFuzzer harness for rlp::decode.
///
/// Built only when the project is configured with Clang (GCC ships no
/// libFuzzer runtime). Run with e.g. `./rlp_fuzz -max_len=512`.

#include <rlp.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> input(data, size);
    const auto decoded = rlp::decode(input);
    if (!decoded) return 0;

    // Anything accepted must be canonical and re-encode to the exact input.
    const rlp::Bytes reencoded = rlp::encode(*decoded);
    if (reencoded.size() != size ||
        !std::equal(reencoded.begin(), reencoded.end(), data)) {
        std::abort();
    }
    return 0;
}
