/*
 * @file be.hpp
 * @brief Big-endian byte conversion helpers for primitive integers.
 */

#pragma once

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

#include <primitives.hpp>

namespace primitives {

/// @brief Convert a primitive integer to fixed-width big-endian bytes.
/// @tparam T Integer type: U64 or U256.
/// @param value Value to encode.
/// @return Big-endian byte array of sizeof(T) bytes.
template <typename T>
std::array<std::uint8_t, sizeof(T)> to_be(T value) noexcept {
    static_assert(
        std::is_same_v<T, U64> || std::is_same_v<T, U256>,
        "to_be supports U64 and U256"
    );
    std::array<std::uint8_t, sizeof(T)> bytes{};
    intx::be::store(std::span<std::uint8_t, sizeof(T)>{bytes}, value);
    return bytes;
}

/// @brief Decode big-endian bytes into a primitive integer.
///
/// Bytes are zero-extended on the left. The caller must ensure
/// `bytes.size() <= sizeof(T)`.
///
/// @tparam T Integer type: U64 or U256.
/// @param bytes Big-endian bytes, at most sizeof(T) bytes.
/// @return Decoded integer.
template <typename T>
T from_be(std::span<const std::uint8_t> bytes) noexcept {
    static_assert(
        std::is_same_v<T, U64> || std::is_same_v<T, U256>,
        "from_be supports U64 and U256"
    );
    assert(bytes.size() <= sizeof(T));
    if (bytes.empty()) {
        return T{};
    }
    return intx::be::load<T>(bytes);
}

/// @brief Encode a U256 as minimal big-endian bytes.
///
/// Leading zero bytes are stripped, and zero encodes as the empty byte
/// string, matching RLP integer encoding.
///
/// @param value Value to encode.
/// @return Minimal big-endian bytes (empty for zero).
inline Bytes to_minimal_be(U256 value) {
    const Bytes32 encoded = to_be<U256>(value);
    std::size_t start = 0;
    while (start < encoded.size() && encoded[start] == 0) {
        ++start;
    }
    return Bytes(
        encoded.begin() + static_cast<std::ptrdiff_t>(start),
        encoded.end()
    );
}

} // namespace primitives
