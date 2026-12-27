/// @file rlp.hpp
/// @brief Public Recursive Length Prefix (RLP) encoding/decoding API.

#pragma once

#include <cstdint>
#include <expected>
#include <span>
#include <variant>
#include <vector>

namespace rlp {

/// @brief Raw byte string payload.
using Bytes = std::vector<std::uint8_t>;

/// @brief An RLP item: either a byte string or a list of nested items.
struct Item {
    /// @brief Byte string payload or list of child items.
    std::variant<Bytes, std::vector<Item>> value;
};

/// @brief Error conditions reported by decode().
enum class DecodeError {
    InputTooShort, ///< Input ended before the declared payload was complete.
    NonCanonical,  ///< Encoding violates RLP canonical form rules.
    TrailingBytes, ///< Input had extra bytes after the first item.
    TooDeep,       ///< List nesting exceeded the decoder depth limit.
};

/// @brief Encode an item into its canonical RLP byte representation.
/// @param item Item to encode.
/// @return RLP-encoded bytes.
Bytes encode(const Item& item);

/// @brief Decode one canonical RLP item from the complete input span.
/// @param input RLP bytes; the whole span must be consumed.
/// @return Decoded item, or a DecodeError describing the failure.
std::expected<Item, DecodeError> decode(std::span<const std::uint8_t> input);

} // namespace rlp
