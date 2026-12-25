#pragma once

#include <cstdint>
#include <expected>
#include <span>
#include <vector>
#include <variant>

namespace rlp {

using Bytes = std::vector<std::uint8_t>;
struct Item {
    std::variant<Bytes, std::vector<Item>> value;
};
enum class DecodeError { InputTooShort, NonCanonical, TrailingBytes, TooDeep};

Bytes encode(const Item& Item);

std::expected<Item, DecodeError> decode (std::span<const std::uint8_t> input);
} // namespace rlp
