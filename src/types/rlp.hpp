#pragma once

#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace ceth::rlp {

/// Error type for RLP encoding/decoding. Filled in as the implementation lands.
enum class Error {
  kNotImplemented,
  kInvalidInput,
};

/// Encodes a byte string as an RLP string item.
///
/// Stub only — returns std::unexpected(Error::kNotImplemented).
/// The "dog" test in tests/rlp_test.cpp is DISABLED_ until this is real.
[[nodiscard]] auto encode_string(std::span<const std::uint8_t> data)
    -> std::expected<std::vector<std::uint8_t>, Error>;

} // namespace ceth::rlp
