/*
 * @file primitives.hpp
 * @brief Shared primitive Ethereum value types used across libraries.
 *
 * Alias-only header: no behavior lives here.
 */

#pragma once

#include <array>
#include <cstdint>
#include <vector>

#include <intx/intx.hpp>

namespace primitives {

using U8 = std::uint8_t;      ///< Unsigned 8-bit integer.
using U64 = std::uint64_t;    ///< Unsigned 64-bit integer.
using U256 = intx::uint256;   ///< Unsigned 256-bit integer.

using Bytes = std::vector<std::uint8_t>;               ///< Arbitrary byte string.
using Bytes32 = std::array<std::uint8_t, 32>;          ///< Fixed 32-byte value.
using Address = std::array<std::uint8_t, 20>;          ///< 20-byte Ethereum address.

} // namespace primitives
