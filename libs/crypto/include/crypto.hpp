/*
 * @file crypto.hpp
 * @brief Ethereum cryptographic primitives: Keccak-256 and secp256k1 recovery.
 */

#pragma once

#include <cstdint>
#include <expected>
#include <span>

#include <primitives.hpp>

namespace crypto {

using primitives::Address;
using primitives::Bytes32;

/// @brief Error conditions reported by recover_address().
enum class RecoverError {
    InvalidSignature, ///< r is zero or out of range, or s is zero.
    HighS,            ///< s exceeds the secp256k1 order / 2 (EIP-2 low-s).
    RecoveryFailed,   ///< No public key could be recovered from the signature.
};

/// @brief Compute Ethereum's Keccak-256 digest.
///
/// This is legacy Keccak-256 (pre-NIST padding), not FIPS SHA3-256.
///
/// @param data Bytes to hash (empty span is valid).
/// @return 32-byte digest.
Bytes32 keccak256(std::span<const std::uint8_t> data);

/// @brief Recover the Ethereum address that produced a recoverable signature.
///
/// Enforces EIP-2 low-s and scalar ranges before calling secp256k1.
///
/// @param message_hash 32-byte hash that was signed.
/// @param r Signature scalar r, 32-byte big-endian.
/// @param s Signature scalar s, 32-byte big-endian.
/// @param y_parity Recovery id 0 or 1 (never 27/28).
/// @return Recovered 20-byte address, or a RecoverError.
std::expected<Address, RecoverError> recover_address(
    const Bytes32& message_hash,
    const Bytes32& r,
    const Bytes32& s,
    bool y_parity
);

} // namespace crypto
