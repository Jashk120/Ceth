/// @file tx.hpp
/// @brief Ethereum transaction payloads, signatures and EIP-2718 envelope
///        (Amsterdam fork: legacy, 0x01, 0x02, 0x03, 0x04; no 0x06 frame tx).
///
/// Structure:
///   unsigned payload structs -> Signed<Payload> -> TransactionSigned variant.
/// Field declaration order matches the RLP wire order.

#pragma once

#include <array>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <variant>
#include <vector>

#include <intx/intx.hpp>

namespace tx {

using U256 = intx::uint256;
using U64 = std::uint64_t;
using U8 = std::uint8_t;

using Bytes = std::vector<std::uint8_t>;
using Bytes32 = std::array<std::uint8_t, 32>;
using Address = std::array<std::uint8_t, 20>;
using VersionedHash = Bytes32;

/// EIP-2718 type byte. Legacy has no byte on the wire; 0x00 is conventional.
enum class TxType : std::uint8_t {
    Legacy = 0x00,
    Eip2930 = 0x01,
    Eip1559 = 0x02,
    Eip4844 = 0x03,
    Eip7702 = 0x04,
};

enum class DecodeError {
    Empty,
    UnsupportedType,
    MalformedRlp,
    WrongFieldCount,
    InvalidField,
    Overflow,
};

/// Recipient: nullopt address means contract creation.
struct TxKind {
    std::optional<Address> address;

    [[nodiscard]] bool is_create() const noexcept { return !address.has_value(); }
    [[nodiscard]] bool is_call() const noexcept { return address.has_value(); }

    static TxKind create() noexcept { return TxKind{std::nullopt}; }
    static TxKind call(Address address) noexcept { return TxKind{address}; }
};

struct AccessListEntry {
    Address address;
    std::vector<Bytes32> storage_keys;
};

using AccessList = std::vector<AccessListEntry>;

/// EIP-7702 signed authorization tuple.
struct Authorization {
    U256 chain_id;
    Address address;
    U64 nonce;
    U8 y_parity;
    U256 r;
    U256 s;
};

/// ECDSA signature in parity form.
/// For legacy txs, chain_id lives on TxLegacy; wire v (27/28 or EIP-155) is
/// derived from y_parity + chain_id in the codec.
struct Signature {
    bool y_parity = false;
    U256 r = 0;
    U256 s = 0;
};

// ---------------------------------------------------------------------------
// Unsigned payloads
// ---------------------------------------------------------------------------

/// Type 0. chain_id is absent from the wire; decode derives it from v:
/// v=27/28 -> nullopt, v>=35 -> (v - 35) / 2.
struct TxLegacy {
    std::optional<U64> chain_id;
    U64 nonce;
    U256 gas_price;
    U64 gas_limit;
    TxKind to;
    U256 value;
    Bytes input;
};

/// Type 0x01 (EIP-2930).
struct TxEip2930 {
    U64 chain_id;
    U64 nonce;
    U256 gas_price;
    U64 gas_limit;
    TxKind to;
    U256 value;
    Bytes input;
    AccessList access_list;
};

/// Type 0x02 (EIP-1559).
struct TxEip1559 {
    U64 chain_id;
    U64 nonce;
    U256 max_priority_fee_per_gas;
    U256 max_fee_per_gas;
    U64 gas_limit;
    TxKind to;
    U256 value;
    Bytes input;
    AccessList access_list;
};

/// Type 0x03 (EIP-4844). `to` is required (no contract creation).
/// Blob sidecars are not part of the consensus envelope and are omitted.
struct TxEip4844 {
    U64 chain_id;
    U64 nonce;
    U256 max_priority_fee_per_gas;
    U256 max_fee_per_gas;
    U64 gas_limit;
    Address to;
    U256 value;
    Bytes input;
    AccessList access_list;
    U256 max_fee_per_blob_gas;
    std::vector<VersionedHash> blob_versioned_hashes;
};

/// Type 0x04 (EIP-7702). `to` is required.
struct TxEip7702 {
    U64 chain_id;
    U64 nonce;
    U256 max_priority_fee_per_gas;
    U256 max_fee_per_gas;
    U64 gas_limit;
    Address to;
    U256 value;
    Bytes input;
    AccessList access_list;
    std::vector<Authorization> authorization_list;
};

// ---------------------------------------------------------------------------
// Signed wrapper and envelope
// ---------------------------------------------------------------------------

template <class Payload>
struct Signed {
    Payload tx;
    Signature signature;
};

/// Unsigned typed transaction payloads.
using Transaction = std::variant<
    TxLegacy,
    TxEip2930,
    TxEip1559,
    TxEip4844,
    TxEip7702>;

/// Signed transaction envelope.
using TransactionSigned = std::variant<
    Signed<TxLegacy>,
    Signed<TxEip2930>,
    Signed<TxEip1559>,
    Signed<TxEip4844>,
    Signed<TxEip7702>>;

using TxEnvelope = TransactionSigned;

// ---------------------------------------------------------------------------
// Codec (implemented in tx.cpp; rlp.hpp stays private to the .cpp)
// ---------------------------------------------------------------------------

/// Decode a raw transaction envelope:
/// - legacy: whole input is an RLP list (first byte 0xc0..0xfe)
/// - typed:  first byte 0x01..0x04, followed by the RLP payload list
///           (no outer RLP string wrapper)
std::expected<TransactionSigned, DecodeError> decode_transaction(
    std::span<const std::uint8_t> raw);

/// Encode a signed transaction to its EIP-2718 envelope bytes:
/// - legacy: RLP list (no type byte)
/// - typed:  type byte + RLP payload list
Bytes encode_transaction(const TransactionSigned& tx);

} // namespace tx