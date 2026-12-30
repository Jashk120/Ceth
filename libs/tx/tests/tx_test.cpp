/// @file tx_test.cpp
/// @brief Unit, adversarial, fuzz and differential tests for the transaction
///        envelope encoder.

#include <gtest/gtest.h>

#include <rlp.hpp>

#include "tx.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <sstream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

using namespace tx;

namespace {

/// @brief Convert one hexadecimal digit to its numeric value.
std::uint8_t hex_digit(char c) {
    if (c >= '0' && c <= '9') {
        return static_cast<std::uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<std::uint8_t>(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<std::uint8_t>(c - 'A' + 10);
    }
    ADD_FAILURE() << "invalid hex digit: " << c;
    return 0;
}

/// @brief Decode an even-length hex string into bytes.
Bytes from_hex(std::string_view hex) {
    EXPECT_EQ(hex.size() % 2, 0u) << "odd-length hex: " << hex;

    Bytes bytes;
    bytes.reserve(hex.size() / 2);
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        const auto high = hex_digit(hex[i]);
        const auto low = hex_digit(hex[i + 1]);
        bytes.push_back(static_cast<std::uint8_t>((high << 4) | low));
    }
    return bytes;
}

/// @brief Decode a 32-byte big-endian hex string into a U256.
U256 u256_from_hex(std::string_view hex) {
    const Bytes bytes = from_hex(hex);
    EXPECT_EQ(bytes.size(), 32u) << "expected 32-byte integer: " << hex;
    if (bytes.size() != 32u) {
        return U256{0};
    }
    return intx::be::load<U256>(std::span<const std::uint8_t>{bytes});
}

/// @brief Decode a 20-byte hex string into an address.
Address address_from_hex(std::string_view hex) {
    const Bytes bytes = from_hex(hex);
    EXPECT_EQ(bytes.size(), 20u) << "expected 20-byte address: " << hex;

    Address address{};
    if (bytes.size() == 20u) {
        std::copy(bytes.begin(), bytes.end(), address.begin());
    }
    return address;
}

/// @brief Parse a minimal (possibly odd-length) hex integer token into a U256.
U256 parse_u256_hex(std::string_view hex) {
    std::string owned;
    std::string_view normalized = hex;
    if (hex.size() % 2 != 0) {
        owned.reserve(hex.size() + 1);
        owned.push_back('0');
        owned.append(hex.data(), hex.size());
        normalized = std::string_view(owned.data(), owned.size());
    }
    const Bytes bytes = from_hex(normalized);
    if (bytes.size() > 32u) {
        ADD_FAILURE() << "integer wider than 32 bytes: " << hex;
        return U256{0};
    }
    if (bytes.empty()) {
        return U256{0};
    }
    return intx::be::load<U256>(std::span<const std::uint8_t>{bytes});
}

/// @brief Extract an RLP string payload, failing the test if the item is a list.
const Bytes& as_string(const rlp::Item& item) {
    static const Bytes empty;
    const auto* bytes = std::get_if<Bytes>(&item.value);
    if (bytes == nullptr) {
        ADD_FAILURE() << "expected an RLP string item";
        return empty;
    }
    return *bytes;
}

/// @brief Extract an RLP list, failing the test if the item is a string.
const std::vector<rlp::Item>& as_list(const rlp::Item& item) {
    static const std::vector<rlp::Item> empty;
    const auto* list = std::get_if<std::vector<rlp::Item>>(&item.value);
    if (list == nullptr) {
        ADD_FAILURE() << "expected an RLP list item";
        return empty;
    }
    return *list;
}

/// @brief Decode an encoded envelope and return the 11 RLP payload fields.
std::vector<rlp::Item> decode_eip2930_fields(const Bytes& encoded) {
    if (encoded.empty() || encoded[0] != 0x01) {
        ADD_FAILURE() << "expected 0x01 type byte";
        return {};
    }
    const auto decoded = rlp::decode(
        std::span<const std::uint8_t>{encoded}.subspan(1)
    );
    if (!decoded.has_value()) {
        ADD_FAILURE() << "payload is not valid RLP";
        return {};
    }
    const auto* fields = std::get_if<std::vector<rlp::Item>>(&decoded->value);
    if (fields == nullptr) {
        ADD_FAILURE() << "payload is not an RLP list";
        return {};
    }
    return *fields;
}

/// @brief Parse the fixture access-list token (`-` or `address[:k1,k2];...`).
AccessList parse_access_list(std::string_view token) {
    AccessList list;
    if (token == "-") {
        return list;
    }

    std::size_t entry_start = 0;
    while (true) {
        const std::size_t entry_end = token.find(';', entry_start);
        const std::string_view entry = entry_end == std::string_view::npos
            ? token.substr(entry_start)
            : token.substr(entry_start, entry_end - entry_start);

        const std::size_t colon = entry.find(':');
        AccessListEntry item{};
        if (colon == std::string_view::npos) {
            item.address = address_from_hex(entry);
        } else {
            item.address = address_from_hex(entry.substr(0, colon));
            const std::string_view keys = entry.substr(colon + 1);
            std::size_t key_start = 0;
            while (key_start < keys.size()) {
                const std::size_t key_end = keys.find(',', key_start);
                const std::string_view key_hex = key_end == std::string_view::npos
                    ? keys.substr(key_start)
                    : keys.substr(key_start, key_end - key_start);
                const Bytes key_bytes = from_hex(key_hex);
                if (key_bytes.size() != 32u) {
                    ADD_FAILURE() << "expected 32-byte storage key";
                    return list;
                }
                Bytes32 key{};
                std::copy(key_bytes.begin(), key_bytes.end(), key.begin());
                item.storage_keys.push_back(key);
                if (key_end == std::string_view::npos) {
                    break;
                }
                key_start = key_end + 1;
            }
        }

        list.push_back(std::move(item));
        if (entry_end == std::string_view::npos) {
            break;
        }
        entry_start = entry_end + 1;
    }
    return list;
}

} // namespace

// ---------------------------------------------------------------------------
// Known-answer tests
// ---------------------------------------------------------------------------

// Alloy's EIP-2930 known-answer vector with the outer network RLP string
// wrapper (b864) stripped, leaving the canonical EIP-2718 envelope.
TEST(EncodeEip2930, KnownAnswerAlloyVector) {
    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.chain_id = 1;
    signed_tx.tx.nonce = 0;
    signed_tx.tx.gas_price = 1;
    signed_tx.tx.gas_limit = 2;
    signed_tx.tx.to = TxKind::call(Address{});
    signed_tx.tx.value = 3;
    signed_tx.tx.input = Bytes{0x01, 0x02};
    signed_tx.tx.access_list = {};
    signed_tx.signature.y_parity = false;
    signed_tx.signature.r = u256_from_hex(
        "840cfc572845f5786e702984c2a582528cad4b49b2a10b9db1be7fca90058565"
    );
    signed_tx.signature.s = u256_from_hex(
        "25e7109ceb98168d95b09b18bbf6b685130e0562f233877d492b94eee0c5b6d1"
    );

    const Bytes expected = from_hex(
        "01f8610180010294"
        "0000000000000000000000000000000000000000"
        "03820102c080"
        "a0840cfc572845f5786e702984c2a582528cad4b49b2a10b9db1be7fca90058565"
        "a025e7109ceb98168d95b09b18bbf6b685130e0562f233877d492b94eee0c5b6d1"
    );

    EXPECT_EQ(encode_transaction(TransactionSigned{signed_tx}), expected);
}

TEST(EncodeEip2930, MinimalCreateTransaction) {
    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.chain_id = 1;
    signed_tx.tx.nonce = 0;
    signed_tx.tx.gas_price = 1;
    signed_tx.tx.gas_limit = 21000;
    signed_tx.tx.to = TxKind::create();
    signed_tx.tx.value = 0;
    signed_tx.tx.input = {};
    signed_tx.tx.access_list = {};
    signed_tx.signature = Signature{.y_parity = true, .r = U256{1}, .s = U256{1}};

    EXPECT_EQ(
        encode_transaction(TransactionSigned{signed_tx}),
        from_hex("01cd018001825208808080c0010101")
    );
}

TEST(EncodeEip2930, CreateTransactionWithZeroFields) {
    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.chain_id = 1;
    signed_tx.tx.to = TxKind::create();

    EXPECT_EQ(
        encode_transaction(TransactionSigned{signed_tx}),
        from_hex("01cb01808080808080c0808080")
    );
}

// Every field carries a distinct value so swapping two fields in the encoder
// changes the output; the access list is non-empty with one storage key.
TEST(EncodeEip2930, DistinctFieldsWithNonEmptyAccessList) {
    Bytes32 key{};
    key.fill(0xbb);

    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.chain_id = 1;
    signed_tx.tx.nonce = 2;
    signed_tx.tx.gas_price = 3;
    signed_tx.tx.gas_limit = 4;
    signed_tx.tx.to = TxKind::call(
        address_from_hex("1112131415161718191a1b1c1d1e1f2021222324")
    );
    signed_tx.tx.value = 6;
    signed_tx.tx.input = Bytes{0xaa, 0xbb};
    signed_tx.tx.access_list = {
        AccessListEntry{
            .address = address_from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            .storage_keys = {key},
        },
    };
    signed_tx.signature.y_parity = true;
    signed_tx.signature.r = U256{7};
    signed_tx.signature.s = U256{258};

    Bytes expected = from_hex(
        "01f85c01020304"
        "941112131415161718191a1b1c1d1e1f2021222324"
        "0682aabb"
        "f838f794"
    );
    expected.insert(expected.end(), 20, 0xaa);
    expected.insert(expected.end(), {0xe1, 0xa0});
    expected.insert(expected.end(), 32, 0xbb);
    expected.insert(expected.end(), {0x01, 0x07, 0x82, 0x01, 0x02});

    EXPECT_EQ(encode_transaction(TransactionSigned{signed_tx}), expected);
}

TEST(EncodeTransaction, NotImplementedTypesThrow) {
    EXPECT_THROW(
        encode_transaction(TransactionSigned{Signed<TxLegacy>{}}),
        std::logic_error
    );
    EXPECT_THROW(
        encode_transaction(TransactionSigned{Signed<TxEip1559>{}}),
        std::logic_error
    );
    EXPECT_THROW(
        encode_transaction(TransactionSigned{Signed<TxEip4844>{}}),
        std::logic_error
    );
    EXPECT_THROW(
        encode_transaction(TransactionSigned{Signed<TxEip7702>{}}),
        std::logic_error
    );
}

// ---------------------------------------------------------------------------
// Adversarial unit tests
// ---------------------------------------------------------------------------

// Integer fields must use minimal big-endian bytes: zero is the empty string
// (RLP 0x80, never 0x00), and no value carries leading zero bytes.
TEST(EncodeEip2930, IntegerFieldsUseMinimalBigEndian) {
    struct Field {
        const char* name;
        std::size_t index;
        bool is_u64;
        void (*set)(Signed<TxEip2930>&, U256);
    };

    const std::vector<Field> fields{
        {"chain_id", 0, true, [](Signed<TxEip2930>& s, U256 v) { s.tx.chain_id = static_cast<U64>(v); }},
        {"nonce", 1, true, [](Signed<TxEip2930>& s, U256 v) { s.tx.nonce = static_cast<U64>(v); }},
        {"gas_price", 2, false, [](Signed<TxEip2930>& s, U256 v) { s.tx.gas_price = v; }},
        {"gas_limit", 3, true, [](Signed<TxEip2930>& s, U256 v) { s.tx.gas_limit = static_cast<U64>(v); }},
        {"value", 5, false, [](Signed<TxEip2930>& s, U256 v) { s.tx.value = v; }},
        {"r", 9, false, [](Signed<TxEip2930>& s, U256 v) { s.signature.r = v; }},
        {"s", 10, false, [](Signed<TxEip2930>& s, U256 v) { s.signature.s = v; }},
    };

    struct Case {
        const char* name;
        U256 value;
        Bytes raw;
    };

    const std::vector<Case> u64_cases{
        {"0", U256{0}, {}},
        {"1", U256{1}, {0x01}},
        {"0x7f", U256{0x7f}, {0x7f}},
        {"0x80", U256{0x80}, {0x80}},
        {"0xff", U256{0xff}, {0xff}},
        {"0x100", U256{0x100}, {0x01, 0x00}},
        {"u64_max", U256{std::numeric_limits<U64>::max()}, Bytes(8, 0xff)},
    };
    const std::vector<Case> u256_cases{
        {"0", U256{0}, {}},
        {"1", U256{1}, {0x01}},
        {"0x7f", U256{0x7f}, {0x7f}},
        {"0x80", U256{0x80}, {0x80}},
        {"0xff", U256{0xff}, {0xff}},
        {"0x100", U256{0x100}, {0x01, 0x00}},
        {"u256_max", u256_from_hex(std::string(64, 'f')), Bytes(32, 0xff)},
    };

    for (const auto& field : fields) {
        const auto& cases = field.is_u64 ? u64_cases : u256_cases;
        for (const auto& c : cases) {
            SCOPED_TRACE(std::string(field.name) + " = " + c.name);

            Signed<TxEip2930> signed_tx{};
            signed_tx.tx.to = TxKind::call(Address{});
            field.set(signed_tx, c.value);

            const auto items = decode_eip2930_fields(
                encode_transaction(TransactionSigned{signed_tx})
            );
            ASSERT_EQ(items.size(), 11u);
            const Bytes& raw = as_string(items[field.index]);
            EXPECT_EQ(raw, c.raw);
            if (raw.empty()) {
                EXPECT_EQ(rlp::encode(items[field.index]), (Bytes{0x80}));
            } else {
                EXPECT_NE(static_cast<unsigned>(raw.front()), 0u);
            }
        }
    }
}

TEST(EncodeEip2930, InputDataLengthBoundaries) {
    struct Case {
        std::size_t length;
        Bytes expected_prefix;
    };

    const std::vector<Case> cases{
        {0, {0x80}},
        {1, {}},
        {55, {0xb7}},
        {56, {0xb8, 0x38}},
        {255, {0xb8, 0xff}},
        {256, {0xb9, 0x01, 0x00}},
        {65535, {0xb9, 0xff, 0xff}},
        {65536, {0xba, 0x01, 0x00, 0x00}},
    };

    for (const auto& c : cases) {
        SCOPED_TRACE(c.length);

        Signed<TxEip2930> signed_tx{};
        signed_tx.tx.to = TxKind::call(Address{});
        signed_tx.tx.input.assign(c.length, std::uint8_t{0x42});

        const auto items = decode_eip2930_fields(
            encode_transaction(TransactionSigned{signed_tx})
        );
        ASSERT_EQ(items.size(), 11u);
        EXPECT_EQ(as_string(items[6]), signed_tx.tx.input);

        Bytes expected_item = c.expected_prefix;
        expected_item.insert(
            expected_item.end(),
            c.length,
            std::uint8_t{0x42}
        );
        EXPECT_EQ(rlp::encode(items[6]), expected_item);
    }
}

TEST(EncodeEip2930, SingleByteInputEncoding) {
    struct Case {
        std::uint8_t byte;
        Bytes expected_item;
    };

    const std::vector<Case> cases{
        {0x00, {0x00}},
        {0x7f, {0x7f}},
        {0x80, {0x81, 0x80}},
    };

    for (const auto& c : cases) {
        SCOPED_TRACE(static_cast<unsigned>(c.byte));

        Signed<TxEip2930> signed_tx{};
        signed_tx.tx.to = TxKind::call(Address{});
        signed_tx.tx.input = Bytes{c.byte};

        const auto items = decode_eip2930_fields(
            encode_transaction(TransactionSigned{signed_tx})
        );
        ASSERT_EQ(items.size(), 11u);
        EXPECT_EQ(as_string(items[6]), Bytes{c.byte});
        EXPECT_EQ(rlp::encode(items[6]), c.expected_item);
    }
}

TEST(EncodeEip2930, ToCreateVersusZeroAddress) {
    Signed<TxEip2930> create_tx{};
    create_tx.tx.to = TxKind::create();
    const auto create_fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{create_tx})
    );
    ASSERT_EQ(create_fields.size(), 11u);
    EXPECT_EQ(rlp::encode(create_fields[4]), (Bytes{0x80}));

    Signed<TxEip2930> call_tx{};
    call_tx.tx.to = TxKind::call(Address{});
    const auto call_fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{call_tx})
    );
    ASSERT_EQ(call_fields.size(), 11u);
    Bytes expected{0x94};
    expected.insert(expected.end(), 20, std::uint8_t{0x00});
    EXPECT_EQ(rlp::encode(call_fields[4]), expected);
}

TEST(EncodeEip2930, StorageKeysKeepFixed32ByteWidth) {
    Bytes32 all_zero{};
    Bytes32 leading_zero{};
    leading_zero[30] = 0x01;
    leading_zero[31] = 0x02;

    Signed<TxEip2930> signed_tx{};
    AccessListEntry entry{};
    entry.address = address_from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    entry.storage_keys = {all_zero, leading_zero};
    signed_tx.tx.access_list.push_back(entry);

    const auto fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{signed_tx})
    );
    ASSERT_EQ(fields.size(), 11u);
    const auto& entries = as_list(fields[7]);
    ASSERT_EQ(entries.size(), 1u);
    const auto& entry_items = as_list(entries[0]);
    ASSERT_EQ(entry_items.size(), 2u);
    const auto& keys = as_list(entry_items[1]);
    ASSERT_EQ(keys.size(), 2u);

    // All-zero key must stay 32 bytes (0xa0 + 32 zeros), not collapse to 0x80.
    const Bytes& raw_zero = as_string(keys[0]);
    EXPECT_EQ(raw_zero, Bytes(32, std::uint8_t{0x00}));
    Bytes expected_zero_item{0xa0};
    expected_zero_item.insert(expected_zero_item.end(), 32, std::uint8_t{0x00});
    EXPECT_EQ(rlp::encode(keys[0]), expected_zero_item);

    // Leading zeros are preserved: storage keys are data, not integers.
    const Bytes& raw_leading = as_string(keys[1]);
    EXPECT_EQ(raw_leading, Bytes(leading_zero.begin(), leading_zero.end()));
    EXPECT_EQ(raw_leading.size(), 32u);
}

TEST(EncodeEip2930, SignatureScalarsAreTrimmedAsIntegers) {
    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.to = TxKind::call(Address{});
    signed_tx.signature.r = u256_from_hex(
        "0000000000000000000000000000000000000000000000000000000000000001"
    );
    signed_tx.signature.s = u256_from_hex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    );

    const auto fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{signed_tx})
    );
    ASSERT_EQ(fields.size(), 11u);
    EXPECT_EQ(rlp::encode(fields[9]), (Bytes{0x01}));
    Bytes expected_s{0xa0};
    expected_s.insert(expected_s.end(), 32, std::uint8_t{0xff});
    EXPECT_EQ(rlp::encode(fields[10]), expected_s);
}

TEST(EncodeEip2930, YParityFalseEncodesAsEmptyString) {
    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.to = TxKind::call(Address{});
    signed_tx.signature.y_parity = false;

    auto fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{signed_tx})
    );
    ASSERT_EQ(fields.size(), 11u);
    EXPECT_EQ(rlp::encode(fields[8]), (Bytes{0x80}));

    signed_tx.signature.y_parity = true;
    fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{signed_tx})
    );
    ASSERT_EQ(fields.size(), 11u);
    EXPECT_EQ(rlp::encode(fields[8]), (Bytes{0x01}));
}

TEST(EncodeEip2930, AccessListEntryWithNoStorageKeys) {
    Signed<TxEip2930> signed_tx{};
    AccessListEntry entry{};
    entry.address = address_from_hex("0102030405060708090a0b0c0d0e0f1011121314");
    signed_tx.tx.access_list.push_back(entry);

    const auto fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{signed_tx})
    );
    ASSERT_EQ(fields.size(), 11u);

    // access_list = d7 ( d6 94 <20-byte address> c0 )
    Bytes expected{0xd7, 0xd6, 0x94};
    expected.insert(expected.end(), entry.address.begin(), entry.address.end());
    expected.push_back(0xc0);
    EXPECT_EQ(rlp::encode(fields[7]), expected);
}

TEST(EncodeEip2930, AccessListPreservesOrderDuplicatesAndManyEntries) {
    AccessList access_list;
    for (std::size_t i = 0; i < 300; ++i) {
        AccessListEntry entry{};
        entry.address.fill(static_cast<std::uint8_t>(i % 7));
        entry.address[19] = static_cast<std::uint8_t>(i & 0xffu);
        if (i % 3 == 0) {
            Bytes32 key{};
            key[31] = static_cast<std::uint8_t>(i & 0xffu);
            entry.storage_keys.push_back(key);
        }
        access_list.push_back(std::move(entry));
    }
    // Explicit exact duplicates must stay in place, not be deduplicated.
    access_list.push_back(access_list[0]);
    access_list.push_back(access_list[0]);
    access_list.push_back(access_list[5]);

    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.access_list = access_list;

    const auto fields = decode_eip2930_fields(
        encode_transaction(TransactionSigned{signed_tx})
    );
    ASSERT_EQ(fields.size(), 11u);
    const auto& entries = as_list(fields[7]);
    ASSERT_EQ(entries.size(), access_list.size());
    for (std::size_t i = 0; i < access_list.size(); ++i) {
        SCOPED_TRACE(i);
        const auto& entry_items = as_list(entries[i]);
        ASSERT_EQ(entry_items.size(), 2u);
        const Bytes& address_raw = as_string(entry_items[0]);
        EXPECT_EQ(
            address_raw,
            Bytes(access_list[i].address.begin(), access_list[i].address.end())
        );
        const auto& key_items = as_list(entry_items[1]);
        ASSERT_EQ(key_items.size(), access_list[i].storage_keys.size());
        for (std::size_t k = 0; k < key_items.size(); ++k) {
            const Bytes& key_raw = as_string(key_items[k]);
            EXPECT_EQ(key_raw.size(), 32u);
            const auto& expected_key = access_list[i].storage_keys[k];
            EXPECT_EQ(key_raw, Bytes(expected_key.begin(), expected_key.end()));
        }
    }
}

// ---------------------------------------------------------------------------
// Fuzz test: random boundary-biased transactions must encode to a 0x01
// envelope whose RLP payload decodes back to 11 matching fields.
// ---------------------------------------------------------------------------

namespace {

/// @brief Deterministic splitmix64 generator for reproducible fuzz runs.
class Rng {
  public:
    explicit Rng(std::uint64_t seed) : state_(seed) {}

    std::uint64_t next() {
        state_ += 0x9e3779b97f4a7c15ULL;
        std::uint64_t z = state_;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    std::size_t below(std::size_t bound) {
        return static_cast<std::size_t>(next() % bound);
    }

    bool coin() {
        return (next() & 1U) != 0;
    }

  private:
    std::uint64_t state_;
};

U64 random_u64(Rng& rng) {
    switch (rng.below(10)) {
    case 0: return 0;
    case 1: return 1;
    case 2: return 0x7f;
    case 3: return 0x80;
    case 4: return 0xff;
    case 5: return 0x100;
    case 6: return std::numeric_limits<U64>::max();
    case 7: return static_cast<U64>(rng.below(0x10000));
    default: return rng.next();
    }
}

U256 random_u256(Rng& rng) {
    std::array<std::uint8_t, 32> bytes{};
    switch (rng.below(10)) {
    case 0: return U256{0};
    case 1: return U256{1};
    case 2: return U256{0x7f};
    case 3: return U256{0x80};
    case 4: return U256{0xff};
    case 5: return U256{0x100};
    case 6: return u256_from_hex(std::string(64, 'f'));
    case 7: {
        const std::size_t zero_prefix = 1 + rng.below(31);
        for (std::size_t i = zero_prefix; i < bytes.size(); ++i) {
            bytes[i] = static_cast<std::uint8_t>(rng.next() >> 56);
        }
        return intx::be::load<U256>(std::span<const std::uint8_t>{bytes});
    }
    case 8: {
        bytes[31] = static_cast<std::uint8_t>(rng.next() >> 56);
        return intx::be::load<U256>(std::span<const std::uint8_t>{bytes});
    }
    default: {
        for (auto& byte : bytes) {
            byte = static_cast<std::uint8_t>(rng.next() >> 56);
        }
        return intx::be::load<U256>(std::span<const std::uint8_t>{bytes});
    }
    }
}

Address random_address(Rng& rng) {
    Address address{};
    switch (rng.below(6)) {
    case 0:
        break;
    case 1:
        address.fill(0xff);
        break;
    default:
        for (auto& byte : address) {
            byte = static_cast<std::uint8_t>(rng.next() >> 56);
        }
        break;
    }
    return address;
}

Bytes32 random_storage_key(Rng& rng) {
    Bytes32 key{};
    switch (rng.below(5)) {
    case 0:
        break;
    case 1:
        key.fill(0xff);
        break;
    case 2: {
        const std::size_t zero_prefix = 1 + rng.below(31);
        for (std::size_t i = zero_prefix; i < key.size(); ++i) {
            key[i] = static_cast<std::uint8_t>(rng.next() >> 56);
        }
        break;
    }
    default:
        for (auto& byte : key) {
            byte = static_cast<std::uint8_t>(rng.next() >> 56);
        }
        break;
    }
    return key;
}

Bytes random_input(Rng& rng) {
    static constexpr std::size_t lengths[] = {0, 1, 2, 55, 56, 255, 256};
    const std::size_t length = rng.coin()
        ? lengths[rng.below(std::size(lengths))]
        : rng.below(129);
    Bytes input(length);
    if (rng.below(4) == 0) {
        const std::uint8_t fill = static_cast<std::uint8_t>(rng.next() >> 56);
        std::fill(input.begin(), input.end(), fill);
    } else {
        for (auto& byte : input) {
            byte = static_cast<std::uint8_t>(rng.next() >> 56);
        }
    }
    return input;
}

Signed<TxEip2930> random_tx(Rng& rng) {
    Signed<TxEip2930> signed_tx{};
    signed_tx.tx.chain_id = random_u64(rng);
    signed_tx.tx.nonce = random_u64(rng);
    signed_tx.tx.gas_price = random_u256(rng);
    signed_tx.tx.gas_limit = random_u64(rng);
    signed_tx.tx.to = rng.below(4) == 0
        ? TxKind::create()
        : TxKind::call(random_address(rng));
    signed_tx.tx.value = random_u256(rng);
    signed_tx.tx.input = random_input(rng);

    const std::size_t entry_count =
        rng.below(5) == 0 ? std::size_t{0} : std::size_t{1} + rng.below(4);
    for (std::size_t i = 0; i < entry_count; ++i) {
        AccessListEntry entry{};
        entry.address = random_address(rng);
        const std::size_t key_count =
            rng.below(4) == 0 ? std::size_t{0} : std::size_t{1} + rng.below(3);
        for (std::size_t k = 0; k < key_count; ++k) {
            entry.storage_keys.push_back(random_storage_key(rng));
        }
        signed_tx.tx.access_list.push_back(std::move(entry));
    }
    if (!signed_tx.tx.access_list.empty() && rng.below(4) == 0) {
        const AccessListEntry copy = signed_tx.tx.access_list.front();
        signed_tx.tx.access_list.push_back(copy);
    }

    signed_tx.signature.y_parity = rng.coin();
    signed_tx.signature.r = random_u256(rng);
    signed_tx.signature.s = random_u256(rng);
    return signed_tx;
}

/// @brief Check an integer field is minimal big-endian with the expected value.
void expect_integer_item(
    const rlp::Item& item,
    U256 expected,
    std::size_t max_bytes,
    const char* name
) {
    SCOPED_TRACE(name);
    const Bytes& raw = as_string(item);
    ASSERT_LE(raw.size(), max_bytes);
    if (!raw.empty()) {
        EXPECT_NE(static_cast<unsigned>(raw.front()), 0u);
    }
    const U256 decoded = raw.empty()
        ? U256{0}
        : intx::be::load<U256>(std::span<const std::uint8_t>{raw});
    EXPECT_EQ(decoded, expected);
}

} // namespace

TEST(EncodeEip2930Fuzz, RandomTransactionsDecodeToTheirFields) {
    Rng rng(0xC0FFEE1234567890ULL);
    constexpr int iterations = 2000;

    for (int iter = 0; iter < iterations; ++iter) {
        SCOPED_TRACE("iteration " + std::to_string(iter));

        const Signed<TxEip2930> signed_tx = random_tx(rng);
        const Bytes encoded = encode_transaction(TransactionSigned{signed_tx});
        ASSERT_FALSE(encoded.empty());
        ASSERT_EQ(encoded[0], 0x01);

        // rlp::decode rejects trailing bytes, so success means the payload is
        // exactly one RLP list.
        const auto decoded = rlp::decode(
            std::span<const std::uint8_t>{encoded}.subspan(1)
        );
        ASSERT_TRUE(decoded.has_value());
        const auto* fields = std::get_if<std::vector<rlp::Item>>(&decoded->value);
        ASSERT_NE(fields, nullptr);
        ASSERT_EQ(fields->size(), 11u);

        expect_integer_item((*fields)[0], U256{signed_tx.tx.chain_id}, 8, "chain_id");
        expect_integer_item((*fields)[1], U256{signed_tx.tx.nonce}, 8, "nonce");
        expect_integer_item((*fields)[2], signed_tx.tx.gas_price, 32, "gas_price");
        expect_integer_item((*fields)[3], U256{signed_tx.tx.gas_limit}, 8, "gas_limit");

        const Bytes& to_raw = as_string((*fields)[4]);
        if (signed_tx.tx.to.is_create()) {
            EXPECT_TRUE(to_raw.empty());
        } else {
            EXPECT_EQ(to_raw.size(), 20u);
            const auto& address = *signed_tx.tx.to.address;
            EXPECT_EQ(to_raw, Bytes(address.begin(), address.end()));
        }

        expect_integer_item((*fields)[5], signed_tx.tx.value, 32, "value");
        EXPECT_EQ(as_string((*fields)[6]), signed_tx.tx.input);

        const auto& decoded_access_list = as_list((*fields)[7]);
        ASSERT_EQ(
            decoded_access_list.size(),
            signed_tx.tx.access_list.size()
        );
        for (std::size_t i = 0; i < decoded_access_list.size(); ++i) {
            SCOPED_TRACE("access_list[" + std::to_string(i) + "]");
            const auto& entry_items = as_list(decoded_access_list[i]);
            ASSERT_EQ(entry_items.size(), 2u);
            const Bytes& address_raw = as_string(entry_items[0]);
            EXPECT_EQ(address_raw.size(), 20u);
            const auto& expected_address = signed_tx.tx.access_list[i].address;
            EXPECT_EQ(
                address_raw,
                Bytes(expected_address.begin(), expected_address.end())
            );
            const auto& key_items = as_list(entry_items[1]);
            const auto& expected_keys = signed_tx.tx.access_list[i].storage_keys;
            ASSERT_EQ(key_items.size(), expected_keys.size());
            for (std::size_t k = 0; k < key_items.size(); ++k) {
                const Bytes& key_raw = as_string(key_items[k]);
                EXPECT_EQ(key_raw.size(), 32u);
                EXPECT_EQ(
                    key_raw,
                    Bytes(expected_keys[k].begin(), expected_keys[k].end())
                );
            }
        }

        expect_integer_item(
            (*fields)[8],
            signed_tx.signature.y_parity ? U256{1} : U256{0},
            1,
            "y_parity"
        );
        expect_integer_item((*fields)[9], signed_tx.signature.r, 32, "r");
        expect_integer_item((*fields)[10], signed_tx.signature.s, 32, "s");

        const Bytes payload(encoded.begin() + 1, encoded.end());
        EXPECT_EQ(rlp::encode(*decoded), payload);
    }
}

// ---------------------------------------------------------------------------
// Differential test against fixtures generated by alloy-consensus 2.9.0.
// ---------------------------------------------------------------------------

TEST(EncodeEip2930Differential, MatchesAlloyFixtures) {
    const std::filesystem::path fixture_path =
        std::filesystem::path{TX_TEST_FIXTURES} / "eip2930_alloy.txt";
    std::ifstream input(fixture_path);
    ASSERT_TRUE(input.is_open()) << "cannot open " << fixture_path;

    std::string line;
    std::size_t line_number = 0;
    std::size_t vectors = 0;
    while (std::getline(input, line)) {
        ++line_number;
        if (line.empty() || line[0] == '#') {
            continue;
        }
        SCOPED_TRACE("fixture line " + std::to_string(line_number));

        std::istringstream stream(line);
        std::vector<std::string> tokens;
        std::string token;
        while (stream >> token) {
            tokens.push_back(token);
        }
        ASSERT_EQ(tokens.size(), 12u);

        Signed<TxEip2930> signed_tx{};
        signed_tx.tx.chain_id = static_cast<U64>(parse_u256_hex(tokens[0]));
        signed_tx.tx.nonce = static_cast<U64>(parse_u256_hex(tokens[1]));
        signed_tx.tx.gas_price = parse_u256_hex(tokens[2]);
        signed_tx.tx.gas_limit = static_cast<U64>(parse_u256_hex(tokens[3]));
        signed_tx.tx.to = tokens[4] == "-"
            ? TxKind::create()
            : TxKind::call(address_from_hex(tokens[4]));
        signed_tx.tx.value = parse_u256_hex(tokens[5]);
        signed_tx.tx.input = tokens[6] == "-" ? Bytes{} : from_hex(tokens[6]);
        signed_tx.tx.access_list = parse_access_list(tokens[7]);
        ASSERT_TRUE(tokens[8] == "0" || tokens[8] == "1");
        signed_tx.signature.y_parity = tokens[8] == "1";
        signed_tx.signature.r = parse_u256_hex(tokens[9]);
        signed_tx.signature.s = parse_u256_hex(tokens[10]);

        const Bytes expected = from_hex(tokens[11]);
        EXPECT_EQ(encode_transaction(TransactionSigned{signed_tx}), expected);
        ++vectors;
    }
    EXPECT_GE(vectors, 1000u);
}
