/*
 * @file crypto_test.cpp
 * @brief Unit tests for Keccak-256 and secp256k1 address recovery.
 */

#include <gtest/gtest.h>

#include <crypto.hpp>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

using namespace crypto;
using primitives::U256;

namespace {

    std::uint8_t hex_digit(char c) {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
        ADD_FAILURE() << "invalid hex digit: " << c;
        return 0;
    }

    Bytes32 bytes32_from_hex(std::string_view hex) {
        EXPECT_EQ(hex.size(), 64u);
        Bytes32 out{};
        for (std::size_t i = 0; i < 32 && i * 2 + 1 < hex.size(); ++i) {
            out[i] = static_cast<std::uint8_t>(
                (hex_digit(hex[i * 2]) << 4) | hex_digit(hex[i * 2 + 1])
            );
        }
        return out;
    }

    Address address_from_hex(std::string_view hex) {
        EXPECT_EQ(hex.size(), 40u);
        Address out{};
        for (std::size_t i = 0; i < 20 && i * 2 + 1 < hex.size(); ++i) {
            out[i] = static_cast<std::uint8_t>(
                (hex_digit(hex[i * 2]) << 4) | hex_digit(hex[i * 2 + 1])
            );
        }
        return out;
    }

    /// @brief Deterministic RFC6979 signature with private key 1 over `hash`.
    struct Signed {
        Bytes32 r{};
        Bytes32 s{};
        bool y_parity = false;
    };

    Signed sign_with_key_one(const Bytes32& hash) {
        Signed out{};
        secp256k1_context* ctx = secp256k1_context_create(
            SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY
        );
        EXPECT_NE(ctx, nullptr);

        unsigned char seckey[32]{};
        seckey[31] = 1;
        secp256k1_ecdsa_recoverable_signature sig{};
        EXPECT_EQ(
            secp256k1_ecdsa_sign_recoverable(ctx, &sig, hash.data(), seckey, nullptr, nullptr),
            1
        );

        unsigned char compact[64]{};
        int recid = 0;
        EXPECT_EQ(
            secp256k1_ecdsa_recoverable_signature_serialize_compact(
                ctx, compact, &recid, &sig
            ),
            1
        );
        std::memcpy(out.r.data(), compact, 32);
        std::memcpy(out.s.data(), compact + 32, 32);
        out.y_parity = recid != 0;

        secp256k1_context_destroy(ctx);
        return out;
    }

    constexpr std::string_view kCurveOrderHex =
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

} // namespace

TEST(Keccak256, EmptyString) {
    const Bytes32 expected = bytes32_from_hex(
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    EXPECT_EQ(keccak256(std::span<const std::uint8_t>{}), expected);
}

TEST(Keccak256, Abc) {
    const std::array<std::uint8_t, 3> data = {'a', 'b', 'c'};
    const Bytes32 expected = bytes32_from_hex(
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    EXPECT_EQ(keccak256(data), expected);
}

TEST(RecoverAddress, RecoversKeyOneAddress) {
    Bytes32 hash{};
    for (std::size_t i = 0; i < hash.size(); ++i) {
        hash[i] = static_cast<std::uint8_t>(i + 1);
    }
    const Signed sig = sign_with_key_one(hash);

    const auto recovered = recover_address(hash, sig.r, sig.s, sig.y_parity);
    ASSERT_TRUE(recovered.has_value());
    EXPECT_EQ(recovered.value(), address_from_hex("7e5f4552091a69125d5dfcb7b8c2659029395bdf"));
}

TEST(RecoverAddress, RejectsHighS) {
    Bytes32 hash{};
    hash[0] = 0x42;
    const Signed sig = sign_with_key_one(hash);

    // (r, n - s, flipped parity) is the malleable twin; s' > n/2.
    Bytes32 s_high{};
    const Bytes32 order = bytes32_from_hex(kCurveOrderHex);
    const U256 s_val = intx::be::load<U256>(std::span<const std::uint8_t>{sig.s});
    const U256 n_val = intx::be::load<U256>(std::span<const std::uint8_t>{order});
    const U256 s_hi_val = n_val - s_val;
    intx::be::store(std::span<std::uint8_t, 32>{s_high}, s_hi_val);

    const auto recovered = recover_address(hash, sig.r, s_high, !sig.y_parity);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error(), RecoverError::HighS);
}

TEST(RecoverAddress, RejectsZeroScalars) {
    const Bytes32 hash{};
    const Bytes32 r = bytes32_from_hex(
        "0000000000000000000000000000000000000000000000000000000000000001"
    );
    const Bytes32 zero{};

    const auto zero_r = recover_address(hash, zero, r, false);
    ASSERT_FALSE(zero_r.has_value());
    EXPECT_EQ(zero_r.error(), RecoverError::InvalidSignature);

    const auto zero_s = recover_address(hash, r, zero, false);
    ASSERT_FALSE(zero_s.has_value());
    EXPECT_EQ(zero_s.error(), RecoverError::InvalidSignature);
}

TEST(RecoverAddress, RejectsRAtOrAboveOrder) {
    const Bytes32 hash{};
    const Bytes32 r = bytes32_from_hex(kCurveOrderHex);
    const Bytes32 s = bytes32_from_hex(
        "0000000000000000000000000000000000000000000000000000000000000001"
    );

    const auto result = recover_address(hash, r, s, false);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), RecoverError::InvalidSignature);
}

TEST(RecoverAddress, InvalidSignaturePointFailsRecovery) {
    const Bytes32 hash{};
    Bytes32 s{};
    s.back() = 1;

    // Roughly half of x coordinates have no curve point; scan small x values
    // until recovery reports a point it cannot recover.
    bool saw_failure = false;
    for (std::uint8_t x = 1; x < 32; ++x) {
        Bytes32 r{};
        r.back() = x;
        const auto result = recover_address(hash, r, s, false);
        if (!result.has_value()) {
            EXPECT_EQ(result.error(), RecoverError::RecoveryFailed);
            saw_failure = true;
            break;
        }
    }
    EXPECT_TRUE(saw_failure);
}
