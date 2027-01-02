/// @file be_test.cpp
/// @brief Unit tests for big-endian primitive conversion helpers.

#include <gtest/gtest.h>

#include <be.hpp>

#include <cstdint>
#include <span>

using namespace primitives;

namespace {

    /// @brief Return the maximum 256-bit unsigned value.
    U256 max_u256() {
        Bytes32 all_ff{};
        all_ff.fill(0xff);
        return from_be<U256>(std::span<const std::uint8_t>{all_ff});
    }

} // namespace

TEST(BeTest, ToBeU256FixedWidth) {
    Bytes32 expected{};
    expected[30] = 0x12;
    expected[31] = 0x34;

    EXPECT_EQ(to_be<U256>(U256{0x1234}), expected);
}

TEST(BeTest, FromBeU256ZeroExtends) {
    const Bytes32 bytes{0x12, 0x34};
    EXPECT_EQ(
        from_be<U256>(std::span<const std::uint8_t>{bytes.data(), 2}),
        U256{0x1234}
    );

    const std::span<const std::uint8_t> empty{};
    EXPECT_EQ(from_be<U256>(empty), U256{0});
}

TEST(BeTest, ToBeU64FixedWidth) {
    const auto bytes = to_be<U64>(U64{0x0102030405060708ULL});
    const std::array<std::uint8_t, 8> expected{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    };
    EXPECT_EQ(bytes, expected);
}

TEST(BeTest, FromBeU64ZeroExtends) {
    const std::array<std::uint8_t, 4> bytes{0x01, 0x02, 0x03, 0x04};
    EXPECT_EQ(
        from_be<U64>(std::span<const std::uint8_t>{bytes}),
        U64{0x01020304ULL}
    );
}

TEST(BeTest, ToMinimalBeStripsLeadingZeros) {
    EXPECT_TRUE(to_minimal_be(U256{0}).empty());

    const Bytes expected{0x12, 0x34};
    EXPECT_EQ(to_minimal_be(U256{0x1234}), expected);
}

TEST(BeTest, ToMinimalBeKeepsFullWidthForLargeValues) {
    const U256 value = max_u256();
    const Bytes encoded = to_minimal_be(value);
    ASSERT_EQ(encoded.size(), sizeof(U256));
    for (const std::uint8_t byte : encoded) {
        EXPECT_EQ(byte, 0xff);
    }
}

TEST(BeTest, ToAndFromBeRoundTrip) {
    const U256 value = U256{0x0102030405060708ULL} << 128;
    const Bytes32 bytes = to_be<U256>(value);
    EXPECT_EQ(from_be<U256>(std::span<const std::uint8_t>{bytes}), value);
}
