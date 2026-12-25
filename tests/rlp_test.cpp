// RLP tests for rlp::encode (see src/types/rlp.cpp).
#include <cstdint>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "types/rlp.hpp"

namespace {

// RLP("dog") = 0x83 'd' 'o' 'g'  (0x80 + 3 = 0x83 prefix for a 3-byte string).
TEST(RlpTest, EncodeDog) {
  const rlp::Item input{rlp::Bytes{'d', 'o', 'g'}};
  const auto encoded = rlp::encode(input);
  const std::vector<std::uint8_t> expected = {0x83, 'd', 'o', 'g'};
  EXPECT_EQ(encoded, expected);
}

} // namespace
