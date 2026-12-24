// RLP tests. The encode test is DISABLED_ until ceth::rlp::encode_string
// is implemented (see src/types/rlp.cpp).
#include <cstdint>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "types/rlp.hpp"

namespace {

std::vector<std::uint8_t> bytes_of(std::string_view s) {
  std::vector<std::uint8_t> out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(static_cast<std::uint8_t>(c));
  }
  return out;
}

// RLP("dog") = 0x83 'd' 'o' 'g'  (0x80 + 3 = 0x83 prefix for a 3-byte string).
TEST(RlpTest, DISABLED_EncodeDog) {
  const auto input = bytes_of("dog");
  const auto encoded = ceth::rlp::encode_string(input);
  ASSERT_TRUE(encoded.has_value());
  const std::vector<std::uint8_t> expected = {0x83, 'd', 'o', 'g'};
  EXPECT_EQ(*encoded, expected);
}

} // namespace
