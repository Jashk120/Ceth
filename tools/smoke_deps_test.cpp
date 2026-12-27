/// @file smoke_deps_test.cpp
/// @brief One smoke test per dependency, proving each links and its basic API works.
///
/// Add client logic elsewhere; keep this file as the "did the toolchain
/// break?" canary.

#include <array>
#include <cstdint>
#include <cstring>

#include <gtest/gtest.h>

#include <intx/intx.hpp>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

// chfast/ethash Keccak-256. Note: legacy Keccak (pre-NIST padding),
// i.e. Ethereum's hash — not FIPS SHA3-256.
#include <ethash/keccak.hpp>

namespace {

// GoogleTest itself: the harness links and runs.
TEST(Smoke, GTest) { EXPECT_EQ(1 + 1, 2); }

// intx: 256-bit arithmetic.
TEST(Smoke, Intx) {
  using namespace intx; // NOLINT(google-build-using-namespace,cert-dcl03-c)
  const auto a = uint256(1) << 128;
  const auto b = uint256(1) << 128;
  EXPECT_EQ(a * b, uint256(0)); // wraps mod 2^256
  EXPECT_EQ(to_string(uint256(42)), "42");
}

// libsecp256k1: create a context, generate a keypair, sign + verify + recover.
TEST(Smoke, Secp256k1) {
  secp256k1_context* ctx =
      secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
  ASSERT_NE(ctx, nullptr);

  // Secret key: 32 bytes, value 1 (valid: 1 < curve order).
  unsigned char seckey[32]{};
  seckey[31] = 1;
  secp256k1_pubkey pubkey{};
  ASSERT_EQ(secp256k1_ec_pubkey_create(ctx, &pubkey, seckey), 1);

  // Sign an arbitrary 32-byte message hash and recover the signer.
  unsigned char msg_hash[32]{};
  for (std::size_t i = 0; i < 32; ++i) {
    msg_hash[i] = static_cast<unsigned char>(i + 1U);
  }
  secp256k1_ecdsa_recoverable_signature sig{};
  ASSERT_EQ(secp256k1_ecdsa_sign_recoverable(ctx, &sig, msg_hash, seckey, nullptr, nullptr), 1);

  // Convert to a plain signature and verify against the pubkey.
  secp256k1_ecdsa_signature plain_sig{};
  ASSERT_EQ(secp256k1_ecdsa_recoverable_signature_convert(ctx, &plain_sig, &sig), 1);
  ASSERT_EQ(secp256k1_ecdsa_verify(ctx, &plain_sig, msg_hash, &pubkey), 1);

  secp256k1_pubkey recovered{};
  ASSERT_EQ(secp256k1_ecdsa_recover(ctx, &recovered, &sig, msg_hash), 1);
  EXPECT_EQ(std::memcmp(recovered.data, pubkey.data, sizeof(pubkey.data)), 0);

  secp256k1_context_destroy(ctx);
}

// chfast/ethash Keccak-256: empty input known-answer test.
// Keccak-256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
TEST(Smoke, EthashKeccak) {
  const auto digest = ethash::keccak256(nullptr, 0);

  std::array<std::uint8_t, 32> out{};
  std::memcpy(out.data(), digest.bytes, out.size());
  // Must start with c5 d2 46 01.
  EXPECT_EQ(out[0], 0xc5);
  EXPECT_EQ(out[1], 0xd2);
  EXPECT_EQ(out[2], 0x46);
  EXPECT_EQ(out[3], 0x01);

  const std::array<std::uint8_t, 32> expected = {
      0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
      0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
  };
  EXPECT_EQ(out, expected);
}

} // namespace
