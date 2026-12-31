/*
 * @file crypto.cpp
 * @brief Keccak-256 and secp256k1 address recovery implementation.
 */

#include <crypto.hpp>

#include <ethash/keccak.hpp>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <cstring>
#include <span>

namespace crypto {

    using primitives::U256;

    namespace {

        /// @brief secp256k1 group order n.
        constexpr Bytes32 kCurveOrder = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
            0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
            0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        };

        /// @brief Low-s bound n / 2.
        constexpr Bytes32 kHalfCurveOrder = {
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
            0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
        };

        /// @brief Owns a verify-only secp256k1 context for the process lifetime.
        struct Context {
            secp256k1_context* ptr;

            Context()
                : ptr(secp256k1_context_create(SECP256K1_CONTEXT_VERIFY)) {}

            ~Context() {
                if (ptr != nullptr) {
                    secp256k1_context_destroy(ptr);
                }
            }

            Context(const Context&) = delete;
            Context& operator=(const Context&) = delete;
        };

        U256 load_u256(const Bytes32& bytes) {
            return intx::be::load<U256>(std::span<const std::uint8_t>{bytes});
        }

    } // anonymous namespace

    Bytes32 keccak256(std::span<const std::uint8_t> data) {
        const ethash::hash256 digest = ethash::keccak256(
            data.data(),
            data.size()
        );

        Bytes32 out{};
        std::memcpy(out.data(), digest.bytes, out.size());
        return out;
    }

    std::expected<Address, RecoverError> recover_address(
        const Bytes32& message_hash,
        const Bytes32& r,
        const Bytes32& s,
        bool y_parity
    ) {
        const U256 order = load_u256(kCurveOrder);
        const U256 half_order = load_u256(kHalfCurveOrder);
        const U256 r_value = load_u256(r);
        const U256 s_value = load_u256(s);

        // EIP-2 low-s and scalar range checks. libsecp256k1 accepts
        // high-s signatures as ordinary ECDSA, so these checks are the only
        // enforcement of signature non-malleability.
        if (r_value == 0 || r_value >= order) {
            return std::unexpected(RecoverError::InvalidSignature);
        }
        if (s_value == 0) {
            return std::unexpected(RecoverError::InvalidSignature);
        }
        if (s_value > half_order) {
            return std::unexpected(RecoverError::HighS);
        }

        static const Context context;
        if (context.ptr == nullptr) {
            return std::unexpected(RecoverError::RecoveryFailed);
        }

        unsigned char compact[64]{};
        std::memcpy(compact, r.data(), 32);
        std::memcpy(compact + 32, s.data(), 32);

        secp256k1_ecdsa_recoverable_signature signature{};
        if (secp256k1_ecdsa_recoverable_signature_parse_compact(
                context.ptr,
                &signature,
                compact,
                y_parity ? 1 : 0
            ) != 1) {
            return std::unexpected(RecoverError::RecoveryFailed);
        }

        secp256k1_pubkey pubkey{};
        if (secp256k1_ecdsa_recover(
                context.ptr,
                &pubkey,
                &signature,
                message_hash.data()
            ) != 1) {
            return std::unexpected(RecoverError::RecoveryFailed);
        }

        // Uncompressed serialization is 65 bytes: 0x04 || x(32) || y(32).
        unsigned char serialized[65]{};
        std::size_t serialized_len = sizeof(serialized);
        if (secp256k1_ec_pubkey_serialize(
                context.ptr,
                serialized,
                &serialized_len,
                &pubkey,
                SECP256K1_EC_UNCOMPRESSED
            ) != 1
            || serialized_len != sizeof(serialized)
            || serialized[0] != 0x04) {
            return std::unexpected(RecoverError::RecoveryFailed);
        }

        // Address = last 20 bytes of keccak256(pubkey without 0x04 prefix).
        const Bytes32 pubkey_hash = keccak256(
            std::span<const std::uint8_t>{serialized + 1, 64}
        );

        Address address{};
        std::memcpy(address.data(), pubkey_hash.data() + 12, address.size());
        return address;
    }

} // namespace crypto
