/*
 * @file tx.cpp
 * @brief Ethereum transaction (EIP-2718 envelope) RLP codec implementation.
 */

#include <crypto.hpp>
#include <rlp.hpp>
#include <tx.hpp>

#include <algorithm>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <utility>

namespace tx {

    namespace {

        /*
         * @brief Encode an access list as an RLP list of entries.
         *
         * Each entry is encoded as `[address, storage_keys]`, where
         * `address` is a 20-byte string and `storage_keys` is a list of
         * 32-byte strings.
         *
         * @param access_list Access list to encode.
         * @return RLP item representing the access list.
         */
        rlp::Item encode_access_list(const AccessList& access_list) {
            std::vector<rlp::Item> entries;

            for (const auto& entry : access_list) {

                // Convert the fixed-size address into an RLP byte string.
                rlp::Bytes address_bytes(
                    entry.address.begin(),
                    entry.address.end()
                );

                // Convert each fixed-size storage key into an RLP byte string.
                std::vector<rlp::Item> storage_keys;

                for (const auto& key : entry.storage_keys) {
                    rlp::Bytes key_bytes(key.begin(), key.end());
                    storage_keys.push_back(
                        rlp::Item{std::move(key_bytes)}
                    );
                }

                // Wire order is `[address, storage_keys]`.
                std::vector<rlp::Item> entry_list;

                entry_list.push_back(
                    rlp::Item{std::move(address_bytes)}
                );

                entry_list.push_back(
                    rlp::Item{std::move(storage_keys)}
                );

                entries.push_back(
                    rlp::Item{std::move(entry_list)}
                );
            }

            return rlp::Item{std::move(entries)};
        }

        /*
         * @brief Convert an integer to its minimal big-endian bytes.
         *
         * RLP encodes integers with no leading zero bytes, and encodes
         * zero as the empty byte string.
         *
         * @param value Integer to convert.
         * @return Minimal big-endian bytes (empty for zero).
         */
        rlp::Bytes minimal_be(U256 value) {
            std::uint8_t big_endian[32];

            intx::be::store(big_endian, value); // writing the binary representation of value into the big_endian array.

            // Drop leading zero bytes; zero becomes the empty string.
            std::size_t start = 0;

            while (start < sizeof(big_endian) && big_endian[start] == 0) {
                ++start;
            }

            return rlp::Bytes(
                big_endian + start, //skip the 0 bytes
                big_endian + sizeof(big_endian) //till the last byte of big_endian.
            );
        }

        /*
         * @brief Encode a recipient field (`TxKind`).
         *
         * Contract creation (nullopt address) encodes as the empty byte
         * string; a call encodes as the 20-byte address.
         *
         * @param to Recipient to encode.
         * @return RLP item for the `to` field.
         */
        rlp::Item encode_to(const TxKind& to) {
            if (to.is_create()) {
                return rlp::Item{rlp::Bytes{}};
            }

            const auto& address = *to.address;

            return rlp::Item{rlp::Bytes(address.begin(), address.end())};
        }

        /*
         * @brief Build the eight unsigned EIP-2930 fields.
         *
         * Wire order is `[chain_id, nonce, gas_price, gas_limit, to, value,
         * input, access_list]` (EIP-2930).
         *
         * @param t Unsigned EIP-2930 payload.
         * @return RLP items for the unsigned payload.
         */
        std::vector<rlp::Item> eip2930_unsigned_fields(const TxEip2930& t) {
            std::vector<rlp::Item> fields;
            fields.reserve(8);

            fields.push_back(rlp::Item{minimal_be(U256{t.chain_id})});
            fields.push_back(rlp::Item{minimal_be(U256{t.nonce})});
            fields.push_back(rlp::Item{minimal_be(t.gas_price)});
            fields.push_back(rlp::Item{minimal_be(U256{t.gas_limit})});
            fields.push_back(encode_to(t.to));
            fields.push_back(rlp::Item{minimal_be(t.value)});
            fields.push_back(rlp::Item{t.input});
            fields.push_back(encode_access_list(t.access_list));

            return fields;
        }

        /*
         * @brief Encode a signed EIP-2930 payload list.
         *
         * Wire order is `[chain_id, nonce, gas_price, gas_limit, to, value,
         * input, access_list, y_parity, r, s]` (EIP-2930). The 0x01 type
         * byte is added by the envelope layer, not here.
         *
         * @param signed_tx Signed EIP-2930 transaction.
         * @return RLP list item for the signed payload.
         */
        rlp::Item encode_eip2930(const Signed<TxEip2930>& signed_tx) {
            const auto& sig = signed_tx.signature;

            std::vector<rlp::Item> fields = eip2930_unsigned_fields(signed_tx.tx);
            fields.push_back(rlp::Item{minimal_be(U256{sig.y_parity ? 1 : 0})});
            fields.push_back(rlp::Item{minimal_be(sig.r)});
            fields.push_back(rlp::Item{minimal_be(sig.s)});

            return rlp::Item{std::move(fields)};
        }

        /*
         * @brief Decode a minimal big-endian integer field into U64.
         *
         * Rejects non-string items (InvalidField), leading zero bytes
         * (InvalidField), and payloads wider than 8 bytes (Overflow).
         *
         * @param item RLP item for the field.
         * @return Decoded value or a DecodeError.
         */
        std::expected<U64, DecodeError> decode_u64_field(const rlp::Item& item) {
            const auto* bytes = std::get_if<rlp::Bytes>(&item.value);
            if (bytes == nullptr) {
                return std::unexpected(DecodeError::InvalidField);
            }
            if (bytes->size() > sizeof(U64)) {
                return std::unexpected(DecodeError::Overflow);
            }
            if (!bytes->empty() && bytes->front() == 0) {
                return std::unexpected(DecodeError::InvalidField);
            }

            U64 value = 0;
            for (const std::uint8_t byte : *bytes) {
                value = (value << 8) | static_cast<U64>(byte);
            }
            return value;
        }

        /*
         * @brief Decode a minimal big-endian integer field into U256.
         *
         * Rejects non-string items (InvalidField), leading zero bytes
         * (InvalidField), and payloads wider than 32 bytes (Overflow).
         *
         * @param item RLP item for the field.
         * @return Decoded value or a DecodeError.
         */
        std::expected<U256, DecodeError> decode_u256_field(const rlp::Item& item) {
            const auto* bytes = std::get_if<rlp::Bytes>(&item.value);
            if (bytes == nullptr) {
                return std::unexpected(DecodeError::InvalidField);
            }
            if (bytes->size() > sizeof(U256)) {
                return std::unexpected(DecodeError::Overflow);
            }
            if (!bytes->empty() && bytes->front() == 0) {
                return std::unexpected(DecodeError::InvalidField);
            }
            if (bytes->empty()) {
                return U256{0};
            }

            return intx::be::load<U256>(
                std::span<const std::uint8_t>{bytes->data(), bytes->size()}
            );
        }

        /*
         * @brief Decode the `to` recipient field.
         *
         * Empty string means contract creation; exactly 20 bytes means a call.
         *
         * @param item RLP item for the `to` field.
         * @return Recipient or a DecodeError.
         */
        std::expected<TxKind, DecodeError> decode_to_field(const rlp::Item& item) {
            const auto* bytes = std::get_if<rlp::Bytes>(&item.value);
            if (bytes == nullptr) {
                return std::unexpected(DecodeError::InvalidField);
            }
            if (bytes->empty()) {
                return TxKind::create();
            }
            if (bytes->size() != sizeof(Address)) {
                return std::unexpected(DecodeError::InvalidField);
            }

            Address address{};
            std::copy(bytes->begin(), bytes->end(), address.begin());
            return TxKind::call(address);
        }

        /*
         * @brief Decode an access list: list of `[address, [keys...]]`.
         *
         * Preserves duplicate entries, duplicate keys, and order.
         *
         * @param item RLP item for the access list.
         * @return Decoded access list or a DecodeError.
         */
        std::expected<AccessList, DecodeError> decode_access_list(const rlp::Item& item) {
            const auto* entries = std::get_if<std::vector<rlp::Item>>(&item.value);
            if (entries == nullptr) {
                return std::unexpected(DecodeError::InvalidField);
            }

            AccessList out;
            for (const auto& entry_item : *entries) {
                const auto* pair = std::get_if<std::vector<rlp::Item>>(&entry_item.value);
                if (pair == nullptr || pair->size() != 2) {
                    return std::unexpected(DecodeError::InvalidField);
                }

                const auto* address_bytes = std::get_if<rlp::Bytes>(&(*pair)[0].value);
                if (address_bytes == nullptr || address_bytes->size() != sizeof(Address)) {
                    return std::unexpected(DecodeError::InvalidField);
                }
                const auto* key_items = std::get_if<std::vector<rlp::Item>>(&(*pair)[1].value);
                if (key_items == nullptr) {
                    return std::unexpected(DecodeError::InvalidField);
                }

                AccessListEntry entry{};
                std::copy(address_bytes->begin(), address_bytes->end(), entry.address.begin());

                for (const auto& key_item : *key_items) {
                    const auto* key_bytes = std::get_if<rlp::Bytes>(&key_item.value);
                    if (key_bytes == nullptr || key_bytes->size() != sizeof(Bytes32)) {
                        return std::unexpected(DecodeError::InvalidField);
                    }
                    Bytes32 key{};
                    std::copy(key_bytes->begin(), key_bytes->end(), key.begin());
                    entry.storage_keys.push_back(key);
                }

                out.push_back(std::move(entry));
            }

            return out;
        }

        /*
         * @brief Decode the EIP-2930 `y_parity` field (canonical 0 or 1).
         *
         * After RLP decoding, false is the empty payload and true is the
         * single byte 0x01; every other payload is rejected.
         *
         * @param item RLP item for `y_parity`.
         * @return Parity flag or a DecodeError.
         */
        std::expected<bool, DecodeError> decode_y_parity_field(const rlp::Item& item) {
            const auto* bytes = std::get_if<rlp::Bytes>(&item.value);
            if (bytes == nullptr) {
                return std::unexpected(DecodeError::InvalidField);
            }
            if (bytes->empty()) {
                return false;
            }
            if (bytes->size() == 1 && (*bytes)[0] == 0x01) {
                return true;
            }
            return std::unexpected(DecodeError::InvalidField);
        }

        /*
         * @brief Decode the RLP payload of a typed EIP-2930 transaction.
         *
         * @param payload Bytes after the 0x01 type byte.
         * @return Decoded signed transaction or a DecodeError.
         */
        std::expected<Signed<TxEip2930>, DecodeError> decode_eip2930_payload(
            std::span<const std::uint8_t> payload
        ) {
            const auto decoded = rlp::decode(payload);
            if (!decoded.has_value()) {
                return std::unexpected(DecodeError::MalformedRlp);
            }
            const auto* fields = std::get_if<std::vector<rlp::Item>>(&decoded->value);
            if (fields == nullptr) {
                return std::unexpected(DecodeError::MalformedRlp);
            }
            if (fields->size() != 11) {
                return std::unexpected(DecodeError::WrongFieldCount);
            }

            const auto chain_id = decode_u64_field((*fields)[0]);
            if (!chain_id) return std::unexpected(chain_id.error());
            const auto nonce = decode_u64_field((*fields)[1]);
            if (!nonce) return std::unexpected(nonce.error());
            const auto gas_price = decode_u256_field((*fields)[2]);
            if (!gas_price) return std::unexpected(gas_price.error());
            const auto gas_limit = decode_u64_field((*fields)[3]);
            if (!gas_limit) return std::unexpected(gas_limit.error());
            const auto to = decode_to_field((*fields)[4]);
            if (!to) return std::unexpected(to.error());
            const auto value = decode_u256_field((*fields)[5]);
            if (!value) return std::unexpected(value.error());

            const auto* input = std::get_if<rlp::Bytes>(&(*fields)[6].value);
            if (input == nullptr) {
                return std::unexpected(DecodeError::InvalidField);
            }
            const auto access_list = decode_access_list((*fields)[7]);
            if (!access_list) return std::unexpected(access_list.error());
            const auto y_parity = decode_y_parity_field((*fields)[8]);
            if (!y_parity) return std::unexpected(y_parity.error());
            const auto r = decode_u256_field((*fields)[9]);
            if (!r) return std::unexpected(r.error());
            const auto s = decode_u256_field((*fields)[10]);
            if (!s) return std::unexpected(s.error());

            Signed<TxEip2930> signed_tx{};
            signed_tx.tx.chain_id = *chain_id;
            signed_tx.tx.nonce = *nonce;
            signed_tx.tx.gas_price = *gas_price;
            signed_tx.tx.gas_limit = *gas_limit;
            signed_tx.tx.to = *to;
            signed_tx.tx.value = *value;
            signed_tx.tx.input = *input;
            signed_tx.tx.access_list = *access_list;
            signed_tx.signature.y_parity = *y_parity;
            signed_tx.signature.r = *r;
            signed_tx.signature.s = *s;
            return signed_tx;
        }

        /*
         * @brief Combine per-type lambdas into one visitor for std::visit.
         */
        template <class... Fs>
        struct overloaded : Fs... {
            using Fs::operator()...;
        };

        template <class... Fs>
        overloaded(Fs...) -> overloaded<Fs...>;

    } // anonymous namespace

    /*
     * @brief Decode a raw transaction envelope.
     *
     * @param raw EIP-2718 envelope bytes.
     * @return Decoded signed transaction or a DecodeError.
     */
    std::expected<TransactionSigned, DecodeError> decode_transaction(
        std::span<const std::uint8_t> raw
    ) {
        if (raw.empty()) {
            return std::unexpected(DecodeError::Empty);
        }

        const std::uint8_t first = raw[0];

        // Legacy transactions are bare RLP lists (prefix 0xc0..0xfe).
        if (first >= 0xc0 && first <= 0xfe) {
            throw std::logic_error("legacy transaction decoding not implemented yet");
        }
        // RLP string prefixes cannot start a transaction envelope.
        if (first >= 0x80 && first <= 0xbf) {
            return std::unexpected(DecodeError::MalformedRlp);
        }
        // Known transaction types whose decoder is not written yet throw,
        // matching the encoder stubs instead of mislabelling the input.
        if (first == static_cast<std::uint8_t>(TxType::Eip1559)) {
            throw std::logic_error("EIP-1559 transaction decoding not implemented yet");
        }
        if (first == static_cast<std::uint8_t>(TxType::Eip4844)) {
            throw std::logic_error("EIP-4844 transaction decoding not implemented yet");
        }
        if (first == static_cast<std::uint8_t>(TxType::Eip7702)) {
            throw std::logic_error("EIP-7702 transaction decoding not implemented yet");
        }
        // 0x00 is not a valid typed envelope; 0xff is reserved.
        if (first != static_cast<std::uint8_t>(TxType::Eip2930)) {
            return std::unexpected(DecodeError::UnsupportedType);
        }

        auto payload = decode_eip2930_payload(raw.subspan(1));
        if (!payload) {
            return std::unexpected(payload.error());
        }
        return TransactionSigned{std::move(*payload)};
    }

    /*
     * @brief Compute the EIP-2930 signing hash.
     *
     * @param tx Unsigned EIP-2930 payload.
     * @return keccak256(0x01 || rlp(unsigned fields)).
     */
    Bytes32 signing_hash(const TxEip2930& tx) {
        const Bytes body = rlp::encode(
            rlp::Item{eip2930_unsigned_fields(tx)}
        );

        Bytes preimage;
        preimage.reserve(body.size() + 1);
        preimage.push_back(static_cast<std::uint8_t>(TxType::Eip2930));
        preimage.insert(preimage.end(), body.begin(), body.end());

        return crypto::keccak256(preimage);
    }

    /*
     * @brief Recover the sender address of a signed EIP-2930 transaction.
     *
     * @param signed_tx Signed EIP-2930 transaction.
     * @return Sender address or a SignatureError.
     */
    std::expected<Address, SignatureError> recover_sender(
        const Signed<TxEip2930>& signed_tx
    ) {
        Bytes32 r_bytes{};
        Bytes32 s_bytes{};
        intx::be::store(
            std::span<std::uint8_t, 32>{r_bytes},
            signed_tx.signature.r
        );
        intx::be::store(
            std::span<std::uint8_t, 32>{s_bytes},
            signed_tx.signature.s
        );

        const Bytes32 hash = signing_hash(signed_tx.tx);
        const auto recovered = crypto::recover_address(
            hash,
            r_bytes,
            s_bytes,
            signed_tx.signature.y_parity
        );
        if (!recovered) {
            switch (recovered.error()) {
            case crypto::RecoverError::InvalidSignature:
                return std::unexpected(SignatureError::InvalidSignature);
            case crypto::RecoverError::HighS:
                return std::unexpected(SignatureError::HighS);
            case crypto::RecoverError::RecoveryFailed:
                return std::unexpected(SignatureError::RecoveryFailed);
            }
        }
        return *recovered;
    }

    /*
     * @brief Encode a signed transaction into its EIP-2718 envelope bytes.
     * @param tx Signed transaction to encode.
     * @return Legacy transactions are a bare RLP list; typed transactions
     *         are a type byte followed by the RLP payload list.
     */
    Bytes encode_transaction(const TransactionSigned& tx) {
        // Dispatch on the envelope variant; each transaction type gets its
        // own arm so encoders can be filled in one type at a time.
        return std::visit(
            overloaded{
                [](const Signed<TxLegacy>&) -> Bytes {
                    throw std::logic_error("legacy transaction encoding not implemented yet");
                },
                [](const Signed<TxEip2930>& signed_tx) -> Bytes {
                    // RLP-encode the signed payload list:
                    // [chain_id, nonce, gas_price, gas_limit, to, value, input,
                    //  access_list, y_parity, r, s].
                    const Bytes payload = rlp::encode(encode_eip2930(signed_tx));

                    // EIP-2718 envelope: the raw type byte (0x01) comes before
                    // the RLP list and is not part of the RLP encoding itself.
                    Bytes out;

                    // Size the buffer up front so the type byte is written
                    // first and the payload appended without shifting bytes.
                    out.reserve(payload.size() + 1);
                    out.push_back(static_cast<std::uint8_t>(TxType::Eip2930));
                    out.insert(out.end(), payload.begin(), payload.end());

                    return out;
                },
                [](const Signed<TxEip1559>&) -> Bytes {
                    throw std::logic_error("EIP-1559 transaction encoding not implemented yet");
                },
                [](const Signed<TxEip4844>&) -> Bytes {
                    throw std::logic_error("EIP-4844 transaction encoding not implemented yet");
                },
                [](const Signed<TxEip7702>&) -> Bytes {
                    throw std::logic_error("EIP-7702 transaction encoding not implemented yet");
                },
            },
            tx
        );
    }

} // namespace tx
