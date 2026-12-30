/*
 * @file tx.cpp
 * @brief Ethereum transaction (EIP-2718 envelope) RLP codec implementation.
 */

#include <rlp.hpp>
#include <tx.hpp>

#include <cstddef>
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
            const auto& t = signed_tx.tx;
            const auto& sig = signed_tx.signature;

            std::vector<rlp::Item> fields;

            fields.push_back(rlp::Item{minimal_be(U256{t.chain_id})});
            fields.push_back(rlp::Item{minimal_be(U256{t.nonce})});
            fields.push_back(rlp::Item{minimal_be(t.gas_price)});
            fields.push_back(rlp::Item{minimal_be(U256{t.gas_limit})});
            fields.push_back(encode_to(t.to));
            fields.push_back(rlp::Item{minimal_be(t.value)});
            fields.push_back(rlp::Item{t.input});
            fields.push_back(encode_access_list(t.access_list));
            fields.push_back(rlp::Item{minimal_be(U256{sig.y_parity ? 1 : 0})});
            fields.push_back(rlp::Item{minimal_be(sig.r)});
            fields.push_back(rlp::Item{minimal_be(sig.s)});

            return rlp::Item{std::move(fields)};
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
