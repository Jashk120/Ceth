/*
 * @file tx.cpp
 * @brief Ethereum transaction (EIP-2718 envelope) RLP codec implementation.
 */

#include <rlp.hpp>
#include <tx.hpp>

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

    } // anonymous namespace

    /*
     * @brief Encode a signed transaction into its EIP-2718 envelope bytes.
     * @param tx Signed transaction to encode.
     * @return Legacy transactions are a bare RLP list; typed transactions
     *         are a type byte followed by the RLP payload list.
     */
    Bytes encode_transaction(const TransactionSigned& tx) {
        // Main transaction encoder
    }

} // namespace tx