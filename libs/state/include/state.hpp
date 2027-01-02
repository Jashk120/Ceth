/*
 * @file state.hpp
 * @brief In-memory account, storage and code state with a journaled
 *        transaction overlay.
 *
 * StateDb holds committed state. State layers a transaction overlay over it:
 * reads fall through to StateDb, writes are journaled so snapshots can be
 * reverted, and commit() applies the overlay to StateDb. No trie or disk
 * persistence.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <unordered_map>
#include <variant>
#include <vector>

#include <primitives.hpp>

namespace state {

using primitives::Address;
using primitives::Bytes;
using primitives::Bytes32;
using primitives::U64;
using primitives::U256;

/// @brief Keccak-256 hash of empty bytecode.
/// @return 32-byte empty code hash.
Bytes32 empty_code_hash();

/// @brief Account record stored in state.
struct Account {
    U64 nonce = 0;                          ///< Transaction count.
    U256 balance = 0;                       ///< Balance in wei.
    Bytes32 code_hash = empty_code_hash();  ///< Hash of account bytecode.
};

/// @brief Hash functor for 20-byte addresses.
struct AddressHash {
    /// @brief Hash an address.
    /// @param address 20-byte address.
    /// @return Hash value.
    std::size_t operator()(const Address& address) const noexcept;
};

/// @brief Hash functor for 32-byte values.
struct Bytes32Hash {
    /// @brief Hash a 32-byte value.
    /// @param value 32-byte value.
    /// @return Hash value.
    std::size_t operator()(const Bytes32& value) const noexcept;
};

/// @brief Hash functor for 256-bit storage keys and values.
struct U256Hash {
    /// @brief Hash a 256-bit value.
    /// @param value 256-bit value.
    /// @return Hash value.
    std::size_t operator()(const U256& value) const noexcept;
};

/// @brief Error conditions reported by state mutations.
enum class StateError {
    InsufficientBalance, ///< Balance is too low for the subtraction.
    BalanceOverflow,     ///< Balance addition would exceed 256 bits.
    NonceOverflow,       ///< Nonce increment would exceed 64 bits.
};

/// @brief Committed in-memory state: accounts, storage and bytecode.
class StateDb {
public:
    /// @brief Read an account.
    /// @param address Account address.
    /// @return Account if present, otherwise nullopt.
    std::optional<Account> get_account(const Address& address) const;

    /// @brief Read a storage slot.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @return Stored value, or zero when absent.
    U256 get_storage(const Address& address, const U256& key) const;

    /// @brief Check whether a storage slot is present.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @return True when the slot exists in committed state.
    bool has_storage(const Address& address, const U256& key) const;

    /// @brief Read bytecode by hash.
    /// @param hash Keccak-256 bytecode hash.
    /// @return Bytecode if stored, otherwise nullopt.
    std::optional<Bytes> get_code(const Bytes32& hash) const;

    /// @brief Insert or overwrite a committed account.
    /// @param address Account address.
    /// @param account Account record.
    void seed_account(const Address& address, const Account& account);

    /// @brief Insert or overwrite a committed storage slot.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @param value Storage slot value.
    void seed_storage(const Address& address, const U256& key, const U256& value);

    /// @brief Insert or overwrite committed bytecode.
    /// @param hash Keccak-256 bytecode hash.
    /// @param code Bytecode bytes.
    void seed_code(const Bytes32& hash, const Bytes& code);

private:
    friend class State;

    void put_account(const Address& address, const Account& account);
    void erase_account(const Address& address);
    void put_storage(const Address& address, const U256& key, const U256& value);
    void erase_storage(const Address& address);
    void put_code(const Bytes32& hash, const Bytes& code);

    std::unordered_map<Address, Account, AddressHash> accounts_;
    std::unordered_map<
        Address,
        std::unordered_map<U256, U256, U256Hash>,
        AddressHash
    > storage_;
    std::unordered_map<Bytes32, Bytes, Bytes32Hash> code_;
};

/// @brief Opaque journal position returned by State::snapshot().
struct Snapshot {
    std::size_t journal_len = 0; ///< Journal length at snapshot time.
};

/// @brief Transaction overlay over StateDb with journaled mutations.
class State {
public:
    /// @brief Bind an overlay to a committed state database.
    /// @param db Backing committed state.
    explicit State(StateDb& db);

    /// @brief Read an account through the overlay.
    /// @param address Account address.
    /// @return Account if present, otherwise nullopt.
    std::optional<Account> get_account(const Address& address) const;

    /// @brief Check whether an account exists (including empty accounts).
    /// @param address Account address.
    /// @return True if the account is present.
    bool exists(const Address& address) const;

    /// @brief Check whether an account is EIP-161 empty (or absent).
    /// @param address Account address.
    /// @return True when nonce, balance and code are all empty.
    bool is_empty(const Address& address) const;

    /// @brief Read account balance.
    /// @param address Account address.
    /// @return Balance, or zero when the account is absent.
    U256 get_balance(const Address& address) const;

    /// @brief Read account nonce.
    /// @param address Account address.
    /// @return Nonce, or zero when the account is absent.
    U64 get_nonce(const Address& address) const;

    /// @brief Read account code hash.
    /// @param address Account address.
    /// @return Code hash, or the empty code hash when absent.
    Bytes32 get_code_hash(const Address& address) const;

    /// @brief Read account bytecode.
    /// @param address Account address.
    /// @return Bytecode bytes, or empty when there is no code.
    Bytes get_code(const Address& address) const;

    /// @brief Read a storage slot through the overlay.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @return Current value, or zero when absent/cleared.
    U256 get_storage(const Address& address, const U256& key) const;

    /// @brief Read a storage slot's value at the start of the transaction.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @return Original value, or zero when cleared/created this transaction.
    U256 get_original_storage(const Address& address, const U256& key) const;

    /// @brief Read transient storage.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @return Transient value, or zero when absent.
    U256 get_transient(const Address& address, const U256& key) const;

    /// @brief Add to an account balance, materializing an absent account.
    /// @param address Account address.
    /// @param amount Non-zero amount to add.
    /// @return Nothing on success, or BalanceOverflow.
    std::expected<void, StateError> add_balance(
        const Address& address,
        const U256& amount
    );

    /// @brief Subtract from an account balance.
    /// @param address Account address.
    /// @param amount Amount to subtract.
    /// @return Nothing on success, or InsufficientBalance.
    std::expected<void, StateError> subtract_balance(
        const Address& address,
        const U256& amount
    );

    /// @brief Increment an account nonce.
    /// @param address Account address.
    /// @return Nothing on success, or NonceOverflow.
    std::expected<void, StateError> increment_nonce(const Address& address);

    /// @brief Set an account nonce.
    /// @param address Account address.
    /// @param nonce New nonce value.
    void set_nonce(const Address& address, U64 nonce);

    /// @brief Set account bytecode and update its code hash.
    /// @param address Account address.
    /// @param code Bytecode bytes (empty bytes clear the code).
    void set_code(const Address& address, Bytes code);

    /// @brief Write a storage slot; same-value writes are no-ops.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @param value New slot value.
    void set_storage(const Address& address, const U256& key, const U256& value);

    /// @brief Clear all storage of an account in the overlay.
    /// @param address Account address.
    void clear_storage(const Address& address);

    /// @brief Delete an account and clear its storage.
    /// @param address Account address.
    void delete_account(const Address& address);

    /// @brief Write transient storage.
    /// @param address Account address.
    /// @param key Storage slot key.
    /// @param value New transient value.
    void set_transient(const Address& address, const U256& key, const U256& value);

    /// @brief Capture the current journal position.
    /// @return Opaque snapshot for revert().
    Snapshot snapshot() const;

    /// @brief Undo all mutations recorded after a snapshot.
    /// @param snapshot Snapshot previously returned by snapshot().
    void revert(Snapshot snapshot);

    /// @brief Apply the overlay to StateDb and clear overlay state.
    void commit();

    /// @brief Discard the overlay without applying it to StateDb.
    void reset();

private:
    /// @brief One storage slot in the overlay.
    struct StorageSlot {
        U256 original = 0; ///< Value at the start of the transaction.
        U256 present = 0;  ///< Current value.
    };

    /// @brief Overlay entry for one account.
    struct AccountOverlay {
        std::optional<Account> original; ///< Account at overlay creation.
        std::optional<Account> present;  ///< Current account, nullopt if absent.
        bool storage_cleared = false;    ///< True when backing storage is hidden.
        std::unordered_map<U256, StorageSlot, U256Hash> storage; ///< Written slots.
    };

    /// @brief Journal record for an account field change.
    struct AccountChange {
        Address address;                 ///< Changed account.
        std::optional<Account> previous; ///< Overlay present value before change.
    };

    /// @brief Journal record for a storage slot write.
    struct StorageChange {
        Address address;                          ///< Changed account.
        U256 key;                                 ///< Storage slot key.
        std::optional<StorageSlot> previous;      ///< Overlay slot, nullopt if absent.
    };

    /// @brief Journal record for clearing an account's storage.
    struct StorageClearedChange {
        Address address;                 ///< Changed account.
        bool previous_cleared = false;   ///< Cleared flag before the clear.
        std::unordered_map<U256, StorageSlot, U256Hash> previous_slots; ///< Moved slots.
    };

    /// @brief Journal record for a transient storage write.
    struct TransientChange {
        Address address; ///< Changed account.
        U256 key;        ///< Transient key.
        U256 previous;   ///< Previous transient value.
    };

    /// @brief One reversible mutation.
    using JournalEntry = std::variant<
        AccountChange,
        StorageChange,
        StorageClearedChange,
        TransientChange>;

    AccountOverlay& ensure_overlay(const Address& address);
    AccountOverlay* find_overlay(const Address& address);
    const AccountOverlay* find_overlay(const Address& address) const;
    void materialize_account(AccountOverlay& overlay);

    StateDb& db_;
    std::unordered_map<Address, AccountOverlay, AddressHash> accounts_;
    std::unordered_map<
        Address,
        std::unordered_map<U256, U256, U256Hash>,
        AddressHash
    > transient_;
    std::unordered_map<Bytes32, Bytes, Bytes32Hash> pending_code_;
    std::vector<JournalEntry> journal_;
};

} // namespace state
