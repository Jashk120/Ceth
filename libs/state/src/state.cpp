/*
 * @file state.cpp
 * @brief In-memory state overlay, journal and revert implementation.
 */

#include <state.hpp>

#include <crypto.hpp>

#include <cstddef>
#include <limits>
#include <span>
#include <type_traits>
#include <utility>

namespace state {

    namespace {

        /// @brief FNV-1a offset basis for 64-bit hashing.
        constexpr std::size_t kFnvOffset = std::size_t{14695981039346656037ULL};

        /// @brief FNV-1a prime for 64-bit hashing.
        constexpr std::size_t kFnvPrime = std::size_t{1099511628211ULL};

        /// @brief Hash a raw byte range with FNV-1a.
        /// @param data Pointer to bytes.
        /// @param size Number of bytes.
        /// @return Hash value.
        std::size_t hash_bytes(const std::uint8_t* data, std::size_t size) noexcept {
            std::size_t hash = kFnvOffset;
            for (std::size_t i = 0; i < size; ++i) {
                hash ^= static_cast<std::size_t>(data[i]);
                hash *= kFnvPrime;
            }
            return hash;
        }

    } // namespace

    Bytes32 empty_code_hash() {
        static const Bytes32 hash = crypto::keccak256(std::span<const std::uint8_t>{});
        return hash;
    }

    std::size_t AddressHash::operator()(const Address& address) const noexcept {
        return hash_bytes(address.data(), address.size());
    }

    std::size_t Bytes32Hash::operator()(const Bytes32& value) const noexcept {
        return hash_bytes(value.data(), value.size());
    }

    std::size_t U256Hash::operator()(const U256& value) const noexcept {
        Bytes32 bytes{};
        intx::be::unsafe::store(bytes.data(), value);
        return hash_bytes(bytes.data(), bytes.size());
    }

    // --- StateDb ---

    std::optional<Account> StateDb::get_account(const Address& address) const {
        const auto it = accounts_.find(address);
        if (it == accounts_.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    U256 StateDb::get_storage(const Address& address, const U256& key) const {
        const auto address_it = storage_.find(address);
        if (address_it == storage_.end()) {
            return U256{0};
        }
        const auto key_it = address_it->second.find(key);
        if (key_it == address_it->second.end()) {
            return U256{0};
        }
        return key_it->second;
    }

    bool StateDb::has_storage(
        const Address& address,
        const U256& key
    ) const {
        const auto address_it = storage_.find(address);
        if (address_it == storage_.end()) {
            return false;
        }
        return address_it->second.find(key) != address_it->second.end();
    }

    std::optional<Bytes> StateDb::get_code(const Bytes32& hash) const {
        const auto it = code_.find(hash);
        if (it == code_.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    void StateDb::seed_account(const Address& address, const Account& account) {
        accounts_[address] = account;
    }

    void StateDb::seed_storage(
        const Address& address,
        const U256& key,
        const U256& value
    ) {
        storage_[address][key] = value;
    }

    void StateDb::seed_code(const Bytes32& hash, const Bytes& code) {
        code_[hash] = code;
    }

    void StateDb::put_account(const Address& address, const Account& account) {
        accounts_[address] = account;
    }

    void StateDb::erase_account(const Address& address) {
        accounts_.erase(address);
    }

    void StateDb::put_storage(
        const Address& address,
        const U256& key,
        const U256& value
    ) {
        if (value == U256{0}) {
            const auto address_it = storage_.find(address);
            if (address_it == storage_.end()) {
                return;
            }
            address_it->second.erase(key);
            if (address_it->second.empty()) {
                storage_.erase(address_it);
            }
            return;
        }
        storage_[address][key] = value;
    }

    void StateDb::erase_storage(const Address& address) {
        storage_.erase(address);
    }

    void StateDb::put_code(const Bytes32& hash, const Bytes& code) {
        code_[hash] = code;
    }

    // --- State ---

    State::State(StateDb& db) : db_(db) {}

    std::optional<Account> State::get_account(const Address& address) const {
        if (const AccountOverlay* overlay = find_overlay(address)) {
            return overlay->present;
        }
        return db_.get_account(address);
    }

    bool State::exists(const Address& address) const {
        return get_account(address).has_value();
    }

    bool State::is_empty(const Address& address) const {
        const auto account = get_account(address);
        if (!account.has_value()) {
            return true;
        }
        return account->nonce == 0 && account->balance == 0 &&
               account->code_hash == empty_code_hash();
    }

    U256 State::get_balance(const Address& address) const {
        const auto account = get_account(address);
        return account.has_value() ? account->balance : U256{0};
    }

    U64 State::get_nonce(const Address& address) const {
        const auto account = get_account(address);
        return account.has_value() ? account->nonce : 0;
    }

    Bytes32 State::get_code_hash(const Address& address) const {
        const auto account = get_account(address);
        return account.has_value() ? account->code_hash : empty_code_hash();
    }

    Bytes State::get_code(const Address& address) const {
        const auto account = get_account(address);
        if (!account.has_value() || account->code_hash == empty_code_hash()) {
            return {};
        }
        const auto pending_it = pending_code_.find(account->code_hash);
        if (pending_it != pending_code_.end()) {
            return pending_it->second;
        }
        auto code = db_.get_code(account->code_hash);
        return code.value_or(Bytes{});
    }

    U256 State::get_storage(const Address& address, const U256& key) const {
        if (const AccountOverlay* overlay = find_overlay(address)) {
            const auto slot_it = overlay->storage.find(key);
            if (slot_it != overlay->storage.end()) {
                return slot_it->second.present;
            }
            if (overlay->storage_cleared) {
                return U256{0};
            }
        }
        return db_.get_storage(address, key);
    }

    U256 State::get_original_storage(
        const Address& address,
        const U256& key
    ) const {
        if (const AccountOverlay* overlay = find_overlay(address)) {
            if (overlay->storage_cleared) {
                return U256{0};
            }
            const auto slot_it = overlay->storage.find(key);
            if (slot_it != overlay->storage.end()) {
                return slot_it->second.original;
            }
        }
        return db_.get_storage(address, key);
    }

    U256 State::get_transient(const Address& address, const U256& key) const {
        const auto address_it = transient_.find(address);
        if (address_it == transient_.end()) {
            return U256{0};
        }
        const auto key_it = address_it->second.find(key);
        if (key_it == address_it->second.end()) {
            return U256{0};
        }
        return key_it->second;
    }

    std::expected<void, StateError> State::add_balance(
        const Address& address,
        const U256& amount
    ) {
        if (amount == U256{0}) {
            return {};
        }
        AccountOverlay& overlay = ensure_overlay(address);
        const U256 current = overlay.present.has_value()
            ? overlay.present->balance
            : U256{0};
        const U256 updated = current + amount;
        if (updated < current) {
            return std::unexpected(StateError::BalanceOverflow);
        }
        journal_.push_back(AccountChange{address, overlay.present});
        materialize_account(overlay);
        overlay.present->balance = updated;
        return {};
    }

    std::expected<void, StateError> State::subtract_balance(
        const Address& address,
        const U256& amount
    ) {
        if (amount == U256{0}) {
            return {};
        }
        AccountOverlay& overlay = ensure_overlay(address);
        const U256 current = overlay.present.has_value()
            ? overlay.present->balance
            : U256{0};
        if (amount > current) {
            return std::unexpected(StateError::InsufficientBalance);
        }
        journal_.push_back(AccountChange{address, overlay.present});
        materialize_account(overlay);
        overlay.present->balance = current - amount;
        return {};
    }

    std::expected<void, StateError> State::increment_nonce(
        const Address& address
    ) {
        AccountOverlay& overlay = ensure_overlay(address);
        const U64 current = overlay.present.has_value()
            ? overlay.present->nonce
            : U64{0};
        if (current == std::numeric_limits<U64>::max()) {
            return std::unexpected(StateError::NonceOverflow);
        }
        journal_.push_back(AccountChange{address, overlay.present});
        materialize_account(overlay);
        overlay.present->nonce = current + 1;
        return {};
    }

    void State::set_nonce(const Address& address, U64 nonce) {
        AccountOverlay& overlay = ensure_overlay(address);
        if (overlay.present.has_value()) {
            if (overlay.present->nonce == nonce) {
                return;
            }
        } else if (nonce == 0) {
            return;
        }
        journal_.push_back(AccountChange{address, overlay.present});
        materialize_account(overlay);
        overlay.present->nonce = nonce;
    }

    void State::set_code(const Address& address, Bytes code) {
        const Bytes32 hash = code.empty()
            ? empty_code_hash()
            : crypto::keccak256(code);
        AccountOverlay& overlay = ensure_overlay(address);
        if (overlay.present.has_value() &&
            overlay.present->code_hash == hash) {
            return;
        }
        journal_.push_back(AccountChange{address, overlay.present});
        materialize_account(overlay);
        overlay.present->code_hash = hash;
        if (!code.empty() &&
            pending_code_.find(hash) == pending_code_.end() &&
            !db_.get_code(hash).has_value()) {
            pending_code_.emplace(hash, std::move(code));
        }
    }

    void State::set_storage(
        const Address& address,
        const U256& key,
        const U256& value
    ) {
        if (get_storage(address, key) == value) {
            return;
        }
        AccountOverlay& overlay = ensure_overlay(address);
        if (!overlay.present.has_value()) {
            journal_.push_back(AccountChange{address, overlay.present});
            materialize_account(overlay);
        }

        const auto slot_it = overlay.storage.find(key);
        const std::optional<StorageSlot> previous = slot_it != overlay.storage.end()
            ? std::optional<StorageSlot>{slot_it->second}
            : std::nullopt;
        U256 original = 0;
        if (slot_it != overlay.storage.end()) {
            original = slot_it->second.original;
        } else if (!overlay.storage_cleared) {
            original = db_.get_storage(address, key);
        }

        journal_.push_back(StorageChange{address, key, previous});
        overlay.storage[key] = StorageSlot{original, value};
    }

    void State::clear_storage(const Address& address) {
        AccountOverlay& overlay = ensure_overlay(address);
        if (overlay.storage_cleared && overlay.storage.empty()) {
            return;
        }
        StorageClearedChange change;
        change.address = address;
        change.previous_cleared = overlay.storage_cleared;
        change.previous_slots = std::move(overlay.storage);
        overlay.storage.clear();
        overlay.storage_cleared = true;
        journal_.emplace_back(std::move(change));
    }

    void State::delete_account(const Address& address) {
        AccountOverlay& overlay = ensure_overlay(address);
        if (overlay.present.has_value()) {
            journal_.push_back(AccountChange{address, overlay.present});
            overlay.present = std::nullopt;
        }
        if (!overlay.storage_cleared || !overlay.storage.empty()) {
            StorageClearedChange change;
            change.address = address;
            change.previous_cleared = overlay.storage_cleared;
            change.previous_slots = std::move(overlay.storage);
            overlay.storage.clear();
            overlay.storage_cleared = true;
            journal_.emplace_back(std::move(change));
        }
    }

    void State::set_transient(
        const Address& address,
        const U256& key,
        const U256& value
    ) {
        const U256 previous = get_transient(address, key);
        if (previous == value) {
            return;
        }
        journal_.push_back(TransientChange{address, key, previous});
        if (value == U256{0}) {
            auto address_it = transient_.find(address);
            if (address_it != transient_.end()) {
                address_it->second.erase(key);
                if (address_it->second.empty()) {
                    transient_.erase(address_it);
                }
            }
        } else {
            transient_[address][key] = value;
        }
    }

    Snapshot State::snapshot() const {
        return Snapshot{journal_.size()};
    }

    void State::revert(Snapshot snapshot) {
        while (journal_.size() > snapshot.journal_len) {
            JournalEntry entry = std::move(journal_.back());
            journal_.pop_back();
            std::visit(
                [this](auto&& change) {
                    using Change = std::decay_t<decltype(change)>;
                    if constexpr (std::is_same_v<Change, AccountChange>) {
                        auto& overlay = accounts_.at(change.address);
                        overlay.present = change.previous;
                    } else if constexpr (std::is_same_v<Change, StorageChange>) {
                        auto& overlay = accounts_.at(change.address);
                        if (change.previous.has_value()) {
                            overlay.storage[change.key] = *change.previous;
                        } else {
                            overlay.storage.erase(change.key);
                        }
                    } else if constexpr (
                        std::is_same_v<Change, StorageClearedChange>
                    ) {
                        auto& overlay = accounts_.at(change.address);
                        overlay.storage = std::move(change.previous_slots);
                        overlay.storage_cleared = change.previous_cleared;
                    } else {
                        if (change.previous == U256{0}) {
                            auto address_it = transient_.find(change.address);
                            if (address_it != transient_.end()) {
                                address_it->second.erase(change.key);
                                if (address_it->second.empty()) {
                                    transient_.erase(address_it);
                                }
                            }
                        } else {
                            transient_[change.address][change.key] =
                                change.previous;
                        }
                    }
                },
                entry
            );
        }
    }

    void State::commit() {
        for (auto& [address, overlay] : accounts_) {
            if (overlay.present.has_value()) {
                db_.put_account(address, *overlay.present);
                if (overlay.storage_cleared) {
                    db_.erase_storage(address);
                }
                for (const auto& [key, slot] : overlay.storage) {
                    db_.put_storage(address, key, slot.present);
                }
            } else {
                db_.erase_account(address);
                db_.erase_storage(address);
            }
        }
        for (const auto& [address, overlay] : accounts_) {
            if (overlay.present.has_value()) {
                const auto pending_it = pending_code_.find(
                    overlay.present->code_hash
                );
                if (pending_it != pending_code_.end()) {
                    db_.put_code(pending_it->first, pending_it->second);
                }
            }
        }
        accounts_.clear();
        transient_.clear();
        pending_code_.clear();
        journal_.clear();
    }

    void State::reset() {
        accounts_.clear();
        transient_.clear();
        pending_code_.clear();
        journal_.clear();
    }

    State::AccountOverlay& State::ensure_overlay(const Address& address) {
        const auto [it, inserted] = accounts_.try_emplace(address);
        if (inserted) {
            std::optional<Account> stored = db_.get_account(address);
            it->second.original = stored;
            it->second.present = stored;
            it->second.storage_cleared = !stored.has_value();
        }
        return it->second;
    }

    State::AccountOverlay* State::find_overlay(const Address& address) {
        const auto it = accounts_.find(address);
        return it == accounts_.end() ? nullptr : &it->second;
    }

    const State::AccountOverlay* State::find_overlay(
        const Address& address
    ) const {
        const auto it = accounts_.find(address);
        return it == accounts_.end() ? nullptr : &it->second;
    }

    void State::materialize_account(AccountOverlay& overlay) {
        if (!overlay.present.has_value()) {
            overlay.present = Account{};
        }
    }

} // namespace state
