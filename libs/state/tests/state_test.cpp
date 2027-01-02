/// @file state_test.cpp
/// @brief Unit tests for the in-memory state overlay, journal and revert.

#include <gtest/gtest.h>

#include <crypto.hpp>
#include "state.hpp"

#include <cstdint>
#include <limits>
#include <span>
#include <vector>

using namespace state;

namespace {

    /// @brief Build an address filled with one byte value.
    Address make_address(std::uint8_t fill) {
        Address address{};
        address.fill(fill);
        return address;
    }

    /// @brief Build a 32-byte value filled with one byte value.
    Bytes32 make_hash(std::uint8_t fill) {
        Bytes32 hash{};
        hash.fill(fill);
        return hash;
    }

    /// @brief Return the maximum 256-bit unsigned value.
    U256 max_u256() {
        Bytes32 all_ff{};
        all_ff.fill(0xff);
        return intx::be::load<U256>(std::span<const std::uint8_t>{all_ff});
    }

    /// @brief Reference 64-bit FNV-1a implementation for hash tests.
    std::size_t reference_fnv1a64(std::span<const std::uint8_t> data) {
        std::uint64_t hash = 0xcbf29ce484222325ULL;
        for (const std::uint8_t byte : data) {
            hash ^= static_cast<std::uint64_t>(byte);
            hash *= 0x100000001b3ULL;
        }
        return static_cast<std::size_t>(hash);
    }

} // namespace

TEST(HashTest, AddressHashMatchesStandardFnv1a64) {
    const Address address = make_address(0x11);
    EXPECT_EQ(AddressHash{}(address), reference_fnv1a64(address));
}

TEST(HashTest, Bytes32HashMatchesStandardFnv1a64) {
    const Bytes32 value = make_hash(0x22);
    EXPECT_EQ(Bytes32Hash{}(value), reference_fnv1a64(value));
}

TEST(HashTest, U256HashMatchesStandardFnv1a64) {
    const U256 value = U256{0x123456789abcdef0ULL};
    Bytes32 bytes{};
    intx::be::unsafe::store(bytes.data(), value);
    EXPECT_EQ(U256Hash{}(value), reference_fnv1a64(bytes));
}

TEST(StateDbTest, SeedAndReadBack) {
    StateDb db;
    const Address address = make_address(0x11);
    Account account{};
    account.nonce = 3;
    account.balance = U256{1000};
    account.code_hash = make_hash(0xaa);
    db.seed_account(address, account);
    db.seed_storage(address, U256{1}, U256{42});
    db.seed_code(make_hash(0xaa), Bytes{0x60, 0x00});

    const auto stored = db.get_account(address);
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->nonce, 3u);
    EXPECT_EQ(stored->balance, U256{1000});
    EXPECT_EQ(stored->code_hash, make_hash(0xaa));
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{42});
    EXPECT_EQ(db.get_storage(address, U256{2}), U256{0});

    const auto code = db.get_code(make_hash(0xaa));
    ASSERT_TRUE(code.has_value());
    EXPECT_EQ(*code, (Bytes{0x60, 0x00}));
    EXPECT_FALSE(db.get_code(make_hash(0xbb)).has_value());
}

TEST(StateTest, AbsentAccountReadsAsDefault) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x22);

    EXPECT_FALSE(state.get_account(address).has_value());
    EXPECT_FALSE(state.exists(address));
    EXPECT_TRUE(state.is_empty(address));
    EXPECT_EQ(state.get_balance(address), U256{0});
    EXPECT_EQ(state.get_nonce(address), 0u);
    EXPECT_EQ(state.get_code_hash(address), empty_code_hash());
    EXPECT_TRUE(state.get_code(address).empty());
    EXPECT_EQ(state.get_storage(address, U256{7}), U256{0});
    EXPECT_EQ(state.get_original_storage(address, U256{7}), U256{0});
}

TEST(StateTest, OverlayWritesAreHiddenUntilCommit) {
    StateDb db;
    const Address address = make_address(0x33);
    State state(db);

    ASSERT_TRUE(state.add_balance(address, U256{500}).has_value());
    state.set_nonce(address, 2);
    state.set_storage(address, U256{1}, U256{9});

    EXPECT_EQ(state.get_balance(address), U256{500});
    EXPECT_EQ(state.get_nonce(address), 2u);
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{9});
    EXPECT_FALSE(db.get_account(address).has_value());
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{0});

    state.commit();

    const auto stored = db.get_account(address);
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->nonce, 2u);
    EXPECT_EQ(stored->balance, U256{500});
    EXPECT_EQ(stored->code_hash, empty_code_hash());
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{9});
}

TEST(StateTest, AddBalanceMaterializesAbsentAccount) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x44);

    ASSERT_TRUE(state.add_balance(address, U256{1}).has_value());
    const auto account = state.get_account(address);
    ASSERT_TRUE(account.has_value());
    EXPECT_EQ(account->balance, U256{1});
    EXPECT_EQ(account->nonce, 0u);
    EXPECT_EQ(account->code_hash, empty_code_hash());
    EXPECT_TRUE(state.exists(address));
    EXPECT_FALSE(state.is_empty(address));
}

TEST(StateTest, ZeroBalanceChangeIsNoOp) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x45);

    ASSERT_TRUE(state.add_balance(address, U256{0}).has_value());
    EXPECT_FALSE(state.get_account(address).has_value());

    state.commit();
    EXPECT_FALSE(db.get_account(address).has_value());
}

TEST(StateTest, SubtractBalanceRejectsInsufficientFunds) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x55);
    ASSERT_TRUE(state.add_balance(address, U256{10}).has_value());

    const auto result = state.subtract_balance(address, U256{11});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), StateError::InsufficientBalance);
    EXPECT_EQ(state.get_balance(address), U256{10});
}

TEST(StateTest, AddBalanceRejectsOverflow) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x56);
    ASSERT_TRUE(state.add_balance(address, max_u256()).has_value());

    const auto result = state.add_balance(address, U256{1});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), StateError::BalanceOverflow);
    EXPECT_EQ(state.get_balance(address), max_u256());
}

TEST(StateTest, SubtractBalanceToZero) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x57);
    ASSERT_TRUE(state.add_balance(address, U256{10}).has_value());

    ASSERT_TRUE(state.subtract_balance(address, U256{10}).has_value());
    EXPECT_EQ(state.get_balance(address), U256{0});
}

TEST(StateTest, IncrementNonceRejectsOverflow) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x66);
    state.set_nonce(address, std::numeric_limits<U64>::max());

    const auto result = state.increment_nonce(address);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), StateError::NonceOverflow);
    EXPECT_EQ(state.get_nonce(address), std::numeric_limits<U64>::max());
}

TEST(StateTest, IncrementNonceOnAbsentStartsAtOne) {
    StateDb db;
    State state(db);
    const Address address = make_address(0x67);

    ASSERT_TRUE(state.increment_nonce(address).has_value());
    EXPECT_EQ(state.get_nonce(address), 1u);
}

TEST(StateTest, OriginalStorageIsStableAcrossWrites) {
    StateDb db;
    const Address address = make_address(0x77);
    db.seed_account(address, Account{});
    db.seed_storage(address, U256{1}, U256{5});
    State state(db);

    state.set_storage(address, U256{1}, U256{7});
    state.set_storage(address, U256{1}, U256{9});

    EXPECT_EQ(state.get_storage(address, U256{1}), U256{9});
    EXPECT_EQ(state.get_original_storage(address, U256{1}), U256{5});

    state.commit();
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{9});
}

TEST(StateTest, SameValueStorageWriteIsNoOp) {
    StateDb db;
    const Address address = make_address(0x78);
    db.seed_storage(address, U256{1}, U256{5});
    State state(db);

    state.set_storage(address, U256{1}, U256{5});
    state.commit();

    EXPECT_EQ(db.get_storage(address, U256{1}), U256{5});
}

TEST(StateTest, ClearStorageHidesOldSlotsAndAllowsNewWrites) {
    StateDb db;
    const Address address = make_address(0x88);
    db.seed_account(address, Account{});
    db.seed_storage(address, U256{1}, U256{5});
    db.seed_storage(address, U256{2}, U256{6});
    State state(db);

    state.clear_storage(address);
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{0});
    EXPECT_EQ(state.get_original_storage(address, U256{1}), U256{0});

    state.set_storage(address, U256{1}, U256{11});
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{11});
    EXPECT_EQ(state.get_original_storage(address, U256{1}), U256{0});

    state.commit();
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{11});
    EXPECT_EQ(db.get_storage(address, U256{2}), U256{0});
}

TEST(StateTest, RevertRestoresClearedStorage) {
    StateDb db;
    const Address address = make_address(0x99);
    db.seed_account(address, Account{});
    db.seed_storage(address, U256{1}, U256{5});
    State state(db);

    const Snapshot snapshot = state.snapshot();
    state.clear_storage(address);
    state.set_storage(address, U256{1}, U256{11});
    state.set_storage(address, U256{3}, U256{33});
    state.revert(snapshot);

    EXPECT_EQ(state.get_storage(address, U256{1}), U256{5});
    EXPECT_EQ(state.get_storage(address, U256{3}), U256{0});
    EXPECT_EQ(state.get_original_storage(address, U256{1}), U256{5});

    state.commit();
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{5});
    EXPECT_EQ(db.get_storage(address, U256{3}), U256{0});
}

TEST(StateTest, ClearAfterWriteThenRevertRestoresWrittenState) {
    StateDb db;
    const Address address = make_address(0x9a);
    db.seed_account(address, Account{});
    db.seed_storage(address, U256{1}, U256{5});
    State state(db);

    state.set_storage(address, U256{1}, U256{10});
    const Snapshot snapshot = state.snapshot();
    state.clear_storage(address);
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{0});
    state.revert(snapshot);

    EXPECT_EQ(state.get_storage(address, U256{1}), U256{10});
    EXPECT_EQ(state.get_original_storage(address, U256{1}), U256{5});
}

TEST(StateTest, NestedSnapshotsRevertIndependently) {
    StateDb db;
    const Address address = make_address(0xab);
    State state(db);

    const Snapshot outer = state.snapshot();
    ASSERT_TRUE(state.add_balance(address, U256{100}).has_value());
    const Snapshot inner = state.snapshot();
    ASSERT_TRUE(state.add_balance(address, U256{10}).has_value());
    state.set_storage(address, U256{4}, U256{44});

    state.revert(inner);
    EXPECT_EQ(state.get_balance(address), U256{100});
    EXPECT_EQ(state.get_storage(address, U256{4}), U256{0});
    EXPECT_EQ(state.get_nonce(address), 0u);

    state.revert(outer);
    EXPECT_FALSE(state.get_account(address).has_value());

    state.commit();
    EXPECT_FALSE(db.get_account(address).has_value());
}

TEST(StateTest, RevertRestoresNonceAndBalance) {
    StateDb db;
    const Address address = make_address(0xac);
    State state(db);
    state.set_nonce(address, 1);
    ASSERT_TRUE(state.add_balance(address, U256{50}).has_value());

    const Snapshot snapshot = state.snapshot();
    ASSERT_TRUE(state.increment_nonce(address).has_value());
    ASSERT_TRUE(state.subtract_balance(address, U256{20}).has_value());

    state.revert(snapshot);
    EXPECT_EQ(state.get_nonce(address), 1u);
    EXPECT_EQ(state.get_balance(address), U256{50});
}

TEST(StateTest, DeleteAccountRemovesStorageOnCommit) {
    StateDb db;
    const Address address = make_address(0xbc);
    Account account{};
    account.nonce = 1;
    account.balance = U256{10};
    account.code_hash = empty_code_hash();
    db.seed_account(address, account);
    db.seed_storage(address, U256{1}, U256{5});
    State state(db);

    state.delete_account(address);
    EXPECT_FALSE(state.get_account(address).has_value());
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{0});
    EXPECT_TRUE(state.is_empty(address));

    state.commit();
    EXPECT_FALSE(db.get_account(address).has_value());
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{0});
}

TEST(StateTest, RecreateAfterDeleteStartsWithNoStorage) {
    StateDb db;
    const Address address = make_address(0xbd);
    Account account{};
    account.balance = U256{10};
    account.code_hash = empty_code_hash();
    db.seed_account(address, account);
    db.seed_storage(address, U256{1}, U256{5});
    State state(db);

    state.delete_account(address);
    ASSERT_TRUE(state.add_balance(address, U256{20}).has_value());
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{0});
    state.set_storage(address, U256{1}, U256{99});

    state.commit();
    const auto stored = db.get_account(address);
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->balance, U256{20});
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{99});
}

TEST(StateTest, RevertDeleteRestoresAccountAndStorage) {
    StateDb db;
    const Address address = make_address(0xbe);
    Account account{};
    account.balance = U256{10};
    account.code_hash = empty_code_hash();
    db.seed_account(address, account);
    db.seed_storage(address, U256{1}, U256{5});
    State state(db);

    const Snapshot snapshot = state.snapshot();
    state.delete_account(address);
    state.revert(snapshot);

    EXPECT_TRUE(state.exists(address));
    EXPECT_EQ(state.get_balance(address), U256{10});
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{5});
}

TEST(StateTest, SetCodeBuffersUntilCommit) {
    StateDb db;
    State state(db);
    const Address address = make_address(0xcc);
    const Bytes bytecode{0x60, 0x00, 0x52};
    const Bytes32 expected_hash = crypto::keccak256(bytecode);

    state.set_code(address, bytecode);

    EXPECT_EQ(state.get_code_hash(address), expected_hash);
    EXPECT_EQ(state.get_code(address), bytecode);
    EXPECT_FALSE(db.get_account(address).has_value());
    EXPECT_FALSE(db.get_code(expected_hash).has_value());

    state.commit();
    const auto stored = db.get_account(address);
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->code_hash, expected_hash);
    const auto code = db.get_code(expected_hash);
    ASSERT_TRUE(code.has_value());
    EXPECT_EQ(*code, bytecode);
}

TEST(StateTest, SetEmptyCodeUsesEmptyCodeHash) {
    StateDb db;
    State state(db);
    const Address address = make_address(0xcd);

    state.set_code(address, Bytes{});
    EXPECT_EQ(state.get_code_hash(address), empty_code_hash());
    EXPECT_TRUE(state.get_code(address).empty());

    state.commit();
    const auto account = db.get_account(address);
    ASSERT_TRUE(account.has_value());
    EXPECT_EQ(account->code_hash, empty_code_hash());
}

TEST(StateTest, RevertRestoresCodeHashAndLookup) {
    StateDb db;
    const Address address = make_address(0xce);
    const Bytes first_code{0x60, 0x01};
    const Bytes second_code{0x60, 0x02};
    const Bytes32 first_hash = crypto::keccak256(first_code);
    Account account{};
    account.code_hash = first_hash;
    db.seed_account(address, account);
    db.seed_code(first_hash, first_code);
    State state(db);

    const Snapshot snapshot = state.snapshot();
    state.set_code(address, second_code);
    EXPECT_EQ(state.get_code(address), second_code);
    state.revert(snapshot);

    EXPECT_EQ(state.get_code_hash(address), first_hash);
    EXPECT_EQ(state.get_code(address), first_code);

    state.commit();
    EXPECT_FALSE(db.get_code(crypto::keccak256(second_code)).has_value());
    const auto account_after = db.get_account(address);
    ASSERT_TRUE(account_after.has_value());
    EXPECT_EQ(account_after->code_hash, first_hash);
    const auto stored_code = db.get_code(first_hash);
    ASSERT_TRUE(stored_code.has_value());
    EXPECT_EQ(*stored_code, first_code);
}

TEST(StateTest, TransientStorageSetGetAndRevert) {
    StateDb db;
    State state(db);
    const Address address = make_address(0xdd);

    EXPECT_EQ(state.get_transient(address, U256{1}), U256{0});
    state.set_transient(address, U256{1}, U256{7});
    EXPECT_EQ(state.get_transient(address, U256{1}), U256{7});

    const Snapshot snapshot = state.snapshot();
    state.set_transient(address, U256{1}, U256{9});
    state.set_transient(address, U256{2}, U256{22});
    state.revert(snapshot);

    EXPECT_EQ(state.get_transient(address, U256{1}), U256{7});
    EXPECT_EQ(state.get_transient(address, U256{2}), U256{0});
}

TEST(StateTest, CommitAndResetClearTransient) {
    StateDb db;
    const Address address = make_address(0xde);
    State state(db);

    state.set_transient(address, U256{1}, U256{7});
    state.commit();
    EXPECT_EQ(state.get_transient(address, U256{1}), U256{0});

    state.set_transient(address, U256{1}, U256{8});
    state.reset();
    EXPECT_EQ(state.get_transient(address, U256{1}), U256{0});
}

TEST(StateTest, ResetDiscardsOverlayWrites) {
    StateDb db;
    State state(db);
    const Address address = make_address(0xef);

    ASSERT_TRUE(state.add_balance(address, U256{10}).has_value());
    state.set_storage(address, U256{1}, U256{2});
    state.reset();

    EXPECT_FALSE(state.get_account(address).has_value());
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{0});
    state.commit();
    EXPECT_FALSE(db.get_account(address).has_value());
}

TEST(StateTest, CommitClearsOverlayJournalAndTransient) {
    StateDb db;
    State state(db);
    const Address address = make_address(0xf0);

    ASSERT_TRUE(state.add_balance(address, U256{10}).has_value());
    state.set_storage(address, U256{1}, U256{3});
    state.set_transient(address, U256{1}, U256{4});
    state.commit();

    ASSERT_TRUE(state.add_balance(address, U256{5}).has_value());
    state.revert(Snapshot{});
    EXPECT_EQ(state.get_balance(address), U256{10});
    EXPECT_EQ(state.get_transient(address, U256{1}), U256{0});
}

TEST(StateTest, MultipleAccountsStayIsolated) {
    StateDb db;
    State state(db);
    const Address first = make_address(0x01);
    const Address second = make_address(0x02);

    ASSERT_TRUE(state.add_balance(first, U256{10}).has_value());
    ASSERT_TRUE(state.add_balance(second, U256{20}).has_value());
    state.set_storage(first, U256{1}, U256{100});
    state.set_storage(second, U256{1}, U256{200});

    EXPECT_EQ(state.get_balance(first), U256{10});
    EXPECT_EQ(state.get_balance(second), U256{20});
    EXPECT_EQ(state.get_storage(first, U256{1}), U256{100});
    EXPECT_EQ(state.get_storage(second, U256{1}), U256{200});

    state.commit();
    EXPECT_EQ(db.get_storage(first, U256{1}), U256{100});
    EXPECT_EQ(db.get_storage(second, U256{1}), U256{200});
}

TEST(StateTest, CommitErasesStorageSlotSetToZero) {
    StateDb db;
    const Address address = make_address(0xa1);
    Account account{};
    account.nonce = 1;
    db.seed_account(address, account);
    db.seed_storage(address, U256{1}, U256{5});
    db.seed_storage(address, U256{2}, U256{9});
    State state(db);

    state.set_storage(address, U256{1}, U256{0});
    state.set_storage(address, U256{3}, U256{0});
    EXPECT_EQ(state.get_storage(address, U256{1}), U256{0});

    state.commit();
    EXPECT_EQ(db.get_storage(address, U256{1}), U256{0});
    EXPECT_FALSE(db.has_storage(address, U256{1}));
    EXPECT_EQ(db.get_storage(address, U256{2}), U256{9});
    EXPECT_TRUE(db.has_storage(address, U256{2}));
    EXPECT_FALSE(db.has_storage(address, U256{3}));
}
