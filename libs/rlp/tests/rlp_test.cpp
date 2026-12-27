/// @file rlp_test.cpp
/// @brief Unit tests for the RLP encoder and decoder.

#include <gtest/gtest.h>
#include "rlp.hpp"

#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <vector>

using namespace rlp;

TEST(RlpEncode, EmptyString){
    Item item{Bytes{}};
    EXPECT_EQ(encode(item), (Bytes{0x80}));
}
TEST(RlpEncode, SingleByteBelow0x80) {
    Item item{Bytes{0x7f}};

    EXPECT_EQ(encode(item), (Bytes{0x7f}));
}
TEST(RlpEncode, SingleByteAtOrAbove0x80) {
    Item item{Bytes{0x80}};

    EXPECT_EQ(encode(item), (Bytes{0x81, 0x80}));
}
TEST(RlpEncode, ShortString) {
    Item item{Bytes{0x68, 0x65, 0x6c, 0x6c, 0x6f}};

    EXPECT_EQ(
        encode(item),
        (Bytes{0x85, 0x68, 0x65, 0x6c, 0x6c, 0x6f})
    );
}
TEST(RlpEncode, EmptyList) {
    Item item{std::vector<Item>{}};

    EXPECT_EQ(encode(item), (Bytes{0xc0}));
}
TEST(RlpEncode, ShortList) {
    Item item{std::vector<Item>{
        Item{Bytes{0x01}},
        Item{Bytes{0x02}},
        Item{Bytes{0x03}}
    }};

    EXPECT_EQ(
        encode(item),
        (Bytes{0xc3, 0x01, 0x02, 0x03})
    );
}
TEST(RlpEncode, LongString) {
    Bytes payload(56, 0x42);
    Item item{payload};

    Bytes expected{0xb8, 0x38};
    expected.insert(expected.end(), payload.begin(), payload.end());

    EXPECT_EQ(encode(item), expected);
}
TEST(RlpEncode, LongList) {
    std::vector<Item> children;

    for (int i = 0; i < 56; ++i) {
        children.emplace_back(Bytes{0x01});
    }

    Item item{children};

    Bytes expected{0xf8, 0x38};
    expected.insert(expected.end(), 56, 0x01);

    EXPECT_EQ(encode(item), expected);
}
TEST(RlpEncode, LongListWithMultiByteChildren) {
    std::vector<Item> children;

    for (int i = 0; i < 100; ++i) {
        children.emplace_back(Bytes{'c', 'a', 't'});
    }

    Item item{children};

    // Each child: 83 63 61 74 (4 bytes)
    // 100 children: 400 bytes = 0x0190
    Bytes expected{0xf9, 0x01, 0x90};

    for (int i = 0; i < 100; ++i) {
        expected.insert(
            expected.end(),
            {0x83, 0x63, 0x61, 0x74}
        );
    }

    EXPECT_EQ(encode(item), expected);
}
TEST(RlpEncode, StringLength55) {
    Bytes payload(55, 0x42);
    Item item{payload};

    Bytes expected{0xb7};
    expected.insert(expected.end(), payload.begin(), payload.end());

    EXPECT_EQ(encode(item), expected);
}
TEST(RlpEncode, NestedListCatDog) {
    Item item{std::vector<Item>{
        Item{Bytes{'c', 'a', 't'}},
        Item{Bytes{'d', 'o', 'g'}}
    }};

    EXPECT_EQ(
        encode(item),
        (Bytes{
            0xc8,
            0x83, 0x63, 0x61, 0x74,
            0x83, 0x64, 0x6f, 0x67
        })
    );
}
TEST(RlpEncode, NestedListABC) {
    Item item{std::vector<Item>{
        Item{Bytes{'a'}},
        Item{std::vector<Item>{
            Item{Bytes{'b'}},
            Item{Bytes{'c'}}
        }}
    }};

    EXPECT_EQ(
        encode(item),
        (Bytes{
            0xc4,
            0x61,
            0xc2, 0x62, 0x63
        })
    );
}
TEST(RlpEncode, SingleByteZero) {
    Item item{Bytes{0x00}};

    EXPECT_EQ(encode(item), (Bytes{0x00}));
}
TEST(RlpEncode, StringLength255) {
    Bytes payload(255, 0x42);
    Item item{payload};

    Bytes expected{0xb8, 0xff};
    expected.insert(expected.end(), payload.begin(), payload.end());

    EXPECT_EQ(encode(item), expected);
}
TEST(RlpEncode, StringLength256) {
    Bytes payload(256, 0x42);
    Item item{payload};

    Bytes expected{0xb9, 0x01, 0x00};
    expected.insert(expected.end(), payload.begin(), payload.end());

    EXPECT_EQ(encode(item), expected);
}
TEST(RlpEncode, StringLength65536) {
    Bytes payload(65536, 0x42);
    Item item{payload};

    Bytes expected{0xba, 0x01, 0x00, 0x00};
    expected.insert(expected.end(), payload.begin(), payload.end());

    EXPECT_EQ(encode(item), expected);
}
TEST(RlpEncode, ListLength55) {
    std::vector<Item> children;
    for (int i = 0; i < 55; ++i) {
        children.emplace_back(Bytes{0x01});
    }

    Bytes expected{0xf7};
    expected.insert(expected.end(), 55, 0x01);

    EXPECT_EQ(encode(Item{children}), expected);
}
TEST(RlpEncode, ListLength256) {
    std::vector<Item> children;
    for (int i = 0; i < 64; ++i) {
        children.emplace_back(Bytes{'c', 'a', 't'});
    }

    // 64 * 4 encoded bytes = 256 payload bytes -> two-byte length 01 00.
    Bytes expected{0xf9, 0x01, 0x00};
    for (int i = 0; i < 64; ++i) {
        expected.insert(expected.end(), {0x83, 0x63, 0x61, 0x74});
    }

    EXPECT_EQ(encode(Item{children}), expected);
}
TEST(RlpEncode, ListLength65536) {
    std::vector<Item> children;
    for (int i = 0; i < 16384; ++i) {
        children.emplace_back(Bytes{'c', 'a', 't'});
    }

    // 16384 * 4 encoded bytes = 65536 payload bytes -> three-byte length.
    Bytes expected{0xfa, 0x01, 0x00, 0x00};
    for (int i = 0; i < 16384; ++i) {
        expected.insert(expected.end(), {0x83, 0x63, 0x61, 0x74});
    }

    EXPECT_EQ(encode(Item{children}), expected);
}

namespace {

void ExpectString(const Item& item, const Bytes& expected) {
    const auto* bytes = std::get_if<Bytes>(&item.value);
    ASSERT_NE(bytes, nullptr) << "expected a string, got a list";
    EXPECT_EQ(*bytes, expected);
}

void ExpectError(const Bytes& input, DecodeError expected) {
    const auto result = decode(input);
    ASSERT_FALSE(result.has_value()) << "decode unexpectedly succeeded";
    EXPECT_EQ(result.error(), expected);
}

void ExpectItemsEqual(const Item& actual, const Item& expected) {
    ASSERT_EQ(actual.value.index(), expected.value.index());
    if (const auto* actual_bytes = std::get_if<Bytes>(&actual.value)) {
        EXPECT_EQ(*actual_bytes, std::get<Bytes>(expected.value));
        return;
    }

    const auto& actual_list = std::get<std::vector<Item>>(actual.value);
    const auto& expected_list = std::get<std::vector<Item>>(expected.value);
    ASSERT_EQ(actual_list.size(), expected_list.size());
    for (std::size_t i = 0; i < actual_list.size(); ++i) {
        SCOPED_TRACE(i);
        ExpectItemsEqual(actual_list[i], expected_list[i]);
    }
}

/// `lists` empty lists wrapped inside each other.
Bytes Nested(std::size_t lists) {
    Item item{std::vector<Item>{}};
    for (std::size_t i = 1; i < lists; ++i) {
        item = Item{std::vector<Item>{item}};
    }
    return encode(item);
}

} // namespace

// ---- Strings ----

TEST(RlpDecode, ValidStrings) {
    const std::vector<std::pair<Bytes, Bytes>> cases{
        {{0x00}, {0x00}},
        {{0x7f}, {0x7f}},
        {{0x80}, {}},
        {{0x81, 0x80}, {0x80}},
        {{0x82, 0x00, 0x00}, {0x00, 0x00}},
        {{0x82, 0x00, 0x01}, {0x00, 0x01}},
        {{0x83, 'd', 'o', 'g'}, {'d', 'o', 'g'}},
    };

    for (const auto& [input, expected] : cases) {
        SCOPED_TRACE(testing::PrintToString(input));
        const auto result = decode(input);
        ASSERT_TRUE(result.has_value());
        ExpectString(*result, expected);
    }
}

TEST(RlpDecode, StringLengthBoundaries) {
    // 55 is the last short form; 256 needs a two-byte length, 65536 three.
    for (const std::size_t size : {55u, 56u, 255u, 256u, 65536u}) {
        SCOPED_TRACE(size);
        const Bytes payload(size, 0x42);
        const auto result = decode(encode(Item{payload}));
        ASSERT_TRUE(result.has_value());
        ExpectString(*result, payload);
    }
}

TEST(RlpDecode, KnownAnswerStringHeaders) {
    const std::vector<std::pair<Bytes, Bytes>> cases{
        {{0xb7}, Bytes(55, 0x42)},                      // short form max
        {{0xb8, 0x38}, Bytes(56, 0x42)},                // 1-byte long length
        {{0xb8, 0xff}, Bytes(255, 0x42)},               // max 1-byte length
        {{0xb9, 0x01, 0x00}, Bytes(256, 0x42)},         // 2-byte length
        {{0xba, 0x01, 0x00, 0x00}, Bytes(65536, 0x42)}, // 3-byte length
    };

    for (const auto& [header, payload] : cases) {
        SCOPED_TRACE(testing::PrintToString(header));
        Bytes input = header;
        input.insert(input.end(), payload.begin(), payload.end());
        const auto result = decode(input);
        ASSERT_TRUE(result.has_value());
        ExpectString(*result, payload);
    }
}

// ---- Lists ----

TEST(RlpDecode, EmptyList) {
    const auto result = decode(Bytes{0xc0});
    ASSERT_TRUE(result.has_value());
    const auto* list = std::get_if<std::vector<Item>>(&result->value);
    ASSERT_NE(list, nullptr);
    EXPECT_TRUE(list->empty());
}

TEST(RlpDecode, NestedListKeepsStructureAndOrder) {
    // ["a", ["b", "c"]]
    const auto result = decode(Bytes{0xc4, 0x61, 0xc2, 0x62, 0x63});
    ASSERT_TRUE(result.has_value());

    const auto* outer = std::get_if<std::vector<Item>>(&result->value);
    ASSERT_NE(outer, nullptr);
    ASSERT_EQ(outer->size(), 2u);
    ExpectString((*outer)[0], {'a'});

    const auto* inner = std::get_if<std::vector<Item>>(&(*outer)[1].value);
    ASSERT_NE(inner, nullptr);
    ASSERT_EQ(inner->size(), 2u);
    ExpectString((*inner)[0], {'b'});
    ExpectString((*inner)[1], {'c'});
}

TEST(RlpDecode, LongList) {
    Bytes input{0xf8, 0x38};
    input.insert(input.end(), 56, 0x01);

    const auto result = decode(input);
    ASSERT_TRUE(result.has_value());
    const auto* list = std::get_if<std::vector<Item>>(&result->value);
    ASSERT_NE(list, nullptr);
    ASSERT_EQ(list->size(), 56u);
    for (const auto& child : *list) ExpectString(child, {0x01});
}

TEST(RlpDecode, ShortListLength55) {
    Bytes input{0xf7};
    input.insert(input.end(), 55, 0x01);

    const auto result = decode(input);
    ASSERT_TRUE(result.has_value());
    const auto* list = std::get_if<std::vector<Item>>(&result->value);
    ASSERT_NE(list, nullptr);
    ASSERT_EQ(list->size(), 55u);
    for (const auto& child : *list) ExpectString(child, {0x01});
}

TEST(RlpDecode, ListLength256KnownAnswer) {
    Bytes input{0xf9, 0x01, 0x00};
    for (int i = 0; i < 64; ++i) {
        input.insert(input.end(), {0x83, 0x63, 0x61, 0x74});
    }

    const auto result = decode(input);
    ASSERT_TRUE(result.has_value());
    const auto* list = std::get_if<std::vector<Item>>(&result->value);
    ASSERT_NE(list, nullptr);
    ASSERT_EQ(list->size(), 64u);
    for (const auto& child : *list) ExpectString(child, {'c', 'a', 't'});
}

TEST(RlpDecode, MixedEdgeChildrenInList) {
    // ["", [[]], 0x7f, 0x80]
    const auto result = decode(Bytes{0xc6, 0x80, 0xc1, 0xc0, 0x7f, 0x81, 0x80});
    ASSERT_TRUE(result.has_value());
    const auto* list = std::get_if<std::vector<Item>>(&result->value);
    ASSERT_NE(list, nullptr);
    ASSERT_EQ(list->size(), 4u);
    ExpectString((*list)[0], Bytes{});

    const auto* wrapper = std::get_if<std::vector<Item>>(&(*list)[1].value);
    ASSERT_NE(wrapper, nullptr);
    ASSERT_EQ(wrapper->size(), 1u);
    const auto* empty_list = std::get_if<std::vector<Item>>(&(*wrapper)[0].value);
    ASSERT_NE(empty_list, nullptr);
    EXPECT_TRUE(empty_list->empty());

    ExpectString((*list)[2], {0x7f});
    ExpectString((*list)[3], {0x80});
}

// ---- Truncated input ----

TEST(RlpDecode, InputTooShort) {
    const std::vector<Bytes> cases{
        {},                     // nothing at all
        {0x81},                 // string payload missing
        {0x82, 0x00},           // two-byte string payload cut off
        {0x83, 'd', 'o'},       // string payload cut off
        {0xc1},                 // list payload missing
        {0xb8},                 // length byte missing
        {0xb8, 0x38},           // long string header with no payload
        {0xb9, 0x01},           // half of a two-byte length
        {0xb9, 0x01, 0x00},     // two-byte length with no payload
        {0xb8, 0x38, 0x42},     // long string cut off
        {0xf8, 0x38},           // long list header with no payload
        {0xf9, 0x01},           // half of a two-byte list length
        {0xf8, 0x38, 0x01},     // long list cut off
        {0xc2, 0x81},           // list payload shorter than declared
        {0xc1, 0x81},           // child header present, child payload missing
        {0xc3, 0x01, 0x02},     // list payload shorter than declared
        {0xc1, 0x82},           // child overruns its list
        {0xc1, 0x82, 'a', 'b'}, // child may not borrow bytes after the list
        {0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // huge length
    };

    for (const auto& input : cases) {
        SCOPED_TRACE(testing::PrintToString(input));
        ExpectError(input, DecodeError::InputTooShort);
    }
}

// ---- Non-canonical input ----

TEST(RlpDecode, NonCanonical) {
    Bytes leading_zero{0xb9, 0x00, 0x38};
    leading_zero.insert(leading_zero.end(), 56, 0x42);

    Bytes long_string_55{0xb8, 0x37};
    long_string_55.insert(long_string_55.end(), 55, 0x42);

    Bytes long_list_55{0xf8, 0x37};
    long_list_55.insert(long_list_55.end(), 55, 0x01);

    Bytes leading_zero_list{0xf9, 0x00, 0x38};
    leading_zero_list.insert(leading_zero_list.end(), 56, 0x01);

    const std::vector<Bytes> cases{
        {0x81, 0x00},       // should be just 00
        {0x81, 0x7f},       // should be just 7f
        {0xc2, 0x81, 0x01}, // same mistake inside a list
        leading_zero,
        leading_zero_list,
        {0xb8, 0x00},              // leading zero single-byte length
        {0xf8, 0x00},              // leading zero single-byte list length
        {0xb9, 0x00, 0x01},        // leading zero two-byte length
        {0xb8, 0x01, 0x00},        // long string form for length 1
        {0xf8, 0x01, 0xc0},        // long list form for length 1
        long_string_55,            // should use short form
        long_list_55,              // should use short form
        {0xc3, 0xc2, 0x81, 0x01},  // non-canonical child nested deeper
    };

    for (const auto& input : cases) {
        SCOPED_TRACE(testing::PrintToString(input));
        ExpectError(input, DecodeError::NonCanonical);
    }
}

// ---- Trailing bytes ----

TEST(RlpDecode, TrailingBytes) {
    Bytes long_with_trailing{0xb8, 0x38};
    long_with_trailing.insert(long_with_trailing.end(), 56, 0x42);
    long_with_trailing.push_back(0x00);

    const std::vector<Bytes> cases{
        {0x01, 0x02},
        {0x01, 0x81}, // trailing bytes are not decoded, just rejected
        {0x80, 0x00},
        {0x83, 'd', 'o', 'g', 0x00},
        {0xc0, 0xc0},
        long_with_trailing,
    };

    for (const auto& input : cases) {
        SCOPED_TRACE(testing::PrintToString(input));
        ExpectError(input, DecodeError::TrailingBytes);
    }
}

TEST(RlpDecode, FirstItemErrorTakesPrecedenceOverTrailingBytes) {
    ExpectError(Bytes{0x81, 0x00, 0xff}, DecodeError::NonCanonical);
    ExpectError(Bytes{0xc1, 0x81, 0xff}, DecodeError::InputTooShort);
}

// ---- Depth limit ----

TEST(RlpDecode, AcceptsMaximumDepth) {
    // Outermost list is depth 0, so 65 lists reach depth 64.
    EXPECT_TRUE(decode(Nested(65)).has_value());
}

TEST(RlpDecode, RejectsBeyondMaximumDepth) {
    ExpectError(Nested(66), DecodeError::TooDeep);
}

// ---- Round-trips and randomized inputs ----

TEST(RlpDecode, RoundTripsAllShapes) {
    std::vector<Item> short_list{
        Item{Bytes{0x01}},
        Item{Bytes{0x02}},
        Item{Bytes{0x03}},
    };
    std::vector<Item> long_list(56, Item{Bytes{0x01}});
    std::vector<Item> multi_byte_children(100, Item{Bytes{'c', 'a', 't'}});
    std::vector<Item> nested{
        Item{Bytes{'a'}},
        Item{std::vector<Item>{Item{Bytes{'b'}}, Item{Bytes{'c'}}}},
    };
    std::vector<Item> mixed{
        Item{Bytes{}},
        Item{std::vector<Item>{}},
        Item{Bytes{0x7f}},
        Item{Bytes{0x80}},
    };
    std::vector<Item> long_child_list{
        Item{Bytes(56, 0x42)},
        Item{Bytes{0x01}},
    };

    const std::vector<Item> items{
        Item{Bytes{}},
        Item{Bytes{0x00}},
        Item{Bytes{0x7f}},
        Item{Bytes{0x80}},
        Item{Bytes{0x00, 0x01}},
        Item{Bytes(55, 0x42)},
        Item{Bytes(56, 0x42)},
        Item{Bytes(255, 0x42)},
        Item{Bytes(256, 0x42)},
        Item{Bytes(65536, 0x42)},
        Item{std::vector<Item>{}},
        Item{short_list},
        Item{long_list},
        Item{multi_byte_children},
        Item{nested},
        Item{mixed},
        Item{long_child_list},
    };

    for (std::size_t i = 0; i < items.size(); ++i) {
        SCOPED_TRACE(i);
        const Bytes encoded = encode(items[i]);
        const auto decoded = decode(encoded);
        ASSERT_TRUE(decoded.has_value());
        ExpectItemsEqual(*decoded, items[i]);
    }
}

TEST(RlpDecode, RandomInputDecodesCanonicallyOrFails) {
    std::uint64_t state = 0x9e3779b97f4a7c15ULL;
    auto next = [&state]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return state;
    };

    for (int i = 0; i < 2000; ++i) {
        const auto len = static_cast<std::size_t>(next() % 65);
        Bytes input(len);
        for (auto& byte : input) {
            byte = static_cast<std::uint8_t>(next() >> 56);
        }
        SCOPED_TRACE(testing::PrintToString(input));
        const auto result = decode(input);
        if (result.has_value()) {
            // Only canonical encodings are accepted, so re-encoding must
            // reproduce the exact input bytes.
            EXPECT_EQ(encode(*result), input);
        }
    }
}

TEST(RlpDecode, MutatedValidInputDecodesCanonicallyOrFails) {
    std::vector<Bytes> corpus;
    corpus.push_back(encode(Item{Bytes{}}));
    corpus.push_back(encode(Item{Bytes{0x00}}));
    corpus.push_back(encode(Item{Bytes{0x7f}}));
    corpus.push_back(encode(Item{Bytes{0x80}}));
    corpus.push_back(encode(Item{Bytes{'d', 'o', 'g'}}));
    corpus.push_back(encode(Item{std::vector<Item>{}}));
    corpus.push_back(encode(Item{std::vector<Item>{
        Item{Bytes{'a'}},
        Item{std::vector<Item>{Item{Bytes{'b'}}, Item{Bytes{'c'}}}},
    }}));
    corpus.push_back(encode(Item{Bytes(55, 0x42)}));
    corpus.push_back(encode(Item{Bytes(56, 0x42)}));
    corpus.push_back(encode(Item{Bytes(256, 0x42)}));
    corpus.push_back(encode(Item{std::vector<Item>(56, Item{Bytes{0x01}})}));
    corpus.push_back(encode(Item{std::vector<Item>(64, Item{Bytes{'c', 'a', 't'}})}));

    std::uint64_t state = 0xd1b54a32d192ed03ULL;
    auto next = [&state]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return state;
    };
    auto below = [&next](std::size_t bound) {
        return static_cast<std::size_t>(next() % bound);
    };

    for (int i = 0; i < 5000; ++i) {
        Bytes input = corpus[below(corpus.size())];
        const std::size_t mutations = 1 + below(3);
        for (std::size_t m = 0; m < mutations; ++m) {
            switch (below(6)) {
            case 0: // flip one bit
                if (!input.empty()) {
                    input[below(input.size())] ^=
                        static_cast<std::uint8_t>(1U << below(8));
                }
                break;
            case 1: // overwrite one byte
                if (!input.empty()) {
                    input[below(input.size())] =
                        static_cast<std::uint8_t>(next() >> 56);
                }
                break;
            case 2: // insert one byte
                if (input.size() < 512) {
                    input.insert(
                        input.begin() + static_cast<std::ptrdiff_t>(below(input.size() + 1)),
                        static_cast<std::uint8_t>(next() >> 56));
                }
                break;
            case 3: // erase one byte
                if (!input.empty()) {
                    input.erase(
                        input.begin() + static_cast<std::ptrdiff_t>(below(input.size())));
                }
                break;
            case 4: // truncate
                if (!input.empty()) input.resize(below(input.size()));
                break;
            default: // append random bytes
                if (input.size() < 512) {
                    const auto count = 1 + below(4);
                    for (std::size_t j = 0; j < count; ++j) {
                        input.push_back(static_cast<std::uint8_t>(next() >> 56));
                    }
                }
                break;
            }
        }

        SCOPED_TRACE(testing::PrintToString(input));
        const auto result = decode(input);
        if (result.has_value()) {
            EXPECT_EQ(encode(*result), input);
        }
    }
}

#if SIZE_MAX == UINT32_MAX
TEST(RlpDecode, RejectsLengthWiderThanSizeT) {
    // 0xbf requests 8 length bytes; on 32-bit size_t only 4 can fit.
    ExpectError(
        Bytes{0xbf, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        DecodeError::InputTooShort);
}
#endif