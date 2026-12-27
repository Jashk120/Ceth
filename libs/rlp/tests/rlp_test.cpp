/// @file rlp_test.cpp
/// @brief Unit tests for the RLP encoder.

#include <gtest/gtest.h>
#include "rlp.hpp"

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