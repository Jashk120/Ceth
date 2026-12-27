/// @file rlp.cpp
/// @brief Recursive Length Prefix (RLP) encoder and decoder implementation.

#include <rlp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace rlp {
namespace {

/// @brief Maximum list nesting depth accepted by the decoder.
constexpr std::size_t kMaxDepth = 64;

/// @brief Append only the RLP header for a payload of `len` bytes.
///
/// @param out  Destination buffer.
/// @param len  Payload size in bytes.
/// @param base Prefix base: 0x80 for strings, 0xc0 for lists.
///
/// Short form (len <= 55): one byte, `base + len`.
/// Long form (len > 55): header byte `base + 55 + n`, followed by the
/// big-endian encoding of `len` in `n` bytes.
void append_header(Bytes& out, std::size_t len, std::uint8_t base) {
    if (len <= 55) {
        out.push_back(static_cast<std::uint8_t>(base + len));
        return;
    }

    // Encode the length big-endian into the tail of `be`; `n` counts how
    // many low-order bytes are meaningful.
    std::array<std::uint8_t, sizeof(std::size_t)> be{};
    std::size_t n = 0;
    for (auto v = len; v != 0; v >>= 8) {
        be[be.size() - ++n] = static_cast<std::uint8_t>(v & 0xff);
    }

    out.push_back(static_cast<std::uint8_t>(base + 55 + n));
    out.insert(
        out.end(),
        be.end() - static_cast<std::ptrdiff_t>(n),
        be.end()
    );
}

/// @brief Read a long-form length field and advance `in` past it.
///
/// @param in    Remaining input, after the header byte was consumed.
/// @param count Number of big-endian length bytes to read.
/// @return Decoded payload length, or an error on truncated or non-canonical input.
std::expected<std::size_t, DecodeError> read_long_length(
    std::span<const std::uint8_t>& in, std::size_t count) {
    if (count > in.size()) return std::unexpected(DecodeError::InputTooShort);
    if (in[0] == 0) return std::unexpected(DecodeError::NonCanonical);

    // A width above size_t cannot be represented; combined with the
    // leading-zero check, it would always overflow size_t.
    if (count > sizeof(std::size_t)) {
        return std::unexpected(DecodeError::InputTooShort);
    }

    std::size_t len = 0; // count is at most sizeof(size_t) here
    for (const auto byte : in.first(count)) len = (len << 8) | byte;
    in = in.subspan(count);

    if (len <= 55) return std::unexpected(DecodeError::NonCanonical);
    return len;
}

/// @brief Decode one RLP item from `in`, advancing `in` past its bytes.
///
/// @param in    Remaining input buffer.
/// @param depth Current list nesting depth (checked against kMaxDepth).
/// @return Decoded item, or a DecodeError describing the failure.
std::expected<Item, DecodeError> decode_one(
    std::span<const std::uint8_t>& in, std::size_t depth) {
    if (depth > kMaxDepth) return std::unexpected(DecodeError::TooDeep);
    if (in.empty()) return std::unexpected(DecodeError::InputTooShort);

    const std::uint8_t prefix = in[0];
    in = in.subspan(1);

    // A single byte in [0x00, 0x7f] encodes itself.
    if (prefix <= 0x7f) return Item{Bytes{prefix}};

    const bool is_list = prefix >= 0xc0;
    auto len = static_cast<std::size_t>(prefix - (is_list ? 0xc0 : 0x80));
    if (len > 55) {
        const auto long_len = read_long_length(in, len - 55);
        if (!long_len) return std::unexpected(long_len.error());
        len = *long_len;
    }
    if (len > in.size()) return std::unexpected(DecodeError::InputTooShort);

    auto payload = in.first(len);
    in = in.subspan(len);

    if (!is_list) {
        // A single byte below 0x80 must use the single-byte form.
        if (len == 1 && payload[0] < 0x80) {
            return std::unexpected(DecodeError::NonCanonical);
        }
        return Item{Bytes(payload.begin(), payload.end())};
    }

    std::vector<Item> children;
    while (!payload.empty()) {
        auto child = decode_one(payload, depth + 1);
        if (!child) return std::unexpected(child.error());
        children.push_back(std::move(*child));
    }
    return Item{std::move(children)};
}
} // namespace

/// @brief Encode an Item into canonical RLP bytes.
/// @param item Item to encode (byte string or list).
/// @return RLP-encoded bytes.
Bytes encode(const Item& item) {
    Bytes out;

    if (const auto* bytes = std::get_if<Bytes>(&item.value)) {
        // A lone byte below 0x80 is its own encoding; everything else gets
        // a string header.
        if (!(bytes->size() == 1 && bytes->front() < 0x80)) {
            append_header(out, bytes->size(), 0x80);
        }
        out.insert(out.end(), bytes->begin(), bytes->end());
        return out;
    }

    Bytes payload;
    for (const auto& child : std::get<std::vector<Item>>(item.value)) {
        const Bytes encoded = encode(child);
        payload.insert(payload.end(), encoded.begin(), encoded.end());
    }

    append_header(out, payload.size(), 0xc0);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

/// @brief Decode exactly one canonical RLP item from `input`.
/// @param input Complete RLP-encoded input; trailing bytes are rejected.
/// @return Decoded item, or a DecodeError describing the failure.
std::expected<Item, DecodeError> decode(std::span<const std::uint8_t> input) {
    auto item = decode_one(input, 0);
    if (item && !input.empty()) {
        return std::unexpected(DecodeError::TrailingBytes);
    }
    return item;
}
} // namespace rlp
