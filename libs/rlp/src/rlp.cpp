#include <rlp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace rlp {
namespace {
    // <summary>
    // Writes the RLP length header only (not the payload) into `out`.
    // Short (len <= 55): single byte `base + len` (e.g. 0x80 + 5 = 0x85).
    // Long (len > 55): `base + 55 + n`, then the `n` big-endian bytes of
    // `len` (e.g. len=300, string: B9 01 2C). Full trace: rlp-notes.md.
    // basically adds the header at the start of out, where for a short
    // string the header is just 0x80 + len.
    // </summary>
    void append_header(Bytes& out, std::size_t len, std::uint8_t base) {

        // Short: payload is small, so the length itself fits inside the
        // single header byte — nothing else needed, we are done.
        if (len <= 55) {
            out.push_back(static_cast<std::uint8_t>(base + len));
            return;
        }

        // Long: payload bigger than 55, so one byte cannot hold the length.
        // First convert the length itself into bytes, big-endian.
        std::array<std::uint8_t, sizeof(std::size_t)> be{};

        // `n` counts how many bytes are needed to write down `len`.
        // e.g. 300 = 0x012C needs 2 bytes, so n will end up as 2.
        std::size_t n = 0;

        // Compare v with 0xff (11111111) so only the lowest byte of v
        // survives — everything above it gets zeroed out. Then we store
        // that byte at the end of `be` and shift v right, dropping the
        // byte we just converted and moving to the next one. Storing
        // right-to-left like this is why the result reads big-endian.
        for (auto v = len; v != 0; v >>= 8) {
            be[be.size() - ++n] =
                static_cast<std::uint8_t>(v & 0xff);
        }

        // Now write the long-family header: next `n` bytes are the length
        // (e.g. 0x80 + 55 + 2 = 0xB9 for a string of length 300).
        out.push_back(
            static_cast<std::uint8_t>(base + 55 + n)
        );

        // Copy only the meaningful `n` length bytes from `be`; the leading
        // zeros at the front of the array are padding, skip them.
        out.insert(
            out.end(),
            be.end() - static_cast<std::ptrdiff_t>(n),
            be.end()
        );
    }
    constexpr std::size_t kMaxDepth = 64;
    
    std::expected<std::size_t, DecodeError> read_long_length(
        std::span<const std::uint8_t>& in, std::size_t count) {
    
        if (count > in.size()) return std::unexpected(DecodeError::InputTooShort);
        if (in[0] == 0) return std::unexpected(DecodeError::NonCanonical);

        // A length wider than size_t cannot fit in the input buffer. The
        // canonical check above guarantees in[0] != 0, so any extra leading
        // byte makes the value >= 2^(8 * sizeof(size_t)) > SIZE_MAX.
        if (count > sizeof(std::size_t)) {
            return std::unexpected(DecodeError::InputTooShort);
        }

        std::size_t len = 0;  // count is at most sizeof(size_t) here
        for (const auto byte : in.first(count)) len = (len << 8) | byte;
        in = in.subspan(count);
    
        if (len <= 55) return std::unexpected(DecodeError::NonCanonical);
        return len;
    }
    
    std::expected<Item, DecodeError> decode_one(
        std::span<const std::uint8_t>& in, std::size_t depth) {
        if (depth > kMaxDepth) return std::unexpected(DecodeError::TooDeep);
        if (in.empty()) return std::unexpected(DecodeError::InputTooShort);
    
        const std::uint8_t prefix = in[0];
        in = in.subspan(1);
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

// Encodes an Item into RLP bytes.
// An Item can be either a byte string or a list of other Items.
Bytes encode(const Item& item) {
    Bytes out;

    // CASE 1: Item contains a byte string.
    if (const auto* bytes = std::get_if<Bytes>(&item.value)) {

        // A single byte below 0x80 is already its own RLP encoding.
        // Otherwise, add a string header describing the payload length.
        if (!(bytes->size() == 1 && bytes->front() < 0x80)) {
            append_header(out, bytes->size(), 0x80);
        }

        // Append the actual bytes after the header.
        out.insert(out.end(), bytes->begin(), bytes->end());
        return out;
    }

    // CASE 2: Item contains a list of child Items.
    Bytes payload;

    // Encode each child individually and collect their RLP bytes.
    for (const auto& child : std::get<std::vector<Item>>(item.value)) {
        const Bytes encoded = encode(child);
        payload.insert(payload.end(), encoded.begin(), encoded.end());
    }

    // Add a list header describing the total encoded payload size.
    append_header(out, payload.size(), 0xc0);

    // Append all encoded children after the list header.
    out.insert(out.end(), payload.begin(), payload.end());

    return out;
}




std::expected<Item, DecodeError> decode(std::span<const std::uint8_t> input) {
    auto item = decode_one(input, 0);
    if (item && !input.empty()) {
        return std::unexpected(DecodeError::TrailingBytes);
    }


    return item;
}
} // namespace rlp
