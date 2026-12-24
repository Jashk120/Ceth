#include "types/rlp.hpp"

namespace ceth::rlp {

auto encode_string(std::span<const std::uint8_t> /*data*/)
    -> std::expected<std::vector<std::uint8_t>, Error> {
  // TODO: implement RLP string encoding (0x80 + len for len < 56, etc.).
  return std::unexpected(Error::kNotImplemented);
}

} // namespace ceth::rlp
