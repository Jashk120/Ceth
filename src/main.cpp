// Skeleton entry point. No client logic yet — this only proves the
// toolchain (C++23 std::print + std::expected) works end to end.
#include <expected>
#include <print>
#include <string>

auto main() -> int {
  std::expected<int, std::string> value = 42;
  if (!value) {
    std::println(stderr, "unexpected: {}", value.error());
    return 1;
  }
  std::println("ceth skeleton ok: {}", *value);
  return 0;
}
