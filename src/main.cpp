/// @file main.cpp
/// @brief Skeleton entry point: verifies the C++23 toolchain works end to end.
///
/// No client logic yet — this only proves std::print and std::expected
/// compile, link, and run.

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
