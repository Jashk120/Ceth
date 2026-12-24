# Tests subdirectory. Each test executable is one CTest entry (or a few,
# via gtest_discover_tests). Pattern: one source file per dependency area
# so you can see at a glance which library broke.

include(GoogleTest)

function(ceth_add_test name)
  add_executable(${name} ${ARGN})
  target_compile_options(${name} PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast>
    $<$<COMPILE_LANG_AND_ID:CXX,Clang>:-Wconditional-uninitialized -Werror>
  )
  gtest_discover_tests(${name})
endfunction()

ceth_add_test(smoke_deps_test smoke_deps_test.cpp)
target_link_libraries(smoke_deps_test PRIVATE
  GTest::gtest_main
  intx::intx
  libsecp256k1::secp256k1
  ethash::keccak
  ceth_types
)

ceth_add_test(rlp_test rlp_test.cpp)
target_link_libraries(rlp_test PRIVATE GTest::gtest_main ceth_types)
