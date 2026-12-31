add_library(crypto STATIC src/crypto.cpp)

target_include_directories(crypto
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_compile_features(crypto PUBLIC cxx_std_23)
target_link_libraries(crypto
  PUBLIC
    primitives
  PRIVATE
    ethash::keccak
    libsecp256k1::secp256k1
)
ceth_apply_warnings(crypto)

if(BUILD_TESTING)
  include(GoogleTest)

  add_executable(crypto_test tests/crypto_test.cpp)
  ceth_apply_warnings(crypto_test)
  target_link_libraries(crypto_test PRIVATE
    GTest::gtest_main
    crypto
    libsecp256k1::secp256k1
  )
  gtest_discover_tests(crypto_test)
endif()
