add_library(tx STATIC src/tx.cpp)

target_include_directories(tx
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_compile_features(tx PUBLIC cxx_std_23)
target_link_libraries(tx
  PUBLIC
    primitives
    intx::intx
  PRIVATE
    rlp
    crypto
)
ceth_apply_warnings(tx)

if(BUILD_TESTING)
  include(GoogleTest)

  add_executable(tx_test tests/tx_test.cpp)
  ceth_apply_warnings(tx_test)
  target_link_libraries(tx_test PRIVATE GTest::gtest_main tx intx::intx rlp libsecp256k1::secp256k1)
  target_compile_definitions(tx_test PRIVATE
    TX_TEST_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures"
  )
  gtest_discover_tests(tx_test)
endif()
