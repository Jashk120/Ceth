add_library(rlp STATIC src/rlp.cpp)

target_include_directories(rlp
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_compile_features(rlp PUBLIC cxx_std_23)
ceth_apply_warnings(rlp)

if(BUILD_TESTING)
  include(GoogleTest)

  add_executable(rlp_test tests/rlp_test.cpp)
  ceth_apply_warnings(rlp_test)
  target_link_libraries(rlp_test PRIVATE GTest::gtest_main rlp)
  gtest_discover_tests(rlp_test)
endif()
