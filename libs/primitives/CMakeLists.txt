add_library(primitives INTERFACE)

target_include_directories(primitives
  INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_compile_features(primitives INTERFACE cxx_std_23)
target_link_libraries(primitives
  INTERFACE
    intx::intx
)

if(BUILD_TESTING)
  include(GoogleTest)

  add_executable(be_test tests/be_test.cpp)
  ceth_apply_warnings(be_test)
  target_link_libraries(be_test PRIVATE GTest::gtest_main primitives)
  gtest_discover_tests(be_test)
endif()
