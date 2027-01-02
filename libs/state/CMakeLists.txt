add_library(state STATIC src/state.cpp)

target_include_directories(state
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_compile_features(state PUBLIC cxx_std_23)
target_link_libraries(state
  PUBLIC
    primitives
  PRIVATE
    crypto
)
ceth_apply_warnings(state)

if(BUILD_TESTING)
  include(GoogleTest)

  add_executable(state_test tests/state_test.cpp)
  ceth_apply_warnings(state_test)
  target_link_libraries(state_test PRIVATE
    GTest::gtest_main
    state
    crypto
  )
  gtest_discover_tests(state_test)
endif()
