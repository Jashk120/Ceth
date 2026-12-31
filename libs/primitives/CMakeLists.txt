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
