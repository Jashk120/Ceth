# CETH — learning Ethereum execution client (skeleton only, no client logic yet).
#
# If you are coming from Cargo, think of this file as Cargo.toml + build.rs +
# the workspace layout, all in one. CMake is generator-driven: you configure
# once (pick a preset, which chooses compiler flags / build type / vcpkg
# toolchain), then `cmake --build` just runs the generated build files.
# Targets declared here (libraries, executables) are the equivalent of
# Cargo package/bin/lib targets; `target_link_libraries` is the `dependencies`
# list, resolved by find_package() against what vcpkg installed.

cmake_minimum_required(VERSION 3.25)

project(ceth VERSION 0.1.0 LANGUAGES C CXX)

# vcpkg manifest mode installs the dependencies listed in vcpkg.json into
# vcpkg_installed/ when CMAKE_TOOLCHAIN_FILE points at vcpkg.cmake. The
# presets in CMakePresets.json already set that variable; if you configure
# by hand, pass it yourself, e.g.:
#   cmake -B build/debug --preset debug -DCMAKE_TOOLCHAIN_FILE=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF) # -std=c++23, not -std=gnu++23
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(CTest) # defines BUILD_TESTING (default ON) and enables `ctest`

# --- Dependencies -----------------------------------------------------------
find_package(GTest REQUIRED)
find_package(intx REQUIRED)
find_package(libsecp256k1 REQUIRED)

# ethash: the pinned vcpkg baseline (4a8137c3...) has no ethash port, so
# fetch chfast/ethash instead — pinned to release tag v1.1.0's commit.
# ETHASH_BUILD_ETHASH=OFF builds only the ethash::keccak target (Keccak-256),
# not the Ethash PoW library. See README.md. Bump GIT_TAG deliberately.
include(FetchContent)
FetchContent_Declare(
  ethash
  GIT_REPOSITORY https://github.com/chfast/ethash.git
  GIT_TAG 83bd5ad51acf7d7fdba215347cc805d51a194d2b # v1.1.0
  GIT_SHALLOW TRUE
)
set(ETHASH_BUILD_ETHASH OFF CACHE BOOL "" FORCE)
set(ETHASH_TESTING OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(ethash)

# --- Our code ---------------------------------------------------------------
add_library(ceth_types src/types/rlp.cpp)
target_include_directories(ceth_types PUBLIC src)
# Strict warnings apply to our targets only, never to vcpkg/FetchContent deps.
target_compile_options(ceth_types PRIVATE
  $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast>
  $<$<COMPILE_LANG_AND_ID:CXX,Clang>:-Wconditional-uninitialized -Werror>
)

# A tiny executable so there is always something runnable in the skeleton.
# It prints std::print/std::expected working — a toolchain smoke check,
# not client logic.
add_executable(ceth src/main.cpp)
target_compile_options(ceth PRIVATE
  $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast>
  $<$<COMPILE_LANG_AND_ID:CXX,Clang>:-Wconditional-uninitialized -Werror>
)
target_link_libraries(ceth PRIVATE ceth_types)

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
