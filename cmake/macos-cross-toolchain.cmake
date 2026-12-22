# macOS cross-compilation toolchain (Darwin targets) using a locally available
# Apple MacOSX.sdk and an LLVM clang + ld64.lld linker.
#
# Required environment variables:
#   MACOS_SDK_DIR   path to MacOSX.sdk (e.g. ~/Documents/Apps/Apple/osxcross/target/SDK/MacOSX.sdk)
#   MACOS_CLANG     path to a clang that supports --target=<arch>-apple-macos11
#   MACOS_LLD       path to ld64.lld (Mach-O linker)
# Optional:
#   MACOS_ARCH      x86_64 (default) or arm64
#   MACOS_MIN_VER   deployment target (default 11.0)
#
# Usage:
#   cmake -S . -B build-macos -DCMAKE_TOOLCHAIN_FILE=cmake/macos-cross-toolchain.cmake \
#         -DMACOS_ARCH=x86_64 -DSECNET_WITH_TLS=OFF -DSECNET_HASH_USE_OPENSSL=OFF
set(CMAKE_SYSTEM_NAME Darwin)
if(NOT MACOS_ARCH)
  set(MACOS_ARCH "x86_64")
endif()
if(NOT MACOS_MIN_VER)
  set(MACOS_MIN_VER "11.0")
endif()
if(NOT DEFINED MACOS_SDK_DIR)
  set(MACOS_SDK_DIR "$ENV{MACOS_SDK_DIR}")
endif()
if(NOT DEFINED MACOS_CLANG)
  set(MACOS_CLANG "$ENV{MACOS_CLANG}")
endif()
if(NOT DEFINED MACOS_LLD)
  set(MACOS_LLD "$ENV{MACOS_LLD}")
endif()
if(NOT MACOS_SDK_DIR OR NOT MACOS_CLANG OR NOT MACOS_LLD)
  message(FATAL_ERROR "MACOS_SDK_DIR, MACOS_CLANG and MACOS_LLD are required")
endif()
set(CMAKE_SYSTEM_PROCESSOR "${MACOS_ARCH}")
set(CMAKE_C_COMPILER "${MACOS_CLANG}")
set(CMAKE_C_COMPILER_TARGET "${MACOS_ARCH}-apple-macos11")
set(CMAKE_CXX_COMPILER "${MACOS_CLANG}")
set(CMAKE_CXX_COMPILER_TARGET "${MACOS_ARCH}-apple-macos11")
set(CMAKE_OSX_SYSROOT "${MACOS_SDK_DIR}")
set(CMAKE_OSX_ARCHITECTURES "${MACOS_ARCH}")
set(CMAKE_OSX_DEPLOYMENT_TARGET "${MACOS_MIN_VER}")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-fuse-ld=${MACOS_LLD} -Wl,-platform_version,macos,${MACOS_MIN_VER},${MACOS_MIN_VER}")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-fuse-ld=${MACOS_LLD} -Wl,-platform_version,macos,${MACOS_MIN_VER},${MACOS_MIN_VER}")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "-fuse-ld=${MACOS_LLD} -Wl,-platform_version,macos,${MACOS_MIN_VER},${MACOS_MIN_VER}")
set(CMAKE_FIND_ROOT_PATH "${MACOS_SDK_DIR}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
