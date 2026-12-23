cmake_minimum_required(VERSION 3.16)
project(secnet_android_example LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Point SECNET_SOURCE_DIR at a secnet checkout, or provide a prebuilt
# libsecnet via SECNET_INCLUDE_DIR + SECNET_LIBRARY.
if(SECNET_SOURCE_DIR)
    add_subdirectory("${SECNET_SOURCE_DIR}" secnet_build EXCLUDE_FROM_ALL)
    set(SECNET_TARGET secnet)
else()
    find_library(SECNET_LIBRARY NAMES secnet REQUIRED)
    find_path(SECNET_INCLUDE_DIR secnet/secnet.h REQUIRED)
endif()

if(SECNET_WITH_TLS)
    set(SECNET_ANDROID_TLS_DEF SECNET_ANDROID_TLS)
else()
    set(SECNET_ANDROID_TLS_DEF "")
endif()

add_library(secnet_android STATIC main.c)
if(SECNET_ANDROID_TLS_DEF)
    target_compile_definitions(secnet_android PRIVATE ${SECNET_ANDROID_TLS_DEF})
endif()
if(SECNET_TARGET)
    target_link_libraries(secnet_android PRIVATE ${SECNET_TARGET})
else()
    target_include_directories(secnet_android PRIVATE ${SECNET_INCLUDE_DIR})
    target_link_libraries(secnet_android PRIVATE ${SECNET_LIBRARY})
endif()
target_link_libraries(secnet_android PRIVATE android log)

# Optional console executable for `adb shell`/emulator testing on rooted or
# debuggable images (executables are not packaged in APKs).
add_executable(secnet_android_check main.c)
target_compile_definitions(secnet_android_check PRIVATE SECNET_ANDROID_CONSOLE)
if(SECNET_ANDROID_TLS_DEF)
    target_compile_definitions(secnet_android_check PRIVATE ${SECNET_ANDROID_TLS_DEF})
endif()
if(SECNET_TARGET)
    target_link_libraries(secnet_android_check PRIVATE ${SECNET_TARGET})
else()
    target_include_directories(secnet_android_check PRIVATE ${SECNET_INCLUDE_DIR})
    target_link_libraries(secnet_android_check PRIVATE ${SECNET_LIBRARY})
endif()
target_link_libraries(secnet_android_check PRIVATE log)
