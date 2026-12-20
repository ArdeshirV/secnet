cmake_minimum_required(VERSION 3.16)
project(secnet_consumer LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(secnet CONFIG REQUIRED)

add_executable(secnet_consumer main.c)
target_link_libraries(secnet_consumer PRIVATE secnet::secnet)
target_compile_options(secnet_consumer PRIVATE -Wall -Wextra -Wpedantic)
