cmake_minimum_required(VERSION 3.16)
project(secnet_consumer_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(secnet CONFIG REQUIRED)

add_executable(secnet_consumer_cpp main.cpp)
target_link_libraries(secnet_consumer_cpp PRIVATE secnet::secnet)
target_compile_options(secnet_consumer_cpp PRIVATE -Wall -Wextra -Wpedantic -Werror)
