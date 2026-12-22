cmake_minimum_required(VERSION 3.16)
project(secnet VERSION 1.0.1 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(SECNET_BUILD_TESTS "Build secnet tests" ON)
option(SECNET_BUILD_FUZZ "Build libFuzzer harnesses (requires Clang)" OFF)
option(SECNET_BUILD_SHARED "Build shared library" ON)
option(SECNET_ENABLE_SANITIZERS "Enable ASan/UBSan for tests" OFF)
option(SECNET_WITH_TLS "Enable TLS 1.3 transport via OpenSSL 3.x" ON)
option(SECNET_BUILD_CLI "Build the secnet command-line executable" ON)

add_library(secnet_objects OBJECT
    src/core/context.c
    src/core/error.c
    src/core/time.c
    src/transport/connection.c
    src/transport/frame.c
    src/transport/tls.c
    src/core/peer.c
    src/core/transfer.c
    src/core/file.c
    src/core/file_async.c
    src/core/discovery.c
    src/core/relay.c
    src/core/hash.c
)
if(WIN32)
    target_sources(secnet_objects PRIVATE src/transport/socket_windows.c)
    target_link_libraries(secnet_objects PUBLIC ws2_32)
else()
    target_sources(secnet_objects PRIVATE src/transport/socket_posix.c)
endif()
target_include_directories(secnet_objects PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
    $<INSTALL_INTERFACE:include>
)
target_compile_definitions(secnet_objects PRIVATE SECNET_BUILDING)
if(NOT MSVC AND NOT WIN32)
    target_compile_options(secnet_objects PRIVATE -fvisibility=hidden)
endif()
if(CMAKE_CROSSCOMPILING)
    option(SECNET_HASH_USE_OPENSSL "Use OpenSSL for SHA-256/HMAC when TLS is disabled" OFF)
else()
    option(SECNET_HASH_USE_OPENSSL "Use OpenSSL for SHA-256/HMAC when TLS is disabled" ON)
endif()
if(SECNET_WITH_TLS)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto)
    target_compile_definitions(secnet_objects PRIVATE SECNET_WITH_TLS SECNET_USE_OPENSSL)
    target_include_directories(secnet_objects PRIVATE ${OPENSSL_INCLUDE_DIR})
    set(SECNET_HASH_OPENSSL ON)
elseif(SECNET_HASH_USE_OPENSSL)
    find_package(OpenSSL 3.0 QUIET COMPONENTS Crypto)
    if(OpenSSL_FOUND)
        target_compile_definitions(secnet_objects PRIVATE SECNET_USE_OPENSSL)
        target_include_directories(secnet_objects PRIVATE ${OPENSSL_INCLUDE_DIR})
        set(SECNET_HASH_OPENSSL ON)
    else()
        set(SECNET_HASH_OPENSSL OFF)
    endif()
else()
    set(SECNET_HASH_OPENSSL OFF)
endif()
if(MSVC)
    target_compile_options(secnet_objects PRIVATE /W4)
else()
    target_compile_options(secnet_objects PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
set_target_properties(secnet_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
    target_compile_options(secnet_objects PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

add_library(secnet STATIC $<TARGET_OBJECTS:secnet_objects>)
if(SECNET_HASH_OPENSSL)
    target_link_libraries(secnet PUBLIC OpenSSL::Crypto)
endif()
if(SECNET_WITH_TLS)
    target_link_libraries(secnet PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()
if(WIN32)
    target_link_libraries(secnet PUBLIC ws2_32)
endif()
set_target_properties(secnet PROPERTIES OUTPUT_NAME secnet)
target_include_directories(secnet PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
if(SECNET_BUILD_SHARED)
    add_library(secnet_shared SHARED $<TARGET_OBJECTS:secnet_objects>)
    set_target_properties(secnet_shared PROPERTIES
        OUTPUT_NAME secnet
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
    )
    target_compile_definitions(secnet_shared PUBLIC SECNET_SHARED)
    target_include_directories(secnet_shared PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    )
    if(SECNET_HASH_OPENSSL)
        target_link_libraries(secnet_shared PUBLIC OpenSSL::Crypto)
    endif()
    if(SECNET_WITH_TLS)
        target_link_libraries(secnet_shared PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(WIN32)
        target_link_libraries(secnet_shared PUBLIC ws2_32)
    endif()
    if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
        target_link_options(secnet_shared PRIVATE -fsanitize=address,undefined)
    endif()
endif()

if(SECNET_BUILD_CLI)
    add_executable(secnet_cli cli/main.c)
    set_target_properties(secnet_cli PROPERTIES OUTPUT_NAME secnet)
    target_link_libraries(secnet_cli PRIVATE secnet)
    if(MSVC)
        target_compile_options(secnet_cli PRIVATE /W4)
    else()
        target_compile_options(secnet_cli PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    if(SECNET_WITH_TLS)
        target_compile_definitions(secnet_cli PRIVATE SECNET_WITH_TLS)
    endif()
    if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
        target_compile_options(secnet_cli PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(secnet_cli PRIVATE -fsanitize=address,undefined)
    endif()
    install(TARGETS secnet_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

option(SECNET_BUILD_TOOLS "Build netcheck validation tool" OFF)

if(SECNET_BUILD_TOOLS)
    add_executable(secnet_netcheck tools/netcheck.c)
    target_link_libraries(secnet_netcheck PRIVATE secnet)
    if(MSVC)
        target_compile_options(secnet_netcheck PRIVATE /W4)
    else()
        target_compile_options(secnet_netcheck PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endif()

if(SECNET_BUILD_TESTS)
    enable_testing()
    # Tests use assert() with side effects; keep assertions enabled in Release.
    if(MSVC)
        add_compile_options(/UNDEBUG)
    else()
        add_compile_options(-UNDEBUG)
    endif()
    add_executable(secnet_unit_tests tests/unit/test_core.c)
    target_link_libraries(secnet_unit_tests PRIVATE secnet)
    if(MSVC)
        target_compile_options(secnet_unit_tests PRIVATE /W4)
    else()
        target_compile_options(secnet_unit_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
        target_compile_options(secnet_unit_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(secnet_unit_tests PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME core_unit COMMAND secnet_unit_tests)

    if(WIN32 AND SECNET_BUILD_TESTS)
        add_executable(secnet_file_win_publish_tests tests/unit/test_file_win_publish.c)
        target_link_libraries(secnet_file_win_publish_tests PRIVATE secnet)
        if(MSVC)
            target_compile_options(secnet_file_win_publish_tests PRIVATE /W4)
        else()
            target_compile_options(secnet_file_win_publish_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        add_test(NAME file_win_publish_tests COMMAND secnet_file_win_publish_tests)
    endif()

    if(SECNET_WITH_TLS)
        find_program(OPENSSL_EXECUTABLE openssl REQUIRED)
        set(SECNET_TEST_CERT_DIR ${CMAKE_CURRENT_BINARY_DIR}/test-certs)
        add_custom_command(
            OUTPUT ${SECNET_TEST_CERT_DIR}/server.pem
            COMMAND ${CMAKE_COMMAND} -E make_directory ${SECNET_TEST_CERT_DIR}
            COMMAND ${CMAKE_COMMAND} -E env OPENSSL=${OPENSSL_EXECUTABLE}
                    ${CMAKE_COMMAND} -DOUT=${SECNET_TEST_CERT_DIR}
                    -DOPENSSL=${OPENSSL_EXECUTABLE}
                    -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/certs/gen_certs.cmake
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/certs/gen_certs.cmake
            COMMENT "Generating test-only TLS certificates"
        )
        add_custom_target(secnet_test_certs DEPENDS ${SECNET_TEST_CERT_DIR}/server.pem)
    endif()

    add_executable(secnet_portable_tests tests/integration/test_portable.c)
    target_link_libraries(secnet_portable_tests PRIVATE secnet)
    if(MSVC)
        target_compile_options(secnet_portable_tests PRIVATE /W4)
    else()
        target_compile_options(secnet_portable_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
        target_compile_options(secnet_portable_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(secnet_portable_tests PRIVATE -fsanitize=address,undefined)
    endif()
    if(SECNET_WITH_TLS)
        add_dependencies(secnet_portable_tests secnet_test_certs)
        add_test(NAME portable_integration COMMAND secnet_portable_tests ${SECNET_TEST_CERT_DIR})
    else()
        add_test(NAME portable_integration COMMAND secnet_portable_tests)
    endif()


    add_executable(secnet_op_cancel_tests tests/unit/test_op_cancel.c)
    target_link_libraries(secnet_op_cancel_tests PRIVATE secnet)
    if(MSVC)
        target_compile_options(secnet_op_cancel_tests PRIVATE /W4)
    else()
        target_compile_options(secnet_op_cancel_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
        target_compile_options(secnet_op_cancel_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(secnet_op_cancel_tests PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME op_cancel_tests COMMAND secnet_op_cancel_tests)

    if(SECNET_WITH_TLS)
        add_executable(secnet_mtls_tests tests/unit/test_mtls.c)
        target_link_libraries(secnet_mtls_tests PRIVATE secnet)
        if(MSVC)
            target_compile_options(secnet_mtls_tests PRIVATE /W4)
        else()
            target_compile_options(secnet_mtls_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
            target_compile_options(secnet_mtls_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_mtls_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_dependencies(secnet_mtls_tests secnet_test_certs)
        add_test(NAME mtls_tests COMMAND secnet_mtls_tests ${SECNET_TEST_CERT_DIR})

        add_executable(secnet_relay_tls_tests tests/unit/test_relay_tls.c)
        target_link_libraries(secnet_relay_tls_tests PRIVATE secnet)
        if(MSVC)
            target_compile_options(secnet_relay_tls_tests PRIVATE /W4)
        else()
            target_compile_options(secnet_relay_tls_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
            target_compile_options(secnet_relay_tls_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_relay_tls_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_dependencies(secnet_relay_tls_tests secnet_test_certs)
        add_test(NAME relay_tls_tests COMMAND secnet_relay_tls_tests ${SECNET_TEST_CERT_DIR})

        add_executable(secnet_session_close_tests tests/unit/test_session_close.c)
        target_link_libraries(secnet_session_close_tests PRIVATE secnet)
        if(MSVC)
            target_compile_options(secnet_session_close_tests PRIVATE /W4)
        else()
            target_compile_options(secnet_session_close_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
            target_compile_options(secnet_session_close_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_session_close_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_dependencies(secnet_session_close_tests secnet_test_certs)
        add_test(NAME session_close_tests COMMAND secnet_session_close_tests ${SECNET_TEST_CERT_DIR})

        add_executable(secnet_sigpipe_tests tests/unit/test_sigpipe.c)
        target_link_libraries(secnet_sigpipe_tests PRIVATE secnet)
        if(MSVC)
            target_compile_options(secnet_sigpipe_tests PRIVATE /W4)
        else()
            target_compile_options(secnet_sigpipe_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
            target_compile_options(secnet_sigpipe_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_sigpipe_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_dependencies(secnet_sigpipe_tests secnet_test_certs)
        add_test(NAME sigpipe_tests COMMAND secnet_sigpipe_tests ${SECNET_TEST_CERT_DIR})
    endif()

    if(UNIX)
        add_executable(secnet_tcp_tests tests/integration/test_tcp.c)
        target_link_libraries(secnet_tcp_tests PRIVATE secnet)
        target_compile_options(secnet_tcp_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(SECNET_ENABLE_SANITIZERS)
            target_compile_options(secnet_tcp_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_tcp_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_test(NAME tcp_integration COMMAND secnet_tcp_tests)

        add_executable(secnet_async_tests tests/integration/test_async.c)
        target_link_libraries(secnet_async_tests PRIVATE secnet)
        target_compile_options(secnet_async_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(SECNET_ENABLE_SANITIZERS)
            target_compile_options(secnet_async_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_async_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_test(NAME async_framing COMMAND secnet_async_tests)

        if(SECNET_WITH_TLS)
            find_program(OPENSSL_EXECUTABLE openssl REQUIRED)
            add_executable(secnet_tls_tests tests/integration/test_tls.c)
            add_dependencies(secnet_tls_tests secnet_test_certs)
            target_link_libraries(secnet_tls_tests PRIVATE secnet)
            target_compile_options(secnet_tls_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_tls_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_tls_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME tls_integration COMMAND secnet_tls_tests ${SECNET_TEST_CERT_DIR})
        endif()

        if(SECNET_WITH_TLS)
            add_executable(secnet_cleanup_tests tests/unit/test_cleanup.c)
            target_link_libraries(secnet_cleanup_tests PRIVATE secnet)
            target_compile_options(secnet_cleanup_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_cleanup_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_cleanup_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME cleanup_tests COMMAND secnet_cleanup_tests ${SECNET_TEST_CERT_DIR})
        endif()

        add_executable(secnet_poll_tests tests/unit/test_poll.c)
        target_link_libraries(secnet_poll_tests PRIVATE secnet)
        target_compile_options(secnet_poll_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(SECNET_ENABLE_SANITIZERS)
            target_compile_options(secnet_poll_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_poll_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_test(NAME poll_tests COMMAND secnet_poll_tests)


        add_executable(secnet_frame_errors_tests tests/unit/test_frame_errors.c)
        target_link_libraries(secnet_frame_errors_tests PRIVATE secnet)
        target_compile_options(secnet_frame_errors_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(SECNET_ENABLE_SANITIZERS)
            target_compile_options(secnet_frame_errors_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_frame_errors_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_test(NAME frame_errors_tests COMMAND secnet_frame_errors_tests)

        add_executable(secnet_peer_session_tests tests/unit/test_peer_session.c)
        target_link_libraries(secnet_peer_session_tests PRIVATE secnet)
        target_compile_options(secnet_peer_session_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(SECNET_ENABLE_SANITIZERS)
            target_compile_options(secnet_peer_session_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_peer_session_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_test(NAME peer_session_tests COMMAND secnet_peer_session_tests)

        add_executable(secnet_discovery_tests tests/unit/test_discovery.c)
        target_link_libraries(secnet_discovery_tests PRIVATE secnet)
        target_compile_options(secnet_discovery_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(SECNET_ENABLE_SANITIZERS)
            target_compile_options(secnet_discovery_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_discovery_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_test(NAME discovery_tests COMMAND secnet_discovery_tests)

        add_executable(secnet_relay_tests tests/unit/test_relay.c)
        target_link_libraries(secnet_relay_tests PRIVATE secnet)
        target_compile_options(secnet_relay_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(SECNET_ENABLE_SANITIZERS)
            target_compile_options(secnet_relay_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(secnet_relay_tests PRIVATE -fsanitize=address,undefined)
        endif()
        add_test(NAME relay_tests COMMAND secnet_relay_tests)

        if(SECNET_WITH_TLS)
            add_executable(secnet_transfer_tests tests/unit/test_transfer.c)
            target_link_libraries(secnet_transfer_tests PRIVATE secnet)
            target_compile_options(secnet_transfer_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_transfer_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_transfer_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME transfer_tests COMMAND secnet_transfer_tests ${SECNET_TEST_CERT_DIR})

            add_executable(secnet_transfer_dup_tests tests/unit/test_transfer_dup.c)
            target_link_libraries(secnet_transfer_dup_tests PRIVATE secnet)
            target_compile_options(secnet_transfer_dup_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_transfer_dup_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_transfer_dup_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME transfer_dup_tests COMMAND secnet_transfer_dup_tests ${SECNET_TEST_CERT_DIR})

    
    
    
            add_executable(secnet_reentrancy_tests tests/unit/test_reentrancy.c)
            target_link_libraries(secnet_reentrancy_tests PRIVATE secnet)
            target_compile_options(secnet_reentrancy_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_reentrancy_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_reentrancy_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME reentrancy_tests COMMAND secnet_reentrancy_tests ${SECNET_TEST_CERT_DIR})

    
            add_executable(secnet_file_tests tests/unit/test_file.c)
            target_link_libraries(secnet_file_tests PRIVATE secnet)
            target_compile_options(secnet_file_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_file_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_file_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME file_tests COMMAND secnet_file_tests ${SECNET_TEST_CERT_DIR})

            add_executable(secnet_file_async_tests tests/unit/test_file_async.c)
            target_link_libraries(secnet_file_async_tests PRIVATE secnet)
            target_compile_options(secnet_file_async_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_file_async_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_file_async_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME file_async_tests COMMAND secnet_file_async_tests ${SECNET_TEST_CERT_DIR})

            add_executable(secnet_file_async_large_tests tests/unit/test_file_async_large.c)
            target_link_libraries(secnet_file_async_large_tests PRIVATE secnet)
            target_compile_options(secnet_file_async_large_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_file_async_large_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_file_async_large_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME file_async_large_tests COMMAND secnet_file_async_large_tests ${SECNET_TEST_CERT_DIR})

            add_executable(secnet_file_async_resume_tests tests/unit/test_file_async_resume.c)
            target_link_libraries(secnet_file_async_resume_tests PRIVATE secnet)
            target_compile_options(secnet_file_async_resume_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_file_async_resume_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_file_async_resume_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME file_async_resume_tests COMMAND secnet_file_async_resume_tests ${SECNET_TEST_CERT_DIR})

            add_executable(secnet_file_async_failures_tests tests/unit/test_file_async_failures.c)
            target_link_libraries(secnet_file_async_failures_tests PRIVATE secnet)
            target_compile_options(secnet_file_async_failures_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_file_async_failures_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_file_async_failures_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME file_async_failures_tests COMMAND secnet_file_async_failures_tests ${SECNET_TEST_CERT_DIR})

            add_executable(secnet_file_limits_tests tests/unit/test_file_limits.c)
            target_link_libraries(secnet_file_limits_tests PRIVATE secnet)
            target_compile_options(secnet_file_limits_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(SECNET_ENABLE_SANITIZERS)
                target_compile_options(secnet_file_limits_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
                target_link_options(secnet_file_limits_tests PRIVATE -fsanitize=address,undefined)
            endif()
            add_test(NAME file_limits_tests COMMAND secnet_file_limits_tests ${SECNET_TEST_CERT_DIR})
        endif()

    endif()

    add_executable(secnet_fuzz_bounded_tests tests/unit/test_fuzz_bounded.c)
    target_link_libraries(secnet_fuzz_bounded_tests PRIVATE secnet)
    if(MSVC)
        target_compile_options(secnet_fuzz_bounded_tests PRIVATE /W4)
    else()
        target_compile_options(secnet_fuzz_bounded_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    if(SECNET_ENABLE_SANITIZERS AND NOT MSVC)
        target_compile_options(secnet_fuzz_bounded_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(secnet_fuzz_bounded_tests PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME fuzz_bounded_tests COMMAND secnet_fuzz_bounded_tests)
endif()

if(SECNET_BUILD_FUZZ)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SECNET_BUILD_FUZZ requires Clang (libFuzzer)")
    endif()
    foreach(_fuzz fuzz_frame fuzz_file_parse)
        add_executable(secnet_${_fuzz} tests/fuzz/${_fuzz}.c)
        target_link_libraries(secnet_${_fuzz} PRIVATE secnet)
        target_compile_options(secnet_${_fuzz} PRIVATE -fsanitize=fuzzer,address,undefined -g -O1)
        target_link_options(secnet_${_fuzz} PRIVATE -fsanitize=fuzzer,address,undefined)
    endforeach()
endif()

include(GNUInstallDirs)
install(TARGETS secnet EXPORT secnetTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(SECNET_BUILD_SHARED)
    install(TARGETS secnet_shared EXPORT secnetTargets
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
install(DIRECTORY include/secnet DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT secnetTargets FILE secnetTargets.cmake NAMESPACE secnet:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secnet)

include(CMakePackageConfigHelpers)
configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/secnetConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/secnetConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secnet
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/secnetConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/secnetConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/secnetConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secnet
)
if(SECNET_WITH_TLS)
    set(SECNET_PC_REQUIRES "Requires.private: openssl")
    set(SECNET_PC_LIBS "-lssl -lcrypto")
elseif(SECNET_HASH_OPENSSL)
    set(SECNET_PC_REQUIRES "Requires.private: libcrypto")
    set(SECNET_PC_LIBS "-lcrypto")
else()
    set(SECNET_PC_REQUIRES "")
    set(SECNET_PC_LIBS "")
endif()
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/secnet.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/secnet.pc
    @ONLY
)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/secnet.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)
install(FILES README.md CHANGELOG.md SECURITY.md LICENSE
    DESTINATION ${CMAKE_INSTALL_DOCDIR}
)
install(DIRECTORY docs/
    DESTINATION ${CMAKE_INSTALL_DOCDIR}
)
