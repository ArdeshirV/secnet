# Generates test-only TLS certificates using the provided openssl executable.
# Usage: cmake -DOUT=<dir> -DOPENSSL=<openssl> -P gen_certs.cmake
if(NOT OUT)
    message(FATAL_ERROR "OUT is required")
endif()
if(NOT OPENSSL)
    find_program(OPENSSL openssl REQUIRED)
endif()
file(MAKE_DIRECTORY "${OUT}")
file(WRITE "${OUT}/san.cnf" "subjectAltName=DNS:localhost,IP:127.0.0.1\n")
file(WRITE "${OUT}/san_wrong.cnf" "subjectAltName=DNS:other.example\n")
file(WRITE "${OUT}/client_ext.cnf" "extendedKeyUsage=clientAuth\n")

function(run_openssl)
    execute_process(COMMAND "${OPENSSL}" ${ARGN}
        WORKING_DIRECTORY "${OUT}"
        RESULT_VARIABLE rc
        OUTPUT_QUIET ERROR_QUIET)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "openssl failed (${rc}): ${ARGN}")
    endif()
endfunction()

run_openssl(req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 -subj "/CN=libsecnet test CA")
run_openssl(req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost")
run_openssl(x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 3650 -extfile san.cnf)
run_openssl(req -newkey rsa:2048 -nodes -keyout wronghost.key -out wronghost.csr -subj "/CN=other.example")
run_openssl(x509 -req -in wronghost.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out wronghost.pem -days 3650 -extfile san_wrong.cnf)
run_openssl(req -newkey rsa:2048 -nodes -keyout expired.key -out expired.csr -subj "/CN=localhost")
run_openssl(x509 -req -in expired.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out expired.pem -not_before 20200101000000Z -not_after 20210101000000Z -extfile san.cnf)
run_openssl(req -x509 -newkey rsa:2048 -nodes -keyout selfsigned.key -out selfsigned.pem -days 3650 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1")
run_openssl(req -newkey rsa:2048 -nodes -keyout client.key -out client.csr -subj "/CN=libsecnet test client")
run_openssl(x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 3650 -extfile client_ext.cnf)
file(GLOB _tmp "${OUT}/*.csr" "${OUT}/*.cnf" "${OUT}/*.srl")
if(_tmp)
    file(REMOVE ${_tmp})
endif()
file(WRITE "${OUT}/README.md" "Generated test-only TLS certificates. Do not use outside tests.\n")
