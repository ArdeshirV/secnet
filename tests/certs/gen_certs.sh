#!/bin/sh
# Generates test-only TLS certificates. Never use outside tests.
set -eu
out="${1:?output directory required}"
mkdir -p "$out"
cd "$out"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 -subj "/CN=libsecnet test CA" 2>/dev/null
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\n" > san.cnf
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 3650 -extfile san.cnf 2>/dev/null
printf "subjectAltName=DNS:other.example\n" > san_wrong.cnf
openssl req -newkey rsa:2048 -nodes -keyout wronghost.key -out wronghost.csr -subj "/CN=other.example" 2>/dev/null
openssl x509 -req -in wronghost.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out wronghost.pem -days 3650 -extfile san_wrong.cnf 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout expired.key -out expired.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in expired.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out expired.pem -not_before 20200101000000Z -not_after 20210101000000Z -extfile san.cnf 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout selfsigned.key -out selfsigned.pem -days 3650 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr -subj "/CN=libsecnet test client" 2>/dev/null
printf "extendedKeyUsage=clientAuth\n" > client_ext.cnf
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 3650 -extfile client_ext.cnf 2>/dev/null
rm -f *.csr *.cnf *.srl
printf 'Generated test-only TLS certificates. Do not use outside tests.\n' > README.md
