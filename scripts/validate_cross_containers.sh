#!/bin/sh
# Reproducible cross-network validation between two independent Docker network
# namespaces (IPv4 + IPv6). Simulated multi-host evidence, not physical devices.
#
# Usage: scripts/validate_cross_containers.sh [image]
# Requires: docker, internet access for image pull (or cached image).
set -eu
IMAGE="${1:-ubuntu:24.04}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
docker rm -f secnet-a secnet-b >/dev/null 2>&1 || true
docker network rm secnet-lan >/dev/null 2>&1 || true
WORK="$(mktemp -d)"
trap 'docker rm -f secnet-a secnet-b >/dev/null 2>&1 || true; docker network rm secnet-lan >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

echo "== building tools inside $IMAGE =="
docker run --rm -v "$SRC":/src:ro -v "$WORK":/out "$IMAGE" sh -c '
  apt-get update -qq >/dev/null && apt-get install -y -qq cmake gcc libssl-dev >/dev/null
  cmake -S /src -B /b -DSECNET_BUILD_TOOLS=ON -DSECNET_BUILD_TESTS=OFF >/dev/null
  cmake --build /b --target secnet_netcheck -j4 >/dev/null 2>&1
  cp /b/secnet_netcheck /out/'
mkdir -p "$WORK/certs"
( cd "$WORK/certs" && \
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 -subj "/CN=xnet CA" 2>/dev/null && \
  printf "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:172.30.0.2\n" > san.cnf && \
  openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null && \
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 3650 -extfile san.cnf 2>/dev/null )

docker network create --ipv6 --subnet 172.30.0.0/24 --subnet fd00:1::/64 secnet-lan >/dev/null
docker run -d --name secnet-a --network secnet-lan --ip 172.30.0.2 --ip6 fd00:1::2 -v "$WORK":/w:ro "$IMAGE" sleep 180 >/dev/null
docker run -d --name secnet-b --network secnet-lan --ip 172.30.0.3 --ip6 fd00:1::3 -v "$WORK":/w:ro "$IMAGE" sleep 180 >/dev/null

echo "== IPv4 TLS async transfer with pause (1 MiB) =="
docker exec secnet-a sh -c 'rm -rf /tmp/recv; mkdir -p /tmp/recv; (/w/secnet_netcheck server --certdir /w/certs --outdir /tmp/recv --bind 0.0.0.0 --port 47600 --bytes 1048576 --async > /tmp/srv.log 2>&1 &)'
sleep 1
docker exec secnet-b /w/secnet_netcheck client --host 172.30.0.2 --certdir /w/certs --port 47600 --sni localhost --bytes 1048576 --async --pause | tee "$WORK/client.log"
sleep 1
docker exec secnet-a sh -c 'cat /tmp/srv.log; ls -l /tmp/recv'
grep -q "FILE SENT (async" "$WORK/client.log"

echo "== IPv4 SHA-256 cross-check =="
HASH_A="$(docker exec secnet-a sh -c 'sha256sum /tmp/recv/*.bin' | awk '{print $1}')"
HASH_B="$(grep -o 'sha256=[0-9a-f]*' "$WORK/client.log" | head -1 | cut -d= -f2)"
test -n "$HASH_A" && test "$HASH_A" = "$HASH_B" && echo "SHA-256 match: $HASH_A"

echo "== IPv6 TLS async transfer (64 KiB) =="
docker exec secnet-a sh -c 'rm -rf /tmp/recv6; mkdir -p /tmp/recv6; (/w/secnet_netcheck server --certdir /w/certs --outdir /tmp/recv6 --bind :: --port 47602 --bytes 65536 --async > /tmp/srv6.log 2>&1 &)'
sleep 1
docker exec secnet-b /w/secnet_netcheck client --host fd00:1::2 --certdir /w/certs --port 47602 --sni localhost --bytes 65536 --async > "$WORK/client6.log" 2>&1 || { cat "$WORK/client6.log"; echo "IPv6 transfer failed"; exit 1; }
cat "$WORK/client6.log"
sleep 1
docker exec secnet-a sh -c 'cat /tmp/srv6.log'
grep -q "FILE SENT (async" "$WORK/client6.log"
H6A="$(docker exec secnet-a sh -c 'sha256sum /tmp/recv6/*.bin' | awk '{print $1}')"
H6B="$(grep -o 'sha256=[0-9a-f]*' "$WORK/client6.log" | head -1 | cut -d= -f2)"
test -n "$H6A" && test "$H6A" = "$H6B" && echo "IPv6 SHA-256 match: $H6A"

echo "== IPv4 LAN discovery =="
docker exec -d secnet-a sh -c 'timeout 5 /w/secnet_netcheck discover --peer-id contA --port 47820 --service-port 47600 --seconds 4 > /tmp/disc.log 2>&1'
docker exec -d secnet-b sh -c 'timeout 5 /w/secnet_netcheck discover --peer-id contB --port 47820 --service-port 47601 --seconds 4 > /tmp/disc.log 2>&1'
sleep 6
docker exec secnet-a head -2 /tmp/disc.log
docker exec secnet-b head -2 /tmp/disc.log
docker exec secnet-a grep -q "PEER contB" /tmp/disc.log
docker exec secnet-b grep -q "PEER contA" /tmp/disc.log

echo "cross-container validation OK (simulated; physical two-device validation still required)"
