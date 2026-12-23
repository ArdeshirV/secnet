#!/bin/sh
# Generates small seed corpora for the libFuzzer targets.
# Usage: tests/fuzz/make_corpus.sh <output-dir>
# Produces: <out>/frame/, <out>/file_parse/, <out>/stun/ (libFuzzer corpus dirs).
set -eu
OUT="${1:-/tmp/secnet-fuzz-corpus}"
mkdir -p "$OUT/frame" "$OUT/file_parse" "$OUT/stun"

# Valid frame header: version 1, flags 0x03, payload_len 0
printf '\001\003\001\000\000\000\000\000' > "$OUT/frame/valid_header"
printf '\001\003\001\000\000\000\000\004XXXX' > "$OUT/frame/valid_header_payload"
printf '\002\003\001\000\000\000\000\000' > "$OUT/frame/bad_version"
printf '\001\003\001\000\377\377\377\377' > "$OUT/frame/oversize_len"
printf '\001\001\001\000\000\000' > "$OUT/frame/truncated_header"

printf 'demo.bin' > "$OUT/file_parse/safe_name"
printf '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef' > "$OUT/file_parse/valid_hex"
printf '..' > "$OUT/file_parse/dotdot"
printf 'a/b\\c' > "$OUT/file_parse/separators"

# STUN Binding success response: type 0x0101, len 12, cookie 0x2112A442,
# transaction id 12 bytes, XOR-MAPPED-ADDRESS IPv4 203.0.113.7:34567
python3 - "$OUT/stun/valid_xor_mapped" <<'PY'
import sys, struct
txid = bytes(range(12))
cookie = 0x2112A442
port = 34567
xport = port ^ (cookie >> 16)
ip = bytes([203, 0, 113, 7])
xip = bytes([ip[i] ^ ((cookie >> (24 - 8 * i)) & 0xff) for i in range(4)])
attr = struct.pack('!HHBBH', 0x0020, 8, 0, 1, xport) + xip
msg = struct.pack('!HHI', 0x0101, len(attr), cookie) + txid + attr
open(sys.argv[1], 'wb').write(msg)
PY
# Error response (0x0111)
printf '\001\001\001\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000' > "$OUT/stun/error_short"
# Success header with declared length 40 but no attributes
printf '\001\001\001\000\000\040\000\000\041\022\244\102\001\002\003\004\005\006\007\010\011\012\013\014' > "$OUT/stun/truncated_attrs"

echo "corpus written to $OUT"
