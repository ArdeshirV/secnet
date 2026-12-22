#!/bin/sh
# Verifies that the exported public API matches the checked-in ABI snapshot.
# Usage: scripts/check_api_symbols.sh <built libsecnet shared library> [snapshot]
set -e
LIB="$1"
SNAP="${2:-$(dirname "$0")/../abi/api_symbols.txt}"
if [ -z "$LIB" ] || [ ! -e "$LIB" ]; then
    echo "usage: $0 <libsecnet shared library> [snapshot]" >&2
    exit 2
fi
if [ ! -f "$SNAP" ]; then
    echo "snapshot not found: $SNAP" >&2
    exit 2
fi
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
if command -v nm >/dev/null 2>&1; then
    nm -D --defined-only "$LIB" 2>/dev/null | awk '{print $3}' | grep '^secnet_' | sort -u > "$TMP" || true
elif command -v dumpbin >/dev/null 2>&1; then
    dumpbin /EXPORTS "$LIB" | awk '/ secnet_/ {print $4}' | sort -u > "$TMP"
else
    echo "no symbol inspection tool (nm/dumpbin) available" >&2
    exit 2
fi
if cmp -s "$TMP" "$SNAP"; then
    echo "API snapshot OK ($(wc -l < "$SNAP" | tr -d ' ') exported functions)"
    exit 0
fi
echo "API snapshot mismatch:" >&2
diff -u "$SNAP" "$TMP" >&2 || true
exit 1
