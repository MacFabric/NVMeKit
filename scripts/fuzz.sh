#!/bin/bash
# Fuzz the NVMe/TCP PDU decoders and controller-structure parsers under
# AddressSanitizer.
#
# Apple's Xcode toolchain ships no libFuzzer runtime (for Swift or clang), so
# this uses nvme-pdu-fuzz's built-in deterministic mutation engine. The harness
# keeps an LLVMFuzzerTestOneInput entry point, so a swift.org toolchain with
# -sanitize=fuzzer support can drive the same body coverage-guided.
#
# Usage: scripts/fuzz.sh [seconds] [seed]
set -euo pipefail
cd "$(dirname "$0")/.."

SECONDS_TO_RUN="${1:-30}"
SEED="${2:-1}"

echo "Building nvme-pdu-fuzz with ASan..."
swift build -c release --product nvme-pdu-fuzz -Xswiftc -sanitize=address -Xcc -fsanitize=address >/dev/null
BIN="$(swift build -c release --product nvme-pdu-fuzz -Xswiftc -sanitize=address -Xcc -fsanitize=address --show-bin-path)/nvme-pdu-fuzz"

exec "$BIN" fuzz "$SECONDS_TO_RUN" "$SEED"
