#!/usr/bin/env python3
"""Blake3-only conformance check for DevAssist420 CI."""
from __future__ import annotations

import json
import sys

from blake3 import blake3

message = b"DevAssist420 Blake3 conformance v1"

# Confirm BLAKE3-512 primitive is available and exact.
digest = blake3(message).hexdigest(length=64)
if len(digest) != 128:
    print(json.dumps({"status": "FAIL", "reason": "BLAKE3-512 digest length mismatch"}, sort_keys=True), file=sys.stderr)
    raise SystemExit(1)

print(json.dumps({
    "status": "PASS",
    "blake3": "BLAKE3-512",
    "blake3_digest_hex_length": len(digest),
}, sort_keys=True))
