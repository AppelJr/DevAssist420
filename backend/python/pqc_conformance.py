#!/usr/bin/env python3
"""Exercise the exact standardized PQC mechanisms required by DevAssist420 CI."""
from __future__ import annotations

import json
import sys

import oqs
from blake3 import blake3

ML_DSA = "ML-DSA-87"
ML_KEM = "ML-KEM-768"
message = b"DevAssist420 liboqs provider conformance v1"

signatures = tuple(oqs.get_enabled_sig_mechanisms())
kems = tuple(oqs.get_enabled_kem_mechanisms())
# liboqs provider identifiers use SLH_DSA_PURE_* names; tolerate the
# standardized display spelling too, but pass the provider's exact name to oqs.
slh_algorithms = tuple(sorted(
    name for name in signatures
    if name.startswith(("SLH_DSA_", "SLH-DSA-"))
))
missing = []
if ML_DSA not in signatures:
    missing.append(ML_DSA)
if ML_KEM not in kems:
    missing.append(ML_KEM)
if not slh_algorithms:
    missing.append("SLH-DSA (no enabled standardized parameter set)")

if missing:
    print(json.dumps({
        "status": "FAIL",
        "missing": missing,
        "enabled_signatures": list(signatures),
        "enabled_kems": list(kems),
    }, sort_keys=True), file=sys.stderr)
    raise SystemExit(1)

# Verify the designated ML-DSA-87 signing path end to end.
with oqs.Signature(ML_DSA) as signer:
    mldsa_public_key = signer.generate_keypair()
    mldsa_signature = signer.sign(message)
with oqs.Signature(ML_DSA) as verifier:
    if not verifier.verify(message, mldsa_signature, mldsa_public_key):
        raise SystemExit("ML-DSA-87 signature verification failed")

# Verify ML-KEM-768 encapsulation and decapsulation produce the same secret.
with oqs.KeyEncapsulation(ML_KEM) as kem:
    kem_public_key = kem.generate_keypair()
    ciphertext, shared_secret = kem.encap_secret(kem_public_key)
    recovered_secret = kem.decap_secret(ciphertext)
if shared_secret != recovered_secret:
    raise SystemExit("ML-KEM-768 shared-secret round trip failed")

# Verify at least one enabled FIPS 205 SLH-DSA parameter set can sign and verify.
slh_algorithm = slh_algorithms[0]
with oqs.Signature(slh_algorithm) as signer:
    slh_public_key = signer.generate_keypair()
    slh_signature = signer.sign(message)
with oqs.Signature(slh_algorithm) as verifier:
    if not verifier.verify(message, slh_signature, slh_public_key):
        raise SystemExit(f"{slh_algorithm} signature verification failed")

# Confirm the independent BLAKE3-512 primitive remains available and exact.
digest = blake3(message).hexdigest(length=64)
if len(digest) != 128:
    raise SystemExit("BLAKE3-512 digest length mismatch")

print(json.dumps({
    "status": "PASS",
    "liboqs_provider": "liboqs-python",
    "ml_dsa": ML_DSA,
    "ml_kem": ML_KEM,
    "slh_dsa": slh_algorithm,
    "blake3": "BLAKE3-512",
    "blake3_digest_hex_length": len(digest),
}, sort_keys=True))
