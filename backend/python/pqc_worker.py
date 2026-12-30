#!/usr/bin/env python3
"""One-shot local liboqs/BLAKE3 worker. JSON in on stdin, one JSON response on stdout."""
from __future__ import annotations
import base64, contextlib, json, os, re, sys
from datetime import datetime, timedelta, timezone

# Keep native provider build output off the strict JSON stdout protocol.
_stdout_fd = os.dup(1)
try:
    os.dup2(2, 1)
    with contextlib.redirect_stdout(sys.stderr):
        import oqs
        from blake3 import blake3
finally:
    os.dup2(_stdout_fd, 1)
    os.close(_stdout_fd)

ML_DSA = "ML-DSA-87"
HEX_512 = re.compile(r"^[0-9a-f]{128}$")
RECEIPT_SCHEMA = "sovereignty.gate.authorization.v2"

def b64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)

def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def hash512(data: bytes) -> str:
    return blake3(data).hexdigest(length=64)

def verify_gate_receipt(request: dict) -> dict | None:
    receipt, expected = request.get("receipt"), request.get("expected") or {}
    public_key_b64 = request.get("public_key_b64")
    required = {
        "schema_version", "hash_algorithm", "signature_algorithm", "issuer", "audiences",
        "task_id", "task_digest", "authorization_id", "allowed", "identity_id",
        "capability_id", "scopes", "policy_hash", "provenance_sequence",
        "issued_at", "expires_at", "digest", "signature_b64",
    }
    if not isinstance(receipt, dict) or set(receipt) != required:
        return None
    if receipt["schema_version"] != RECEIPT_SCHEMA or receipt["hash_algorithm"] != "BLAKE3-512" or receipt["signature_algorithm"] != ML_DSA:
        return None
    if receipt["issuer"] != "gateone" or receipt["allowed"] is not True:
        return None
    if receipt["task_id"] != expected.get("task_id") or receipt["task_digest"] != expected.get("task_digest"):
        return None
    if not isinstance(receipt["task_digest"], str) or not HEX_512.fullmatch(receipt["task_digest"]):
        return None
    if receipt["capability_id"] != expected.get("capability") or not public_key_b64:
        return None
    expected_scope = expected.get("scope")
    if not isinstance(expected_scope, str) or not expected_scope.strip():
        return None
    for key in ("authorization_id", "identity_id", "capability_id", "policy_hash", "issued_at", "expires_at", "signature_b64"):
        if not isinstance(receipt[key], str) or not receipt[key].strip():
            return None
    audiences, scopes = receipt["audiences"], receipt["scopes"]
    if not isinstance(audiences, list) or not audiences or not all(isinstance(x, str) and x for x in audiences) or len(set(audiences)) != len(audiences) or "devassist420" not in audiences:
        return None
    if not isinstance(scopes, list) or not scopes or not all(isinstance(x, str) and x for x in scopes):
        return None
    if scopes != sorted(set(scopes)) or expected_scope not in scopes:
        return None
    sequence = receipt["provenance_sequence"]
    if sequence is not None and (isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0):
        return None
    digest = receipt["digest"]
    if not isinstance(digest, str) or not HEX_512.fullmatch(digest):
        return None
    unsigned = {key: receipt[key] for key in required if key not in {"digest", "signature_b64"}}
    calculated = hash512(canonical(unsigned))
    if calculated != digest:
        return None
    try:
        now = datetime.now(timezone.utc)
        issued = datetime.fromisoformat(receipt["issued_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(receipt["expires_at"].replace("Z", "+00:00"))
        if issued.tzinfo is None or expires.tzinfo is None:
            return None
        if issued > now + timedelta(seconds=30) or expires <= now or expires <= issued or expires - issued > timedelta(seconds=300):
            return None
        signature, public_key = b64(receipt["signature_b64"]), b64(public_key_b64)
        with oqs.Signature(ML_DSA) as verifier:
            if len(public_key) != verifier.details["length_public_key"] or len(signature) != verifier.details["length_signature"]:
                return None
            if not verifier.verify(bytes.fromhex(calculated), signature, public_key):
                return None
    except (ValueError, TypeError, KeyError, OverflowError):
        return None
    return {
        "signature_verified": True,
        "hash_algorithm": receipt["hash_algorithm"],
        "signature_algorithm": receipt["signature_algorithm"],
        "issuer": "gateone", "decision": "ALLOW",
        "task_id": receipt["task_id"], "task_digest": receipt["task_digest"],
        "capability": receipt["capability_id"], "authorization_id": receipt["authorization_id"],
        "identity_id": receipt["identity_id"], "provenance_sequence": receipt["provenance_sequence"],
        "expires_at_utc": receipt["expires_at"], "scopes": list(receipt["scopes"]),
    }

def dispatch(request: dict) -> dict:
    operation = request.get("op")
    if operation == "health":
        signatures, kems = oqs.get_enabled_sig_mechanisms(), oqs.get_enabled_kem_mechanisms()
        return {"provider": "liboqs-python", "mldsa87_enabled": ML_DSA in signatures,
                "mlkem768_enabled": "ML-KEM-768" in kems,
                "slh_dsa_enabled": any(name.startswith(("SLH_DSA_", "SLH-DSA-")) for name in signatures),
                "hash_algorithm": "BLAKE3-512"}
    if operation == "keygen_mldsa87":
        with oqs.Signature(ML_DSA) as signer:
            public_key = signer.generate_keypair()
            secret_key = signer.export_secret_key()
            if len(public_key) != signer.details["length_public_key"] or len(secret_key) != signer.details["length_secret_key"]:
                raise ValueError("invalid ML-DSA-87 key length")
        return {"public_key_b64": base64.b64encode(public_key).decode("ascii"),
                "secret_key_b64": base64.b64encode(secret_key).decode("ascii")}
    if operation == "sign_mldsa87":
        message, secret_key = b64(request["message_b64"]), b64(request["secret_key_b64"])
        with oqs.Signature(ML_DSA) as probe:
            if len(secret_key) != probe.details["length_secret_key"]:
                raise ValueError("invalid ML-DSA-87 secret key length")
        with oqs.Signature(ML_DSA, secret_key=secret_key) as signer:
            signature = signer.sign(message)
        return {"signature_b64": base64.b64encode(signature).decode("ascii")}
    if operation == "verify_mldsa87":
        message, signature, public_key = b64(request["message_b64"]), b64(request["signature_b64"]), b64(request["public_key_b64"])
        with oqs.Signature(ML_DSA) as verifier:
            if len(public_key) != verifier.details["length_public_key"] or len(signature) != verifier.details["length_signature"]:
                return {"verified": False}
            return {"verified": bool(verifier.verify(message, signature, public_key))}
    if operation == "hash_blake3_512":
        return {"digest_hex": hash512(b64(request["data_b64"]))}
    if operation == "verify_gate_receipt_v2":
        return {"claims": verify_gate_receipt(request)}
    raise ValueError("unsupported PQC worker operation")

def main() -> int:
    try:
        response = {"ok": True, "result": dispatch(json.load(sys.stdin))}
        status = 0
    except Exception as exc:
        response = {"ok": False, "error_code": "PQC_WORKER_ERROR", "error_type": type(exc).__name__}
        status = 1
    sys.stdout.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return status

if __name__ == "__main__":
    raise SystemExit(main())
