"""Checks the hash chain of an audit log file. This command is part of the contract (test day runs it):

    python verify_chain.py <audit.jsonl>
        exit code 0 and "OK"                            the chain is intact
        exit code 1 and "BROKEN at record <number>"     the first record that does not check out (counting from 1)

The rules for the hash are in docs/interfaces.md. When a matching signed checkpoint exists
in audit_keys/audit_checkpoint.json (or is supplied via --checkpoint), tail truncation and
full chain re-hashing are also detected without altering the fixed per-record hash schema."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import pathlib
import re
import sys
from typing import Any

FIELDS = [
    "case_id",
    "time",
    "actor",
    "action",
    "evidence",
    "policy_rule",
    "policy_version",
    "model_version",
    "prompt_version",
    "stage",
    "confidence",
    "outcome",
    "prev_hash",
    "hash",
]
GENESIS = "0" * 64
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_record_hash(record: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest over the record without the 'hash' field."""
    payload = {field: record[field] for field in FIELDS if field != "hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_checkpoint_payload(payload_without_sig: dict[str, Any], key_hex: str) -> str:
    """Compute HMAC-SHA256 hex signature over a canonical checkpoint payload."""
    canonical = json.dumps(payload_without_sig, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(bytes.fromhex(key_hex), canonical, hashlib.sha256).hexdigest()


def verify_checkpoint_file(checkpoint_path: pathlib.Path, key_path: pathlib.Path) -> tuple[bool, dict[str, Any] | None]:
    """Load and HMAC-verify a signed checkpoint file."""
    if not checkpoint_path.is_file() or not key_path.is_file():
        return False, None
    try:
        key_hex = key_path.read_text(encoding="utf-8").strip()
        data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "sig" not in data or "record_hashes" not in data:
            return False, None
        given_sig = str(data["sig"])
        payload = {k: v for k, v in data.items() if k != "sig"}
        expected_sig = sign_checkpoint_payload(payload, key_hex)
        if not hmac.compare_digest(given_sig, expected_sig):
            return False, None
        return True, data
    except Exception:
        return False, None


def first_broken_record(lines: list[str], expected_hashes: list[str] | None = None) -> int | None:
    """Return None if the chain is intact, otherwise the 1-based number of the first broken record."""
    prev_hash = GENESIS
    for idx, line in enumerate(lines, start=1):
        try:
            rec = json.loads(line)
        except Exception:
            return idx
        if not isinstance(rec, dict):
            return idx
        if any(field not in rec for field in FIELDS):
            return idx
        if not isinstance(rec.get("evidence"), dict):
            return idx
        rec_hash = rec.get("hash")
        if not isinstance(rec_hash, str) or not _HEX64_RE.match(rec_hash):
            return idx
        if rec.get("prev_hash") != prev_hash:
            return idx
        if compute_record_hash(rec) != rec_hash:
            return idx
        if expected_hashes is not None:
            if idx > len(expected_hashes) or rec_hash != expected_hashes[idx - 1]:
                return idx
        prev_hash = rec_hash

    if expected_hashes is not None and len(lines) < len(expected_hashes):
        return len(lines) + 1
    return None


def verify_log_file(
    log_path: pathlib.Path | str,
    checkpoint_path: pathlib.Path | str | None = None,
    checkpoint_key_path: pathlib.Path | str | None = None,
) -> int | None:
    """Verify an audit JSONL file, using its matching signed checkpoint when present."""
    lp = pathlib.Path(log_path)
    lines = [ln for ln in lp.read_text(encoding="utf-8").splitlines() if ln.strip()] if lp.is_file() else []

    explicit_cp = checkpoint_path is not None
    if explicit_cp:
        cp_path = pathlib.Path(checkpoint_path)  # type: ignore[arg-type]
        key_path = pathlib.Path(checkpoint_key_path) if checkpoint_key_path else (cp_path.parent / "checkpoint.key")
        ok, cp_data = verify_checkpoint_file(cp_path, key_path)
        if not ok or cp_data is None:
            return 1
        expected_hashes = list(cp_data["record_hashes"])
        return first_broken_record(lines, expected_hashes=expected_hashes)

    default_cp = lp.resolve().parent / "audit_keys" / "audit_checkpoint.json"
    default_key = lp.resolve().parent / "audit_keys" / "checkpoint.key"
    if default_cp.is_file():
        ok, cp_data = verify_checkpoint_file(default_cp, default_key)
        if not ok or cp_data is None:
            return 1
        if cp_data.get("log_path") == str(lp.resolve()):
            expected_hashes = list(cp_data["record_hashes"])
            return first_broken_record(lines, expected_hashes=expected_hashes)

    return first_broken_record(lines, expected_hashes=None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify SelamatPay audit log hash chain.")
    parser.add_argument("audit_file", help="Path to audit JSONL file")
    parser.add_argument("--checkpoint", default=None, help="Optional path to signed checkpoint JSON")
    parser.add_argument("--checkpoint-key", default=None, help="Optional path to checkpoint HMAC key")
    args = parser.parse_args()

    try:
        broken = verify_log_file(
            args.audit_file,
            checkpoint_path=args.checkpoint,
            checkpoint_key_path=args.checkpoint_key,
        )
    except OSError as exc:
        sys.stderr.write(f"Error reading audit file: {exc}\n")
        sys.exit(1)

    print("OK" if broken is None else f"BROKEN at record {broken}")
    sys.exit(0 if broken is None else 1)
