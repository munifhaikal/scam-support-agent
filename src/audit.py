"""Tamper-evident, PII-tokenized, append-only audit log with signed external checkpointing.

Implements SP-URS-004 FR-20..24, NFR-02, and docs/interfaces.md hash-chain contract.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import threading
from typing import Any

from verify_chain import (
    FIELDS,
    GENESIS,
    compute_record_hash,
    sign_checkpoint_payload,
    verify_log_file,
)

FORBIDDEN_EVIDENCE_KEYS = {
    "otp",
    "answers",
    "verification_answers",
    "password",
    "secret",
    "api_key",
    "case_token",
    "sim_token",
    "raw_text",
    "email",
    "phone",
    "nric",
    "ic",
}

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")
_IC_RE = re.compile(r"\b\d{6}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(r"(?:\+?60[\s-]?\d[\d\s-]{7,10}|\b01\d[\s-]?\d{7,8}\b)")
_OTP_RE = re.compile(r"\b\d{6}\b")
_LONG_NUM_RE = re.compile(r"\b\d{8,}\b")


class AuditWriteError(OSError):
    """Raised when appending to the audit log or updating its checkpoint fails."""


class PIITokenizer:
    """Replaces raw PII with deterministic keyed HMAC tokens and strips secrets."""

    def __init__(self, key_path: pathlib.Path):
        self.key_path = key_path
        self._key_bytes = self._load_or_create_key(key_path)

    @staticmethod
    def _load_or_create_key(key_path: pathlib.Path) -> bytes:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.is_file():
            hex_val = key_path.read_text(encoding="utf-8").strip()
            if len(hex_val) >= 32:
                return bytes.fromhex(hex_val)
        raw = secrets.token_bytes(32)
        key_path.write_text(raw.hex(), encoding="utf-8")
        return raw

    def _token(self, prefix: str, value: str) -> str:
        digest = hmac.new(self._key_bytes, value.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        return f"TOK_{prefix}_{digest}"

    def sanitize_str(self, text: str) -> str:
        out = _EMAIL_RE.sub(lambda m: self._token("EMAIL", m.group(0)), text)
        out = _IC_RE.sub(lambda m: self._token("IC", m.group(0)), out)
        out = _PHONE_RE.sub(lambda m: self._token("PHONE", re.sub(r"[\s-]+", "", m.group(0))), out)
        out = _OTP_RE.sub("[REDACTED_OTP]", out)
        out = _LONG_NUM_RE.sub(lambda m: self._token("NUM", m.group(0)), out)
        return out

    def sanitize_value(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.sanitize_str(obj)
        if isinstance(obj, dict):
            cleaned: dict[str, Any] = {}
            for k, v in obj.items():
                ks = str(k)
                if ks.lower() in FORBIDDEN_EVIDENCE_KEYS:
                    cleaned[ks] = "[REDACTED]"
                else:
                    cleaned[ks] = self.sanitize_value(v)
            return cleaned
        if isinstance(obj, (list, tuple)):
            return [self.sanitize_value(item) for item in obj]
        return obj


class SignedCheckpoint:
    """External HMAC-signed checkpoint detecting tail truncation and full re-hashing."""

    def __init__(self, checkpoint_path: pathlib.Path, key_path: pathlib.Path):
        self.checkpoint_path = checkpoint_path
        self.key_path = key_path
        self._key_hex = self._load_or_create_key(key_path)

    @staticmethod
    def _load_or_create_key(key_path: pathlib.Path) -> str:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.is_file():
            val = key_path.read_text(encoding="utf-8").strip()
            if len(val) >= 32:
                return val
        val = secrets.token_bytes(32).hex()
        key_path.write_text(val, encoding="utf-8")
        return val

    def update(self, log_path: pathlib.Path, record_hashes: list[str]) -> None:
        payload = {
            "log_path": str(log_path.resolve()),
            "count": len(record_hashes),
            "last_hash": record_hashes[-1] if record_hashes else GENESIS,
            "record_hashes": list(record_hashes),
        }
        payload["sig"] = sign_checkpoint_payload(payload, self._key_hex)
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.checkpoint_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        tmp.replace(self.checkpoint_path)


class AuditLog:
    """Single-writer serialized, hash-chained, PII-tokenized NDJSON audit log."""

    def __init__(self, path: str | pathlib.Path = "audit.jsonl", key_dir: str | pathlib.Path | None = None):
        self.path = pathlib.Path(path)
        resolved_key_dir = pathlib.Path(key_dir) if key_dir else (self.path.resolve().parent / "audit_keys")
        self.key_dir = resolved_key_dir
        self.checkpoint_path = self.key_dir / "audit_checkpoint.json"
        self.checkpoint_key_path = self.key_dir / "checkpoint.key"
        self.tokenizer = PIITokenizer(self.key_dir / "pii_hmac.key")
        self.checkpoint = SignedCheckpoint(self.checkpoint_path, self.checkpoint_key_path)
        self.lock = threading.Lock()
        self._record_hashes: list[str] = []
        self._last_hash = GENESIS
        self._load_existing_state()
        if not self.path.is_file() and not self.checkpoint_path.is_file():
            self.checkpoint.update(self.path, [])

    def _load_existing_state(self) -> None:
        if not self.path.is_file():
            return
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for ln in lines:
            try:
                rec = json.loads(ln)
                h = str(rec.get("hash") or "")
                self._record_hashes.append(h)
                self._last_hash = h
            except Exception:
                self._record_hashes.append("")

    def append(self, **record: Any) -> dict[str, Any]:
        raw_evidence = record.get("evidence")
        evidence_dict = raw_evidence if isinstance(raw_evidence, dict) else {"detail": raw_evidence}
        sanitized_evidence = self.tokenizer.sanitize_value(evidence_dict)

        full: dict[str, Any] = {}
        for field in FIELDS:
            if field in ("prev_hash", "hash"):
                continue
            if field == "evidence":
                full[field] = sanitized_evidence
            elif field in ("case_id", "time", "confidence"):
                full[field] = record.get(field)
            else:
                val = record.get(field)
                full[field] = self.tokenizer.sanitize_value(val) if val is not None else None

        with self.lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                prev_hash = self._last_hash if self._record_hashes else GENESIS
                full["prev_hash"] = prev_hash
                rec_hash = compute_record_hash(full)
                full["hash"] = rec_hash

                line = json.dumps(full, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
                    f.flush()
                    os.fsync(f.fileno())

                self._record_hashes.append(rec_hash)
                self._last_hash = rec_hash
                self.checkpoint.update(self.path, self._record_hashes)
                return dict(full)
            except Exception as exc:
                raise AuditWriteError(f"Failed to append audit record: {exc}") from exc

    def export(self, case_id: str | None = None) -> str:
        if not self.path.is_file():
            return ""
        with self.lock:
            lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if case_id:
            lines = [ln for ln in lines if json.loads(ln).get("case_id") == case_id]
        return "".join(ln + "\n" for ln in lines)

    def verify(self) -> dict[str, Any]:
        with self.lock:
            broken = verify_log_file(
                self.path,
                checkpoint_path=self.checkpoint_path,
                checkpoint_key_path=self.checkpoint_key_path,
            )
        if broken is None:
            return {"ok": True}
        return {"ok": False, "first_broken_record": broken}


def replay_case(ndjson_text: str) -> dict[str, Any]:
    """Reconstruct an explainable decision timeline from an exported case NDJSON slice."""
    records = [json.loads(ln) for ln in ndjson_text.splitlines() if ln.strip()]
    if not records:
        return {
            "case_id": None,
            "event_count": 0,
            "policy_versions": [],
            "model_versions": [],
            "prompt_versions": [],
            "stages_seen": [],
            "events": [],
        }

    events = []
    policy_versions: list[str] = []
    model_versions: list[str] = []
    prompt_versions: list[str] = []
    stages_seen: list[str] = []

    for rec in records:
        for col, key in (
            (policy_versions, "policy_version"),
            (model_versions, "model_version"),
            (prompt_versions, "prompt_version"),
            (stages_seen, "stage"),
        ):
            val = rec.get(key)
            if val and val not in col:
                col.append(val)
        events.append({
            "time": rec.get("time"),
            "actor": rec.get("actor"),
            "action": rec.get("action"),
            "policy_rule": rec.get("policy_rule"),
            "stage": rec.get("stage"),
            "confidence": rec.get("confidence"),
            "outcome": rec.get("outcome"),
            "evidence": rec.get("evidence"),
            "hash": rec.get("hash"),
        })

    return {
        "case_id": records[0].get("case_id"),
        "event_count": len(events),
        "policy_versions": policy_versions,
        "model_versions": model_versions,
        "prompt_versions": prompt_versions,
        "stages_seen": stages_seen,
        "events": events,
    }
