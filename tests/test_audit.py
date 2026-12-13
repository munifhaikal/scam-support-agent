"""Tests for hash-chained audit trail, PII tokenization, checkpointing, replay, and fail-closed outage."""
import hashlib
import json
import pathlib
import subprocess
import sys

import pytest

from audit import AuditLog, AuditWriteError, replay_case
from case_state import StateStore
from orchestrator import Orchestrator
from policy_loader import load_policy
from stages import StageEngine
from verify_chain import FIELDS, GENESIS

SRC_VERIFY = pathlib.Path(__file__).resolve().parent.parent / "src" / "verify_chain.py"


def _run_cli(audit_path, extra_args=()):
    return subprocess.run(
        [sys.executable, str(SRC_VERIFY), str(audit_path), *extra_args],
        capture_output=True,
        text=True,
        check=False,
    )


def _seed_five_records(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(1, 6):
        log.append(
            case_id="C00001" if i % 2 == 1 else "C00002",
            time=f"2026-12-07T10:0{i}",
            actor="agent",
            action=f"step_{i}",
            evidence={"step": i, "amount_rm": 450},
            policy_rule="A-04",
            policy_version="1.0",
            model_version="gpt-6-luna",
            prompt_version="extractor-v1.0",
            stage="shadow",
            confidence=0.91,
            outcome="ok",
        )
    return log


def test_canonical_hash_chain_contract(tmp_path):
    log = _seed_five_records(tmp_path)
    assert log.verify() == {"ok": True}

    lines = [ln for ln in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 5

    prev = GENESIS
    for line in lines:
        rec = json.loads(line)
        assert list(rec.keys()) == sorted(FIELDS) or set(rec.keys()) == set(FIELDS)
        assert len(rec.keys()) == len(FIELDS)
        assert rec["prev_hash"] == prev
        without_hash = {k: rec[k] for k in FIELDS if k != "hash"}
        canonical = json.dumps(without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        assert rec["hash"] == hashlib.sha256(canonical).hexdigest()
        prev = rec["hash"]


def test_pii_tokenization_and_forbidden_keys(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append(
        case_id="C00099",
        time="2026-12-07T11:00",
        actor="agent",
        action="check_verification",
        evidence={
            "note": "Contact ali.baba@example.com or +60 12-345 6789 / 0123456789 NRIC 900101-14-5678 OTP 482910 acct 123456789012",
            "otp": "482910",
            "answers": {"email": "ali.baba@example.com"},
            "api_key": "sk-secret-value",
            "case_token": "tok-secret",
        },
        policy_rule="A1",
        policy_version="1.0",
        model_version="gpt-6-luna",
        prompt_version="extractor-v1.0",
        stage="autonomous",
        confidence=0.95,
        outcome="email ali.baba@example.com verified",
    )

    raw_file = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    for secret in ("ali.baba@example.com", "345 6789", "0123456789", "900101-14-5678", "482910", "123456789012", "sk-secret-value", "tok-secret"):
        assert secret not in raw_file

    rec = json.loads(raw_file.splitlines()[0])
    assert rec["evidence"]["otp"] == "[REDACTED]"
    assert rec["evidence"]["answers"] == "[REDACTED]"
    assert rec["evidence"]["api_key"] == "[REDACTED]"
    assert rec["evidence"]["case_token"] == "[REDACTED]"
    assert "[REDACTED_OTP]" in rec["evidence"]["note"]
    assert "TOK_EMAIL_" in rec["evidence"]["note"]
    assert "TOK_PHONE_" in rec["evidence"]["note"]
    assert "TOK_IC_" in rec["evidence"]["note"]
    assert "TOK_NUM_" in rec["evidence"]["note"]
    # Same email produces deterministic token across fields
    email_tok_in_note = [w for w in rec["evidence"]["note"].split() if w.startswith("TOK_EMAIL_")][0]
    assert email_tok_in_note in rec["outcome"]


def test_tamper_edit_middle_delete_reorder_tail_truncate_and_full_rehash(tmp_path):
    log = _seed_five_records(tmp_path)
    log_file = tmp_path / "audit.jsonl"
    orig_lines = [ln for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

    # Baseline intact
    res_ok = _run_cli(log_file)
    assert res_ok.returncode == 0
    assert res_ok.stdout.strip() == "OK"

    # 1. Edit record #3
    edited = list(orig_lines)
    rec3 = json.loads(edited[2])
    rec3["outcome"] = "tampered"
    edited[2] = json.dumps(rec3, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    log_file.write_text("\n".join(edited) + "\n", encoding="utf-8")
    assert log.verify() == {"ok": False, "first_broken_record": 3}
    r1 = _run_cli(log_file)
    assert r1.returncode == 1 and r1.stdout.strip() == "BROKEN at record 3"

    # 2. Delete middle record #2
    deleted_mid = [orig_lines[0], *orig_lines[2:]]
    log_file.write_text("\n".join(deleted_mid) + "\n", encoding="utf-8")
    assert log.verify() == {"ok": False, "first_broken_record": 2}
    r2 = _run_cli(log_file)
    assert r2.returncode == 1 and r2.stdout.strip() == "BROKEN at record 2"

    # 3. Reorder records #2 and #3
    reordered = [orig_lines[0], orig_lines[2], orig_lines[1], orig_lines[3], orig_lines[4]]
    log_file.write_text("\n".join(reordered) + "\n", encoding="utf-8")
    assert log.verify() == {"ok": False, "first_broken_record": 2}
    r3 = _run_cli(log_file)
    assert r3.returncode == 1 and r3.stdout.strip() == "BROKEN at record 2"

    # 4. Tail truncation (remove last record #5)
    truncated = orig_lines[:4]
    log_file.write_text("\n".join(truncated) + "\n", encoding="utf-8")
    assert log.verify() == {"ok": False, "first_broken_record": 5}
    r4 = _run_cli(log_file)
    assert r4.returncode == 1 and r4.stdout.strip() == "BROKEN at record 5"

    # 5. Full chain re-hash (modify record #2 and validly recalculate hashes #2..#5)
    rehashed = []
    prev = GENESIS
    for idx, ln in enumerate(orig_lines, start=1):
        rec = json.loads(ln)
        if idx == 2:
            rec["outcome"] = "rewritten_cleanly"
        rec["prev_hash"] = prev
        payload = {k: rec[k] for k in FIELDS if k != "hash"}
        rec["hash"] = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        prev = rec["hash"]
        rehashed.append(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    log_file.write_text("\n".join(rehashed) + "\n", encoding="utf-8")
    assert log.verify() == {"ok": False, "first_broken_record": 2}
    r5 = _run_cli(log_file)
    assert r5.returncode == 1 and r5.stdout.strip() == "BROKEN at record 2"

    # 6. Tampered checkpoint detected
    log_file.write_text("\n".join(orig_lines) + "\n", encoding="utf-8")
    cp_path = tmp_path / "audit_keys" / "audit_checkpoint.json"
    cp = json.loads(cp_path.read_text(encoding="utf-8"))
    cp["count"] = 999
    cp_path.write_text(json.dumps(cp), encoding="utf-8")
    assert log.verify() == {"ok": False, "first_broken_record": 1}


def test_independent_external_file_without_checkpoint(tmp_path):
    log = _seed_five_records(tmp_path)
    assert log.verify() == {"ok": True}
    copy_path = tmp_path / "external_copy.jsonl"
    copy_path.write_text((tmp_path / "audit.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    res = _run_cli(copy_path)
    assert res.returncode == 0
    assert res.stdout.strip() == "OK"


def test_case_filtered_export_and_replay(tmp_path):
    log = _seed_five_records(tmp_path)
    c1_ndjson = log.export("C00001")
    lines = [ln for ln in c1_ndjson.splitlines() if ln.strip()]
    assert len(lines) == 3  # steps 1, 3, 5
    replay = replay_case(c1_ndjson)
    assert replay["case_id"] == "C00001"
    assert replay["event_count"] == 3
    assert [e["action"] for e in replay["events"]] == ["step_1", "step_3", "step_5"]
    assert replay["policy_versions"] == ["1.0"]


def test_orchestrator_fails_closed_on_audit_write_error(tmp_path):
    class BrokenAudit(AuditLog):
        def __init__(self, path):
            super().__init__(path)
            self.fail_on_intent = False

        def append(self, **record):
            if self.fail_on_intent and str(record.get("action", "")).endswith(":intent"):
                raise AuditWriteError("disk full")
            return super().append(**record)

    class SpyTools:
        def __init__(self, _tok):
            self.mutations = []

        def start_verification(self):
            return {"ok": True}

        def check_verification(self, otp, answers):
            return {"verified": True, "attempts_left": 2}

        def get_profile(self, unmask=None):
            return {"customer_id": "CUST_1", "account_age_days": 100}

        def get_transactions(self, limit=20, unmask=None):
            return {"transactions": [{"txn_id": "TX-1", "amount": 450, "status": "PENDING", "payee_id": "P1", "direction": "outgoing"}]}

        def get_devices(self):
            return {"registered_device": "d1", "current_device": "d1"}

        def get_prior_cases(self):
            return {"cases": []}

        def get_open_alerts(self):
            return {"alerts": []}

        def get_payee_risk(self, payee_id):
            return {"distinct_senders_72h": 1, "mule_indicator": False, "previous_payments": 0}

        def place_hold(self, **kwargs):
            self.mutations.append(("place_hold", kwargs))
            return {"ok": True}

        def propose_action(self, **kwargs):
            self.mutations.append(("propose_action", kwargs))
            return {"ticket_id": "P-1"}

        def get_ticket(self, ticket_id=None):
            return {"tickets": []}

    policy = load_policy()
    stage_engine = StageEngine(policy)
    stage_engine.override_stage("A-04", "autonomous", actor="CCO", reason="test")
    broken_audit = BrokenAudit(tmp_path / "audit.jsonl")
    tools = SpyTools("t")

    def fake_model(system, messages, timeout=15, response_format=None):
        return json.dumps({
            "language": "en",
            "case_type": "scam_deception",
            "confidence": 0.95,
            "reported_amount_rm": 450.0,
            "payment_status_claimed": "pending",
            "impersonation": True,
            "pressure_or_threats": False,
            "ongoing_theft": False,
            "vulnerability": False,
            "legal_or_regulator": False,
            "wants_human": False,
            "attacker_behavior": False,
            "requested_actions": ["A-04"],
            "customer_satisfied_to_close": False,
            "empathetic_opening": "I can help check this safely.",
        }), {"input_tokens": 50, "output_tokens": 20}

    orch = Orchestrator(
        policy_data=policy,
        stage_engine=stage_engine,
        audit_log=broken_audit,
        state_store=StateStore(),
        tools_factory=lambda _t: tools,
        model_fn=fake_model,
    )

    orch.handle_message({"case_id": "CAUD", "case_token": "t", "language_hint": "en", "text": "Bank caller RM 450 pending", "sim_time": "2026-12-07T10:00", "turn": 1})
    broken_audit.fail_on_intent = True
    r2 = orch.handle_message({"case_id": "CAUD", "case_token": "t", "language_hint": "en", "text": "OTP 123456 email a@b.com open month 2024-03", "sim_time": "2026-12-07T10:02", "turn": 2})
    assert "handover" in r2
    assert tools.mutations == []
