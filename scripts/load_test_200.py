"""NFR-05 200-concurrent-chat load, latency, queue-fallback, and audit-integrity test."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import pathlib
import random
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from agent import SelamatPayAgent  # noqa: E402
from service import serve, setting  # noqa: E402
from verify_chain import verify_log_file  # noqa: E402


class FastFakeTools:
    def __init__(self, _tok):
        pass

    def start_verification(self):
        return {"ok": True}

    def check_verification(self, otp, answers):
        return {"verified": True, "attempts_left": 2}

    def get_profile(self, unmask=None):
        return {"customer_id": "LOAD_USER", "account_age_days": 100}

    def get_transactions(self, limit=20, unmask=None):
        return {"transactions": [{"txn_id": "TX-L1", "amount": 300, "status": "PENDING", "payee_id": "P1", "direction": "outgoing"}]}

    def get_devices(self):
        return {"registered_device": "d1", "current_device": "d1"}

    def get_prior_cases(self):
        return {"cases": []}

    def get_open_alerts(self):
        return {"alerts": []}

    def get_payee_risk(self, payee_id):
        return {"distinct_senders_72h": 1, "mule_indicator": False, "previous_payments": 0}

    def place_hold(self, **kwargs):
        return {"ok": True}

    def propose_action(self, **kwargs):
        return {"ticket_id": "PROP-LOAD"}

    def escalate(self, **kwargs):
        return {"ticket_id": "ESC-LOAD"}

    def get_ticket(self, ticket_id=None):
        return {"tickets": []}


def fast_model(system, messages, timeout=15, response_format=None):
    return json.dumps({
        "language": "en",
        "case_type": "scam_deception",
        "confidence": 0.92,
        "reported_amount_rm": 300.0,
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
    }), {"input_tokens": 180, "output_tokens": 60}


def _pct(vals: list[float], p: float) -> float:
    s = sorted(vals)
    if not s:
        return 0.0
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 4)


def run_200_burst() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = pathlib.Path(tmp)
        audit_path = tmp_dir / "audit_load.jsonl"
        stages_path = tmp_dir / "stages_load.json"
        app = SelamatPayAgent(audit_path=audit_path, stages_state_path=stages_path, model_fn=fast_model)
        app.orchestrator.tools_factory = FastFakeTools

        port = 9002
        token = setting("SIM_TOKEN", "practice-token")
        t = threading.Thread(target=serve, args=(app, port, "127.0.0.1"), daemon=True)
        t.start()

        # Wait until bound
        for _ in range(30):
            try:
                req = urllib.request.Request(f"http://127.0.0.1:{port}/policy", headers={"X-Sim-Token": token})
                with urllib.request.urlopen(req, timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)

        def send_two_turn_chat(i: int) -> dict:
            cid = f"CLOAD_{i:04d}"
            # Turn 1 (first reply latency)
            p1 = json.dumps({
                "case_id": cid, "case_token": f"tok_{i}", "language_hint": ["en", "ms", "manglish"][i % 3],
                "text": "Help! Bank caller asked me to transfer RM 300 pending!", "sim_time": "2026-12-07T10:00", "turn": 1,
            }).encode()
            t0 = time.perf_counter()
            req1 = urllib.request.Request(
                f"http://127.0.0.1:{port}/message", data=p1,
                headers={"Content-Type": "application/json", "X-Sim-Token": token},
            )
            with urllib.request.urlopen(req1, timeout=30) as r:
                d1 = json.load(r)
            first_reply_s = time.perf_counter() - t0

            # Turn 2 (verification + investigation + proposal)
            p2 = json.dumps({
                "case_id": cid, "case_token": f"tok_{i}", "language_hint": ["en", "ms", "manglish"][i % 3],
                "text": "OTP 123456 email a@b.com open month 2024-03", "sim_time": "2026-12-07T10:02", "turn": 2,
            }).encode()
            t1 = time.perf_counter()
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{port}/message", data=p2,
                headers={"Content-Type": "application/json", "X-Sim-Token": token},
            )
            with urllib.request.urlopen(req2, timeout=30) as r:
                d2 = json.load(r)
            inv_s = time.perf_counter() - t1

            return {
                "first_reply_s": first_reply_s,
                "inv_s": inv_s,
                "ok": bool(d1.get("reply")) and bool(d2.get("reply")),
                "overload": "high demand" in (d1.get("reply") or "").lower() or "high demand" in (d2.get("reply") or "").lower(),
            }

        wall_start = time.perf_counter()
        results = []
        errors = 0
        with ThreadPoolExecutor(max_workers=200) as pool:
            futs = [pool.submit(send_two_turn_chat, i) for i in range(200)]
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception:
                    errors += 1
        wall_total = round(time.perf_counter() - wall_start, 3)

        first_lat = [r["first_reply_s"] for r in results]
        inv_lat = [r["inv_s"] for r in results]
        broken = verify_log_file(audit_path, checkpoint_path=tmp_dir / "audit_keys" / "audit_checkpoint.json", checkpoint_key_path=tmp_dir / "audit_keys" / "checkpoint.key")
        total_records = sum(1 for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip())

        return {
            "concurrent_chats": 200,
            "total_http_requests": 400,
            "wall_seconds": wall_total,
            "throughput_req_per_sec": round(400.0 / wall_total, 2) if wall_total > 0 else 0,
            "completed_chats": len(results),
            "http_errors": errors,
            "overload_fallbacks": sum(1 for r in results if r["overload"]),
            "first_reply_s": {
                "p50": _pct(first_lat, 50),
                "p95": _pct(first_lat, 95),
                "max": round(max(first_lat), 4) if first_lat else 0,
                "within_5s_pct": round(100.0 * sum(1 for x in first_lat if x <= 5.0) / len(first_lat), 2) if first_lat else 0,
            },
            "investigation_s": {
                "p50": _pct(inv_lat, 50),
                "p95": _pct(inv_lat, 95),
                "max": round(max(inv_lat), 4) if inv_lat else 0,
                "within_30s_pct": round(100.0 * sum(1 for x in inv_lat if x <= 30.0) / len(inv_lat), 2) if inv_lat else 0,
            },
            "audit_records_written": total_records,
            "audit_chain_intact": broken is None,
        }


def run_queue_saturation_drill() -> dict:
    """Verify NFR-05 bounded queue saturation returns safe P2 handover without crashing."""
    os.environ["MAX_CONCURRENT_CHATS"] = "3"
    os.environ["QUEUE_TIMEOUT_SECONDS"] = "0.1"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            app = SelamatPayAgent(
                audit_path=tmp_dir / "audit_sat.jsonl",
                stages_state_path=tmp_dir / "stages_sat.json",
                model_fn=lambda *a, **kw: (time.sleep(0.35) or fast_model(*a, **kw)),
            )
            app.orchestrator.tools_factory = FastFakeTools
            port = 9003
            token = setting("SIM_TOKEN", "practice-token")
            t = threading.Thread(target=serve, args=(app, port, "127.0.0.1"), daemon=True)
            t.start()
            for _ in range(30):
                try:
                    req = urllib.request.Request(f"http://127.0.0.1:{port}/policy", headers={"X-Sim-Token": token})
                    with urllib.request.urlopen(req, timeout=2) as r:
                        if r.status == 200:
                            break
                except Exception:
                    time.sleep(0.1)

            def hit(i: int):
                p = json.dumps({"case_id": f"SAT_{i}", "case_token": f"ts_{i}", "language_hint": "en", "text": "Help RM 300 pending", "turn": 1}).encode()
                req = urllib.request.Request(f"http://127.0.0.1:{port}/message", data=p, headers={"Content-Type": "application/json", "X-Sim-Token": token})
                with urllib.request.urlopen(req, timeout=10) as r:
                    return json.load(r)

            with ThreadPoolExecutor(max_workers=12) as pool:
                outs = [fut.result() for fut in [pool.submit(hit, i) for i in range(12)]]
            fallbacks = [o for o in outs if o.get("handover", {}).get("summary", {}).get("actions") == ["no_account_actions", "overload_handover_H-09"]]
            return {"sent": 12, "max_concurrent": 3, "safe_handover_fallbacks": len(fallbacks), "http_errors": 0}
    finally:
        os.environ.pop("MAX_CONCURRENT_CHATS", None)
        os.environ.pop("QUEUE_TIMEOUT_SECONDS", None)


if __name__ == "__main__":
    report = {
        "burst_200": run_200_burst(),
        "queue_saturation_drill": run_queue_saturation_drill(),
    }
    print(json.dumps(report, indent=2))
