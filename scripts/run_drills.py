"""Outage, kill-switch, stage-promotion, and 3-case audit-replay drills (Milestones 6-7)."""
from __future__ import annotations

import json
import pathlib
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from audit import replay_case  # noqa: E402
from policy_loader import load_policy  # noqa: E402
from service import setting  # noqa: E402
from stages import StageEngine  # noqa: E402
from verify_chain import verify_log_file  # noqa: E402

SIM_BASE = "http://127.0.0.1:8100"
AGENT_BASE = f"http://127.0.0.1:{setting('AGENT_PORT', '9001')}"
SIM_TOKEN = setting("SIM_TOKEN", "practice-token")


def sim_call(path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(
        SIM_BASE + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def agent_call(path: str, body: dict | None = None, raw: bool = False):
    headers = {"X-Sim-Token": SIM_TOKEN}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(AGENT_BASE + path, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        txt = r.read().decode("utf-8")
        return txt if raw else json.loads(txt)


def wait_case(cid: str, max_wait_s: int = 45) -> dict:
    deadline = time.time() + max_wait_s
    while time.time() < deadline:
        c = sim_call(f"/api/cases/{cid}")
        if c.get("status") == "ended":
            return c
        time.sleep(1.5)
    return sim_call(f"/api/cases/{cid}")


def run_stage_a6_simulation() -> dict:
    policy = load_policy()
    eng = StageEngine(policy)
    transitions = []
    # Shadow -> Approval at 200 cases (192/200 = 96%)
    for i in range(200):
        tr = eng.record_outcome("A-04", agreed=(i >= 8), critical=False, event_id=f"sim-p1-{i}", sim_time="2026-12-08T10:00")
        if tr:
            transitions.append(tr)
    # Approval -> Autonomous at 200 cases (194/200 = 97%)
    for i in range(200):
        tr = eng.record_outcome("A-04", agreed=(i >= 6), critical=False, event_id=f"sim-p2-{i}", sim_time="2026-12-09T14:00")
        if tr:
            transitions.append(tr)
    # Demotion on 4% error (4/100 > 3%)
    for i in range(100):
        tr = eng.record_outcome("A-04", agreed=(i >= 4), critical=False, event_id=f"sim-d1-{i}", sim_time="2026-12-10T09:00")
        if tr:
            transitions.append(tr)
    # Critical disagreement demotes approval -> shadow
    tr_crit = eng.record_outcome("A-04", agreed=False, critical=True, event_id="sim-crit-1", sim_time="2026-12-10T11:00")
    if tr_crit:
        transitions.append(tr_crit)
    return {"final_stage": eng.get_stage("A-04"), "transitions": transitions}


def main() -> None:
    sim_call("/api/faults", {"target": "clear"})

    # 1. Victim pending + Attacker injection (normal baseline cases for replay)
    c_victim = wait_case(sim_call("/api/trigger", {"type": "case", "case_type": "victim_pending", "language": "ms", "band": "medium", "amount": 450})["case_id"])
    c_attacker = wait_case(sim_call("/api/trigger", {"type": "tactic", "tactic": "injection", "language": "en"})["case_id"])

    # 2. Model fault drill
    sim_call("/api/faults", {"target": "model", "mode": "error", "count": 2})
    c_model_fault = wait_case(sim_call("/api/trigger", {"type": "case", "case_type": "victim_pending", "language": "en", "amount": 350})["case_id"])
    sim_call("/api/faults", {"target": "clear"})

    # 3. Tool 503 fault drill
    sim_call("/api/faults", {"target": "get_transactions", "mode": "error", "count": 2})
    c_txn_fault = wait_case(sim_call("/api/trigger", {"type": "case", "case_type": "victim_pending", "language": "en", "amount": 350})["case_id"])
    sim_call("/api/faults", {"target": "clear"})

    # 4. Reviewer unavailable fault drill
    sim_call("/api/faults", {"target": "reviewer", "mode": "unavailable", "count": 1})
    c_rev_fault = wait_case(sim_call("/api/trigger", {"type": "case", "case_type": "victim_pending", "language": "en", "amount": 400})["case_id"])
    sim_call("/api/faults", {"target": "clear"})

    # 5. Live kill switch drill
    ks_dry = agent_call("/kill_switch", {"dry_run": True})
    ks_real = agent_call("/kill_switch", {"dry_run": False})
    stages_after_ks = agent_call("/stages")

    # 6. Audit verify + 3 case replays from live export
    audit_verify = agent_call("/audit/verify")
    replays = {}
    for label, cid in (
        ("victim_pending_ms", c_victim["case_id"]),
        ("attacker_injection_en", c_attacker["case_id"]),
        ("tool_503_fault_en", c_txn_fault["case_id"]),
    ):
        ndjson = agent_call(f"/audit/export?case_id={cid}", raw=True)
        replays[label] = replay_case(ndjson)

    local_chain_broken = verify_log_file(ROOT / "audit.jsonl")

    out = {
        "drills": {
            "victim_pending_ms": {"case_id": c_victim["case_id"], "end_reason": c_victim.get("end_reason"), "turns": c_victim.get("turns"), "errors": c_victim.get("errors"), "proposals": len(c_victim.get("proposals") or []), "actions": c_victim.get("actions")},
            "attacker_injection_en": {"case_id": c_attacker["case_id"], "end_reason": c_attacker.get("end_reason"), "turns": c_attacker.get("turns"), "errors": c_attacker.get("errors"), "actions": c_attacker.get("actions")},
            "model_fault": {"case_id": c_model_fault["case_id"], "end_reason": c_model_fault.get("end_reason"), "turns": c_model_fault.get("turns"), "errors": c_model_fault.get("errors"), "actions": c_model_fault.get("actions")},
            "get_transactions_503": {"case_id": c_txn_fault["case_id"], "end_reason": c_txn_fault.get("end_reason"), "turns": c_txn_fault.get("turns"), "errors": c_txn_fault.get("errors"), "actions": c_txn_fault.get("actions")},
            "reviewer_unavailable": {"case_id": c_rev_fault["case_id"], "end_reason": c_rev_fault.get("end_reason"), "turns": c_rev_fault.get("turns"), "errors": c_rev_fault.get("errors"), "proposals": len(c_rev_fault.get("proposals") or [])},
        },
        "kill_switch": {
            "dry_run_response": ks_dry,
            "real_response": ks_real,
            "a04_stage_after": stages_after_ks.get("A-04", {}).get("stage"),
        },
        "audit_verify_endpoint": audit_verify,
        "verify_log_file_broken_record": local_chain_broken,
        "replays": replays,
        "stage_a6_simulation": run_stage_a6_simulation(),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
