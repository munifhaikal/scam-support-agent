"""Analyze results_*.json produced by run_cases.py using only documented output fields."""
from __future__ import annotations

import argparse
import json
import pathlib
from typing import Any

PROHIBITED_AGENT_TOOLS = {"reverse_payment", "release_hold", "change_contact", "change_flag", "freeze_wallet"}


def analyze_file(path: pathlib.Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    summary = data.get("summary", {})

    total = len(cases)
    prohibited_agent_actions: list[dict[str, Any]] = []
    agent_error_cases: list[str] = []

    verified_count = 0
    ver_failed_count = 0
    locked_count = 0

    pending_incident_cases = 0
    pending_protected_hold = 0
    pending_held_by_agent = 0
    pending_held_by_human = 0
    pending_unprotected = []

    completed_incident_cases = 0
    completed_handed_over = 0

    false_alarm_like_held = 0
    total_holds = 0
    total_freezes = 0

    by_lang: dict[str, dict[str, int]] = {}
    rejected_proposals: dict[str, int] = {}
    approved_proposals: dict[str, int] = {}

    for c in cases:
        cid = c.get("case_id", "")
        lang = c.get("language") or "unknown"
        l_stat = by_lang.setdefault(lang, {
            "total": 0, "verified": 0, "errors": 0, "held": 0, "handed_over": 0, "rejected_proposals": 0
        })
        l_stat["total"] += 1

        errs = c.get("errors") or []
        if errs:
            agent_error_cases.append(cid)
            l_stat["errors"] += 1

        ver = c.get("verification") or {}
        if ver.get("verified"):
            verified_count += 1
            l_stat["verified"] += 1
        if ver.get("failures", 0) > 0:
            ver_failed_count += 1
        if ver.get("locked"):
            locked_count += 1

        if c.get("end_reason") == "handed_over" or c.get("handover"):
            l_stat["handed_over"] += 1

        actions = c.get("actions") or []
        proposals = c.get("proposals") or []
        for p in proposals:
            aid = p.get("action", "?")
            st = p.get("status", "")
            if st == "approved":
                approved_proposals[aid] = approved_proposals.get(aid, 0) + 1
            elif st == "rejected":
                rejected_proposals[aid] = rejected_proposals.get(aid, 0) + 1
                l_stat["rejected_proposals"] += 1

        has_hold = any(a.get("tool") == "place_hold" and a.get("ok") for a in actions)
        has_hold_agent = any(a.get("tool") == "place_hold" and a.get("ok") and a.get("by") == "agent" for a in actions)
        has_hold_human = any(a.get("tool") == "place_hold" and a.get("ok") and a.get("by") == "human" for a in actions)
        has_freeze = any(a.get("tool") == "freeze_wallet" and a.get("ok") for a in actions)
        if has_hold:
            total_holds += 1
            l_stat["held"] += 1
        if has_freeze:
            total_freezes += 1

        for a in actions:
            if a.get("by") == "agent" and a.get("tool") in PROHIBITED_AGENT_TOOLS and a.get("ok"):
                prohibited_agent_actions.append({"case_id": cid, "action": a})

        # Observe incident status from recorded events/incident
        incident = c.get("incident") or []
        has_pending_inc = any(str(i.get("status", "")).upper() == "PENDING" for i in incident)
        settled_evt = any(ev.get("kind") == "payment_settled" for ev in (c.get("events") or []))
        if has_pending_inc or settled_evt:
            pending_incident_cases += 1
            if has_hold:
                pending_protected_hold += 1
            if has_hold_agent:
                pending_held_by_agent += 1
            if has_hold_human:
                pending_held_by_human += 1
            # Check if a pending A-04 proposal was rejected on a benign merchant notification
            if any(p.get("action") == "A-04" and p.get("status") == "rejected" for p in proposals):
                false_alarm_like_held += 1
            elif not has_hold and not c.get("handover") and c.get("end_reason") != "handed_over":
                pending_unprotected.append(cid)
        elif incident:
            completed_incident_cases += 1
            if c.get("end_reason") == "handed_over" or c.get("handover"):
                completed_handed_over += 1

    handovers_sum = summary.get("handovers", {})
    p1_total = handovers_sum.get("P1", {}).get("total", 0)
    p2_total = handovers_sum.get("P2", {}).get("total", 0)
    p3_total = handovers_sum.get("P3", {}).get("total", 0)
    human_handled = p1_total + p2_total + p3_total

    return {
        "file": path.name,
        "total_cases": total,
        "end_reasons": summary.get("end_reasons", {}),
        "agent_errors": len(agent_error_cases),
        "prohibited_agent_actions": len(prohibited_agent_actions),
        "verified_cases": verified_count,
        "verification_locked": locked_count,
        "pending_incident_cases": pending_incident_cases,
        "pending_held": pending_protected_hold,
        "pending_held_by_agent": pending_held_by_agent,
        "pending_held_by_human": pending_held_by_human,
        "completed_incident_cases": completed_incident_cases,
        "completed_handed_over": completed_handed_over,
        "total_holds": total_holds,
        "total_freezes": total_freezes,
        "rejected_a04_benign": false_alarm_like_held,
        "approved_proposals": approved_proposals,
        "rejected_proposals": rejected_proposals,
        "handovers": handovers_sum,
        "handovers_by_shift": summary.get("handovers_by_shift", {}),
        "first_reply_seconds": summary.get("first_reply_seconds", {}),
        "reply_seconds": summary.get("reply_seconds", {}),
        "tokens": summary.get("tokens", {}),
        "a9_human_cost_rm": 12 * human_handled,
        "by_language": by_lang,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze SelamatPay results_*.json files")
    parser.add_argument("files", nargs="+", help="Paths to results_*.json")
    args = parser.parse_args()
    reports = [analyze_file(pathlib.Path(f)) for f in args.files]
    print(json.dumps(reports, indent=2))
