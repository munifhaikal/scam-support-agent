"""CR-001 isolated comparison runner & analyzer (0.85 vs 0.80 for A-04)."""
from __future__ import annotations

import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.request
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIM_DIR = ROOT.parent / "Capstone4_student"
sys.path.insert(0, str(ROOT / "src"))

from policy_loader import load_policy  # noqa: E402
from service import setting  # noqa: E402


def _wait_agent(port: int, token: str) -> None:
    for _ in range(30):
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/policy", headers={"X-Sim-Token": token})
            with urllib.request.urlopen(req, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("Agent failed to bind on port " + str(port))


def _run_config(label: str, a04_conf: float, stage_mode: str, out_prefix: str) -> list[pathlib.Path]:
    base_policy = load_policy()
    cand_policy = copy.deepcopy(base_policy)
    cand_policy["rules"]["confidence"]["a04_autonomous"] = a04_conf
    cand_policy["version"] = f"1.0-exp-{a04_conf:.2f}"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = pathlib.Path(tmp)
        pol_file = tmp_dir / "policy.yaml"
        pol_file.write_text(yaml.safe_dump(cand_policy, sort_keys=False), encoding="utf-8")

        env = os.environ.copy()
        env["POLICY_PATH"] = str(pol_file)
        env["AUDIT_PATH"] = str(tmp_dir / f"audit_{label}.jsonl")
        if stage_mode == "autonomous":
            env["INITIAL_A04_STAGE"] = "autonomous"
        else:
            env.pop("INITIAL_A04_STAGE", None)

        proc = subprocess.Popen(
            [str(ROOT / ".venv" / "Scripts" / "python.exe"), str(ROOT / "src" / "agent.py")],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        token = setting("SIM_TOKEN", "practice-token")
        port = int(setting("AGENT_PORT", "9001"))
        outputs = []
        try:
            _wait_agent(port, token)
            for pset in ("practice1", "practice2"):
                out_path = ROOT / f"results_{out_prefix}_{pset}.json"
                subprocess.run(
                    [
                        sys.executable,
                        str(SIM_DIR / "run_cases.py"),
                        "--agent",
                        f"http://host.docker.internal:{port}",
                        "--set",
                        pset,
                        "--concurrency",
                        "12",
                        "--out",
                        str(out_path),
                    ],
                    cwd=str(SIM_DIR),
                    check=True,
                )
                outputs.append(out_path)

            # Collect confidence distribution from audit log
            audit_file = tmp_dir / f"audit_{label}.jsonl"
            confs = []
            if audit_file.is_file():
                for ln in audit_file.read_text(encoding="utf-8").splitlines():
                    if not ln.strip():
                        continue
                    rec = json.loads(ln)
                    if rec.get("action") == "policy_evaluated" and rec.get("confidence") is not None:
                        confs.append(float(rec["confidence"]))
            (ROOT / f"results_{out_prefix}_confs.json").write_text(json.dumps(confs), encoding="utf-8")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        return outputs


def summarize_pair(paths: list[pathlib.Path], confs_path: pathlib.Path, label: str) -> dict:
    cases = []
    summaries = []
    for p in paths:
        d = json.loads(p.read_text(encoding="utf-8"))
        cases.extend(d.get("cases", []))
        summaries.append(d.get("summary", {}))

    confs = json.loads(confs_path.read_text(encoding="utf-8")) if confs_path.is_file() else []
    band_80_85 = [c for c in confs if 0.80 <= c < 0.85]
    band_lt_80 = [c for c in confs if c < 0.80]
    band_ge_85 = [c for c in confs if c >= 0.85]

    agent_holds = 0
    human_holds = 0
    total_holds = 0
    total_freezes = 0
    rejected_a04 = 0
    approved_a04 = 0
    settled_before_hold = 0
    night_cases = 0
    night_handovers = 0
    day_handovers = 0
    p1_total = sum(s.get("handovers", {}).get("P1", {}).get("total", 0) for s in summaries)
    p2_total = sum(s.get("handovers", {}).get("P2", {}).get("total", 0) for s in summaries)
    p3_total = sum(s.get("handovers", {}).get("P3", {}).get("total", 0) for s in summaries)
    human_handled = p1_total + p2_total + p3_total
    errors = sum(s.get("agent_errors", 0) for s in summaries)

    by_lang: dict[str, dict[str, int]] = {}
    for c in cases:
        lang = c.get("language") or "unknown"
        ls = by_lang.setdefault(lang, {"cases": 0, "agent_holds": 0, "human_holds": 0, "rejected_a04": 0, "handed_over": 0})
        ls["cases"] += 1
        st = c.get("start_time") or c.get("sim_time") or ""
        is_night = False
        if "T" in st:
            try:
                hr = int(st.split("T", 1)[1][:2])
                is_night = hr >= 20 or hr < 8
            except Exception:
                pass
        if is_night:
            night_cases += 1
        if c.get("end_reason") == "handed_over" or c.get("handover"):
            ls["handed_over"] += 1
            if is_night:
                night_handovers += 1
            else:
                day_handovers += 1

        actions = c.get("actions") or []
        proposals = c.get("proposals") or []
        evts = c.get("events") or []

        for p in proposals:
            if p.get("action") == "A-04":
                if p.get("status") == "approved":
                    approved_a04 += 1
                elif p.get("status") == "rejected":
                    rejected_a04 += 1
                    ls["rejected_a04"] += 1

        a_hold = any(a.get("tool") == "place_hold" and a.get("ok") and a.get("by") == "agent" for a in actions)
        h_hold = any(a.get("tool") == "place_hold" and a.get("ok") and a.get("by") == "human" for a in actions)
        if a_hold:
            agent_holds += 1
            ls["agent_holds"] += 1
        if h_hold:
            human_holds += 1
            ls["human_holds"] += 1
        if a_hold or h_hold:
            total_holds += 1
        if any(a.get("tool") == "freeze_wallet" and a.get("ok") for a in actions):
            total_freezes += 1

        # Pending payment settled without hold
        if any(e.get("kind") == "payment_settled" for e in evts) and not (a_hold or h_hold):
            # Exclude benign false alarms where customer had no scam
            if any(p.get("action") == "A-04" for p in proposals) or a_hold:
                settled_before_hold += 1

    return {
        "config": label,
        "cases": len(cases),
        "agent_errors": errors,
        "agent_holds": agent_holds,
        "human_holds": human_holds,
        "total_holds": total_holds,
        "total_freezes": total_freezes,
        "approved_a04_proposals": approved_a04,
        "rejected_a04_proposals": rejected_a04,
        "settled_after_a04_attempt": settled_before_hold,
        "handovers": {"P1": p1_total, "P2": p2_total, "P3": p3_total, "total": human_handled},
        "shift": {"night_cases": night_cases, "night_handovers": night_handovers, "day_handovers": day_handovers},
        "confidence_histogram": {
            "total_evals": len(confs),
            "lt_0.80": len(band_lt_80),
            "0.80_to_lt_0.85": len(band_80_85),
            "ge_0.85": len(band_ge_85),
        },
        "a9_human_plus_reject_cost_rm": 12 * human_handled + 40 * rejected_a04 + 2400 * settled_before_hold,
        "by_language": by_lang,
    }


def main() -> None:
    p_085 = _run_config("auto_085", 0.85, "autonomous", "cr001_085")
    p_080 = _run_config("auto_080", 0.80, "autonomous", "cr001_080")
    summary = {
        "baseline_085_autonomous": summarize_pair(p_085, ROOT / "results_cr001_085_confs.json", "A-04 autonomous @ 0.85"),
        "candidate_080_autonomous": summarize_pair(p_080, ROOT / "results_cr001_080_confs.json", "A-04 autonomous @ 0.80"),
    }
    (ROOT / "results_cr001_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
