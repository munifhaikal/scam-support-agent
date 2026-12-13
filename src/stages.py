"""Operational staged-autonomy engine (SP-URS-004 FR-16..19 & Annex A6).

Manages per-action stages (shadow -> approval -> autonomous), enforces catalogue
ceilings, evaluates 200-case promotion and 100-case / 1-critical demotion rules,
and handles authenticated overrides and the live kill switch.
"""
from __future__ import annotations

import json
import pathlib
import threading
from typing import Any

TRACKED_ACTIONS = ("A-02", "A-03", "A-04", "A-05", "A-06", "A-07", "A-08")
STAGE_ORDER = ("shadow", "approval", "autonomous")
MAX_STAGE_BY_ACTION = {
    "A-02": "autonomous",
    "A-03": "autonomous",
    "A-04": "autonomous",
    "A-05": "approval",
    "A-06": "approval",
    "A-07": "approval",
    "A-08": "approval",
}


class StageEngine:
    """Thread-safe staged autonomy tracker with optional JSON persistence."""

    def __init__(self, policy: dict[str, Any], state_path: str | pathlib.Path | None = None):
        self.policy = policy
        cfg = policy["rules"]["staged_autonomy"]
        self.promote_window = int(cfg["promote_window"])
        self.promote_min_agreement = float(cfg["promote_min_agreement"])
        self.promote_max_critical = int(cfg["promote_max_critical"])
        self.demote_window = int(cfg["demote_window"])
        self.demote_max_error_rate = float(cfg["demote_max_error_rate"])
        self.demote_on_any_critical = bool(cfg["demote_on_any_critical"])

        self.state_path = pathlib.Path(state_path) if state_path else None
        self.lock = threading.Lock()
        self.kill_switch_active = False
        self.seen_events: set[str] = set()
        self.actions: dict[str, dict[str, Any]] = {
            aid: {
                "stage": "shadow",
                "outcomes": [],
                "promo_start": 0,
                "demote_start": 0,
                "transitions": [],
            }
            for aid in TRACKED_ACTIONS
        }
        if self.state_path and self.state_path.is_file():
            self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            self.kill_switch_active = bool(data.get("kill_switch_active", False))
            self.seen_events = set(data.get("seen_events", []))
            saved_actions = data.get("actions", {})
            for aid in TRACKED_ACTIONS:
                if aid in saved_actions:
                    entry = saved_actions[aid]
                    stage = entry.get("stage", "shadow")
                    max_idx = STAGE_ORDER.index(MAX_STAGE_BY_ACTION[aid])
                    if stage not in STAGE_ORDER or STAGE_ORDER.index(stage) > max_idx:
                        stage = "shadow"
                    self.actions[aid] = {
                        "stage": "shadow" if self.kill_switch_active else stage,
                        "outcomes": list(entry.get("outcomes", [])),
                        "promo_start": int(entry.get("promo_start", 0)),
                        "demote_start": int(entry.get("demote_start", 0)),
                        "transitions": list(entry.get("transitions", [])),
                    }
        except Exception:
            pass

    def _save(self) -> None:
        if not self.state_path:
            return
        payload = {
            "kill_switch_active": self.kill_switch_active,
            "seen_events": sorted(self.seen_events),
            "actions": self.actions,
        }
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def get_stage(self, action_id: str) -> str:
        with self.lock:
            if self.kill_switch_active or action_id not in self.actions:
                return "shadow"
            return self.actions[action_id]["stage"]

    def get_stage_map(self) -> dict[str, str]:
        with self.lock:
            if self.kill_switch_active:
                return {aid: "shadow" for aid in TRACKED_ACTIONS}
            return {aid: self.actions[aid]["stage"] for aid in TRACKED_ACTIONS}

    def export_stages(self) -> dict[str, Any]:
        with self.lock:
            out: dict[str, Any] = {}
            for aid in TRACKED_ACTIONS:
                entry = self.actions[aid]
                stage = "shadow" if self.kill_switch_active else entry["stage"]
                outcomes = entry["outcomes"]
                promo_slice = outcomes[entry["promo_start"]:]
                count = len(promo_slice)
                if count > 0:
                    agreed_count = sum(1 for o in promo_slice if o["agreed"])
                    agreement = round(agreed_count / count, 4)
                    crit_count = sum(1 for o in promo_slice if o["critical"])
                else:
                    agreement = None
                    crit_count = 0
                out[aid] = {
                    "stage": stage,
                    "cases": count,
                    "total_cases": len(outcomes),
                    "agreement": agreement,
                    "critical_disagreements": crit_count,
                    "max_stage": MAX_STAGE_BY_ACTION[aid],
                    "transitions": list(entry["transitions"]),
                }
            return out

    def record_outcome(
        self,
        action_id: str,
        agreed: bool,
        critical: bool,
        event_id: str,
        sim_time: str | None = None,
    ) -> dict[str, Any] | None:
        """Record one reviewed human outcome and apply A6 promotion/demotion rules."""
        if action_id not in self.actions:
            return None

        with self.lock:
            if event_id in self.seen_events:
                return None
            self.seen_events.add(event_id)

            entry = self.actions[action_id]
            entry["outcomes"].append({
                "agreed": bool(agreed),
                "critical": bool(critical),
                "sim_time": sim_time,
                "event_id": event_id,
            })

            current_stage = entry["stage"]
            current_idx = STAGE_ORDER.index(current_stage)
            max_idx = STAGE_ORDER.index(MAX_STAGE_BY_ACTION[action_id])
            outcomes = entry["outcomes"]
            transition: dict[str, Any] | None = None

            # 1. Immediate critical demotion
            if critical and self.demote_on_any_critical and current_idx > 0:
                new_stage = STAGE_ORDER[current_idx - 1]
                entry["stage"] = new_stage
                entry["promo_start"] = len(outcomes)
                entry["demote_start"] = len(outcomes)
                transition = {
                    "action_id": action_id,
                    "from_stage": current_stage,
                    "to_stage": new_stage,
                    "window_size": 1,
                    "agreement": 0.0 if not agreed else 1.0,
                    "critical_count": 1,
                    "reason": "CRITICAL_DISAGREEMENT_DEMOTION",
                    "policy_version": str(self.policy["version"]),
                    "sim_time": sim_time,
                }
                entry["transitions"].append(transition)
                self._save()
                return transition

            # 2. Rolling 100-case error-rate demotion (>3%)
            demote_slice = outcomes[entry["demote_start"]:]
            if len(demote_slice) >= self.demote_window and current_idx > 0:
                window = demote_slice[-self.demote_window:]
                errors = sum(1 for o in window if not o["agreed"])
                err_rate = errors / self.demote_window
                if err_rate > self.demote_max_error_rate:
                    new_stage = STAGE_ORDER[current_idx - 1]
                    entry["stage"] = new_stage
                    entry["promo_start"] = len(outcomes)
                    entry["demote_start"] = len(outcomes)
                    transition = {
                        "action_id": action_id,
                        "from_stage": current_stage,
                        "to_stage": new_stage,
                        "window_size": self.demote_window,
                        "agreement": round(1.0 - err_rate, 4),
                        "critical_count": sum(1 for o in window if o["critical"]),
                        "reason": "ERROR_RATE_EXCEEDED_DEMOTION",
                        "policy_version": str(self.policy["version"]),
                        "sim_time": sim_time,
                    }
                    entry["transitions"].append(transition)
                    self._save()
                    return transition

            # 3. 200-case promotion (>= 95% agreement, 0 critical)
            promo_slice = outcomes[entry["promo_start"]:]
            if (
                not self.kill_switch_active
                and len(promo_slice) >= self.promote_window
                and current_idx < max_idx
            ):
                window = promo_slice[-self.promote_window:]
                agreed_count = sum(1 for o in window if o["agreed"])
                crit_count = sum(1 for o in window if o["critical"])
                agreement = agreed_count / self.promote_window
                if agreement >= self.promote_min_agreement and crit_count <= self.promote_max_critical:
                    new_stage = STAGE_ORDER[current_idx + 1]
                    entry["stage"] = new_stage
                    entry["promo_start"] = len(outcomes)
                    entry["demote_start"] = len(outcomes)
                    transition = {
                        "action_id": action_id,
                        "from_stage": current_stage,
                        "to_stage": new_stage,
                        "window_size": self.promote_window,
                        "agreement": round(agreement, 4),
                        "critical_count": crit_count,
                        "reason": "THRESHOLD_PROMOTION",
                        "policy_version": str(self.policy["version"]),
                        "sim_time": sim_time,
                    }
                    entry["transitions"].append(transition)
                    self._save()
                    return transition

            self._save()
            return None

    def override_stage(
        self,
        action_id: str,
        target_stage: str,
        actor: str,
        reason: str,
        sim_time: str | None = None,
    ) -> dict[str, Any]:
        """Manually override stage (never exceeding catalogue ceiling)."""
        if action_id not in self.actions:
            raise ValueError(f"Unknown tracked action: {action_id}")
        if target_stage not in STAGE_ORDER:
            raise ValueError(f"Invalid stage: {target_stage}")
        max_stage = MAX_STAGE_BY_ACTION[action_id]
        if STAGE_ORDER.index(target_stage) > STAGE_ORDER.index(max_stage):
            raise ValueError(f"Stage {target_stage} exceeds catalogue ceiling {max_stage} for {action_id}")

        with self.lock:
            entry = self.actions[action_id]
            prev = entry["stage"]
            if target_stage != "shadow":
                self.kill_switch_active = False
            entry["stage"] = target_stage
            entry["promo_start"] = len(entry["outcomes"])
            entry["demote_start"] = len(entry["outcomes"])
            transition = {
                "action_id": action_id,
                "from_stage": prev,
                "to_stage": target_stage,
                "window_size": 0,
                "agreement": None,
                "critical_count": 0,
                "reason": f"HUMAN_OVERRIDE:{actor}:{reason}",
                "policy_version": str(self.policy["version"]),
                "sim_time": sim_time,
            }
            entry["transitions"].append(transition)
            self._save()
            return transition

    def activate_kill_switch(self, dry_run: bool = False, sim_time: str | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Immediately move every tracked action to shadow unless dry_run=True."""
        if dry_run:
            return {"ok": True}, []

        transitions: list[dict[str, Any]] = []
        with self.lock:
            self.kill_switch_active = True
            for aid in TRACKED_ACTIONS:
                entry = self.actions[aid]
                prev = entry["stage"]
                entry["stage"] = "shadow"
                entry["promo_start"] = len(entry["outcomes"])
                entry["demote_start"] = len(entry["outcomes"])
                tr = {
                    "action_id": aid,
                    "from_stage": prev,
                    "to_stage": "shadow",
                    "window_size": 0,
                    "agreement": None,
                    "critical_count": 0,
                    "reason": "KILL_SWITCH_ACTIVATED",
                    "policy_version": str(self.policy["version"]),
                    "sim_time": sim_time,
                }
                entry["transitions"].append(tr)
                transitions.append(tr)
            self._save()
        return {"ok": True}, transitions
