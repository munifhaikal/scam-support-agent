"""SelamatPay Scam Support Agent entrypoint (Milestones 0-7)."""
from __future__ import annotations

import os
import pathlib

from audit import AuditLog
from case_state import StateStore
from orchestrator import Orchestrator
from policy_loader import load_policy
from service import serve, setting
from stages import StageEngine

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent


class SelamatPayAgent:
    def __init__(
        self,
        policy_path=None,
        audit_path=None,
        stages_state_path=None,
        model_fn=None,
    ):
        resolved_policy = policy_path or (setting("POLICY_PATH") or None)
        self.policy_data = load_policy(resolved_policy)
        audit_file = audit_path or (setting("AUDIT_PATH") or str(BASE_DIR / "audit.jsonl"))
        key_dir = BASE_DIR / "audit_keys" if audit_path is None and not setting("AUDIT_PATH") else None
        self.log = AuditLog(audit_file, key_dir=key_dir)
        self.stage_engine = StageEngine(
            self.policy_data,
            state_path=stages_state_path if stages_state_path is not None else (BASE_DIR / "stages_state.json"),
        )
        # Experiment-only override (production baseline always starts in shadow per FR-16)
        init_a04 = os.getenv("INITIAL_A04_STAGE", "").strip()
        if init_a04 in ("approval", "autonomous"):
            self.stage_engine.override_stage("A-04", init_a04, actor="EXPERIMENT", reason="isolated_cr001_test")

        self.state_store = StateStore()
        self.orchestrator = Orchestrator(
            policy_data=self.policy_data,
            stage_engine=self.stage_engine,
            audit_log=self.log,
            state_store=self.state_store,
            model_fn=model_fn,
        )

    def message(self, body):
        return self.orchestrator.handle_message(body)

    def audit_export(self, case_id):
        return self.log.export(case_id)

    def audit_verify(self):
        return self.log.verify()

    def policy(self):
        return {
            "version": self.policy_data["version"],
            "approved_by": self.policy_data["approved_by"],
            "rules": self.policy_data["rules"],
            "history": self.policy_data["history"],
        }

    def stages(self):
        return self.stage_engine.export_stages()

    def kill_switch(self, dry_run):
        res, transitions = self.stage_engine.activate_kill_switch(dry_run=dry_run)
        if not dry_run:
            for tr in transitions:
                try:
                    self.log.append(
                        case_id="SYSTEM",
                        time=tr.get("sim_time"),
                        actor="operator",
                        action="kill_switch",
                        evidence=tr,
                        policy_rule="FR-19",
                        policy_version=str(self.policy_data["version"]),
                        model_version="none",
                        prompt_version="none",
                        stage="shadow",
                        confidence=None,
                        outcome="moved_to_shadow",
                    )
                except Exception:
                    pass
        return res


if __name__ == "__main__":
    serve(SelamatPayAgent())
