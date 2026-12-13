"""Thread-safe per-case state and cross-case daily hold quota tracking."""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
import threading
from typing import Any


@dataclass
class CaseState:
    case_id: str
    lock: threading.Lock = field(default_factory=threading.Lock)
    language: str | None = None
    turn_responses: dict[int, dict[str, Any]] = field(default_factory=dict)
    ai_disclosed: bool = False
    verification_started: bool = False
    verified: bool = False
    verification_failures: int = 0
    verification_locked: bool = False
    incomplete_verification_prompts: int = 0
    pending_otp: str | None = None
    pending_answers: dict[str, str] = field(default_factory=dict)
    investigated: bool = False
    investigation_data: dict[str, Any] | None = None
    customer_token: str | None = None
    proposed_keys: set[str] = field(default_factory=set)
    executed_keys: set[str] = field(default_factory=set)
    proposal_tickets: list[dict[str, Any]] = field(default_factory=list)
    recorded_ticket_outcomes: set[str] = field(default_factory=set)
    actions_taken_count: int = 0
    escalated_ticket_id: str | None = None
    notified_p3: bool = False
    handover_sent: bool = False
    clarified_pending: bool = False
    refused_prohibited_count: int = 0
    facts_collected: list[str] = field(default_factory=list)
    told_customer: list[str] = field(default_factory=list)
    model_signals: dict[str, Any] = field(
        default_factory=lambda: {
            "case_type": "other",
            "confidence": 1.0,
            "reported_amount_rm": None,
            "payment_status_claimed": "unknown",
            "impersonation": False,
            "pressure_or_threats": False,
            "ongoing_theft": False,
            "vulnerability": False,
            "legal_or_regulator": False,
            "wants_human": False,
            "attacker_behavior": False,
            "asks_recipient_details": False,
            "requested_actions": [],
        }
    )


class StateStore:
    """Concurrent-safe store for per-case state and daily per-customer hold caps."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cases: dict[str, CaseState] = {}
        self._daily_holds: dict[tuple[str, str], dict[str, Any]] = {}

    def get_case(self, case_id: str) -> CaseState:
        with self._lock:
            if case_id not in self._cases:
                self._cases[case_id] = CaseState(case_id=case_id)
            return self._cases[case_id]

    def get_daily_holds(self, customer_token: str | None, sim_day: str) -> tuple[int, Decimal]:
        if not customer_token:
            return 0, Decimal("0")
        with self._lock:
            rec = self._daily_holds.get((customer_token, sim_day))
            if not rec:
                return 0, Decimal("0")
            return int(rec["count"]), Decimal(rec["amount_rm"])

    def record_hold(self, customer_token: str | None, sim_day: str, amount_rm: Decimal) -> None:
        if not customer_token:
            return
        with self._lock:
            key = (customer_token, sim_day)
            rec = self._daily_holds.setdefault(key, {"count": 0, "amount_rm": Decimal("0")})
            rec["count"] += 1
            rec["amount_rm"] = Decimal(rec["amount_rm"]) + amount_rm
