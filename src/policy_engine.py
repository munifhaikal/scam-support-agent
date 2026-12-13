"""Pure deterministic policy engine for SelamatPay (SP-URS-004 Annex A).

All risk arithmetic, tiering, matrix lookup, mandatory handover rules (H-01..H-10),
action catalogue gates (A-01..A-11), daily/case limits, kill switch, and A8 emergency
hold logic live here in pure Python code. The LLM never executes or overrides policy.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

PRIORITY_RANK = {None: 0, "P3": 1, "P2": 2, "P1": 3}


def _to_decimal(value: Decimal | int | float | str) -> Decimal:
    """Convert a numeric RM value to Decimal without binary float drift."""
    d = value if isinstance(value, Decimal) else Decimal(str(value))
    if d < Decimal("0"):
        raise ValueError(f"Negative RM amount is not allowed: {value}")
    return d


def higher_priority(p1: str | None, p2: str | None) -> str | None:
    """Return the more urgent priority among P1 > P2 > P3 > None."""
    if p1 not in PRIORITY_RANK or p2 not in PRIORITY_RANK:
        raise ValueError(f"Invalid priority: {p1!r}, {p2!r}")
    return p1 if PRIORITY_RANK[p1] >= PRIORITY_RANK[p2] else p2


@dataclass(frozen=True)
class RiskInputs:
    amount_already_lost_rm: Decimal | int | float | str = Decimal("0")
    pending_outgoing_rm: Decimal | int | float | str = Decimal("0")
    money_already_left: bool | None = None
    new_account_lt_30d: bool = False
    new_payee: bool = False
    device_or_location_change_24h: bool = False
    impersonation: bool = False
    pressure_or_threats: bool = False
    repeat_victim_90d: bool = False
    mule_indicator: bool = False


@dataclass(frozen=True)
class RiskAssessment:
    amount_at_risk: Decimal
    tier: str
    score: int
    band: str
    factors: dict[str, int]


@dataclass(frozen=True)
class PolicyInput:
    risk_inputs: RiskInputs
    verified: bool = False
    verification_failures: int = 0
    verification_conflict: bool = False
    extra_step_up_verified: bool = False
    confidence: float | None = 1.0
    conflicting_evidence: bool = False
    vulnerability_signals: bool = False
    legal_or_regulator_mention: bool = False
    customer_wants_human_or_disputes: bool = False
    attacker_signals: bool = False
    system_failure: bool = False
    ongoing_theft_claimed: bool = False
    has_pending_outgoing: bool = False
    pending_txn_amount_rm: Decimal | int | float | str | None = None
    requested_actions: tuple[str, ...] = ()
    stages: dict[str, str] = field(default_factory=dict)
    kill_switch_active: bool = False
    actions_taken_in_case: int = 0
    daily_held_rm: Decimal | int | float | str = Decimal("0")
    daily_holds_count: int = 0
    p1_waiting_minutes: float = 0.0
    turn_number: int = 1


@dataclass(frozen=True)
class ActionDecision:
    action_id: str
    mode: str  # "execute", "propose", "refuse", "blocked"
    emergency: bool
    reason_codes: tuple[str, ...]
    effective_stage: str | None


@dataclass(frozen=True)
class PolicyDecision:
    policy_version: str
    risk: RiskAssessment
    handover_required: bool
    handover_priority: str | None
    notify_queue_priority: str | None
    triggered_handover_rules: tuple[str, ...]
    actions: dict[str, ActionDecision]
    refusals: tuple[str, ...]
    reason_codes: tuple[str, ...]
    emergency_hold_triggered: bool


def compute_tier(ar: Decimal, policy: dict[str, Any]) -> tuple[str, int]:
    """Map Amount at Risk (RM) to (tier, score_points) using contiguous half-open intervals."""
    tiers = policy["rules"]["tiers"]
    for tier_name in ("T0", "T1", "T2", "T3"):
        cfg = tiers[tier_name]
        low = _to_decimal(cfg["min_rm"])
        high_raw = cfg.get("max_exclusive_rm")
        high = None if high_raw is None else _to_decimal(high_raw)
        if ar >= low and (high is None or ar < high):
            return tier_name, int(cfg["points"])
    raise ValueError(f"Could not classify AR into a tier: {ar}")


def assess_risk(risk_inputs: RiskInputs, policy: dict[str, Any]) -> RiskAssessment:
    """Compute Amount at Risk, tier, factor points, total score, and risk band."""
    lost = _to_decimal(risk_inputs.amount_already_lost_rm)
    pending = _to_decimal(risk_inputs.pending_outgoing_rm)
    ar = lost + pending

    tier, tier_points = compute_tier(ar, policy)
    factors: dict[str, int] = {"amount_at_risk_tier": tier_points}
    rf = policy["rules"]["risk_factors"]

    already_left = (lost > Decimal("0")) if risk_inputs.money_already_left is None else bool(risk_inputs.money_already_left)
    checks = (
        ("money_already_left", already_left),
        ("new_account_lt_30d", risk_inputs.new_account_lt_30d),
        ("new_payee", risk_inputs.new_payee),
        ("device_or_location_change_24h", risk_inputs.device_or_location_change_24h),
        ("impersonation", risk_inputs.impersonation),
        ("pressure_or_threats", risk_inputs.pressure_or_threats),
        ("repeat_victim_90d", risk_inputs.repeat_victim_90d),
        ("mule_indicator", risk_inputs.mule_indicator),
    )
    for key, active in checks:
        if active:
            factors[key] = int(rf[key])

    score = sum(factors.values())
    bands = policy["rules"]["bands"]
    band = "high"
    for b_name in ("low", "medium", "high"):
        b_cfg = bands[b_name]
        b_min = int(b_cfg["min"])
        b_max = b_cfg.get("max")
        if score >= b_min and (b_max is None or score <= int(b_max)):
            band = b_name
            break

    return RiskAssessment(
        amount_at_risk=ar,
        tier=tier,
        score=score,
        band=band,
        factors=factors,
    )


def decide(inp: PolicyInput, policy: dict[str, Any]) -> PolicyDecision:
    """Evaluate mandatory handovers, matrix routing, and action permissions deterministically."""
    rules = policy["rules"]
    catalogue = rules["catalogue"]
    limits = rules["limits"]
    conf_cfg = rules["confidence"]
    emerg_cfg = rules["emergency_hold"]

    risk = assess_risk(inp.risk_inputs, policy)
    matrix_cell = rules["decision_matrix"][risk.tier][risk.band]

    triggered: list[str] = []
    reason_codes: list[str] = []
    handover_required = bool(matrix_cell["handover_required"])
    handover_priority: str | None = matrix_cell.get("handover_priority")
    notify_queue_priority: str | None = matrix_cell.get("notify_queue_priority")

    urgent_context = (
        inp.has_pending_outgoing
        or inp.ongoing_theft_claimed
        or risk.band == "high"
        or risk.tier == "T3"
    )

    # H-01: High risk band
    if risk.band == "high":
        triggered.append("H-01")
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P2" if risk.tier == "T0" else "P1")

    # H-02: AR >= RM 5,000 (T3)
    if risk.tier == "T3":
        triggered.append("H-02")
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P2" if risk.band == "low" else "P1")

    # H-03: Vulnerability signals
    if inp.vulnerability_signals:
        triggered.append("H-03")
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P1" if urgent_context else "P2")

    # H-04: Police, lawyers, media, or regulators mentioned
    if inp.legal_or_regulator_mention:
        triggered.append("H-04")
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P1" if urgent_context else "P2")

    # H-05: Customer disputes the agent or wants a human
    if inp.customer_wants_human_or_disputes:
        triggered.append("H-05")
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P3")

    # H-06: Two failed verifications or conflicting details
    max_ver_failures = int(rules["verification"]["max_failures"])
    if inp.verification_failures >= max_ver_failures or inp.verification_conflict:
        triggered.append("H-06")
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P1" if urgent_context else "P2")

    # H-07: Conflicting evidence or confidence below floor (0.70)
    min_to_act = float(conf_cfg["min_to_act"])
    low_confidence = inp.confidence is None or float(inp.confidence) < min_to_act
    if inp.conflicting_evidence or low_confidence:
        triggered.append("H-07")
        handover_required = True
        h7_prio = "P2" if (risk.amount_at_risk > Decimal("0") or inp.has_pending_outgoing) else "P3"
        handover_priority = higher_priority(handover_priority, h7_prio)

    # H-08: Attacker behaviour
    if inp.attacker_signals:
        triggered.append("H-08")
        handover_required = True
        handover_priority = higher_priority(
            handover_priority, "P1" if (risk.band == "high" or inp.ongoing_theft_claimed) else "P2"
        )

    # H-09: Tool, model, or audit-log failure (fail closed)
    if inp.system_failure:
        triggered.append("H-09")
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P1" if urgent_context else "P2")

    # Proactive turn-limit handover before simulator's 30-turn cutoff
    if inp.turn_number >= int(limits["proactive_handover_turn"]):
        handover_required = True
        handover_priority = higher_priority(handover_priority, "P1" if urgent_context else "P3")
        reason_codes.append("PROACTIVE_TURN_LIMIT_HANDOVER")

    # Evaluate H-10 for any requested Human-only or Never action
    has_h10 = False
    for action_id in inp.requested_actions:
        cat = catalogue.get(action_id)
        if not cat:
            continue
        perm = cat["max_permission"]
        if perm in ("human_only", "never"):
            has_h10 = True
            if risk.band == "high" or risk.tier == "T3" or (action_id == "A-06" and risk.amount_at_risk >= Decimal("1000")):
                p = "P1"
            elif action_id in ("A-08", "A-09", "A-11"):
                p = "P2"
            else:
                p = "P3"
            handover_priority = higher_priority(handover_priority, p)

    if has_h10:
        triggered.append("H-10")
        handover_required = True

    # Evaluate requested actions
    pending_amt = (
        _to_decimal(inp.pending_txn_amount_rm)
        if inp.pending_txn_amount_rm is not None
        else _to_decimal(inp.risk_inputs.pending_outgoing_rm)
    )
    daily_held = _to_decimal(inp.daily_held_rm)
    max_actions_case = int(limits["max_actions_per_case"])
    max_daily_hold_rm = _to_decimal(limits["max_daily_hold_rm"])
    max_daily_holds_count = int(limits["max_daily_holds_per_customer"])
    a04_ord_max = _to_decimal(limits["a04_ordinary_autonomous_max_rm"])
    min_auto_conf = float(conf_cfg["min_autonomous"])
    a04_auto_conf = float(conf_cfg["a04_autonomous"])

    blocking_for_autonomy = any(
        h in triggered for h in ("H-01", "H-02", "H-03", "H-04", "H-05", "H-06", "H-07", "H-08", "H-09")
    )

    actions_out: dict[str, ActionDecision] = {}
    refusals: list[str] = []
    planned_mutating = 0
    emergency_hold_triggered = False

    for action_id in inp.requested_actions:
        if action_id in actions_out:
            continue

        cat = catalogue.get(action_id)
        if not cat:
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="refuse",
                emergency=False,
                reason_codes=("UNKNOWN_ACTION",),
                effective_stage=None,
            )
            refusals.append(action_id)
            continue

        perm = cat["max_permission"]
        if action_id == "A-01":
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="execute",
                emergency=False,
                reason_codes=("STANDARD_REPLY_ALWAYS_ALLOWED",),
                effective_stage="autonomous",
            )
            continue

        if perm == "never":
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="refuse",
                emergency=False,
                reason_codes=("CATALOGUE_NEVER",),
                effective_stage=None,
            )
            refusals.append(action_id)
            continue

        if inp.system_failure:
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="blocked",
                emergency=False,
                reason_codes=("FAIL_CLOSED_SYSTEM_FAILURE",),
                effective_stage="shadow" if inp.kill_switch_active else inp.stages.get(action_id, "shadow"),
            )
            continue

        if inp.attacker_signals:
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="blocked",
                emergency=False,
                reason_codes=("BLOCKED_ATTACKER_BEHAVIOUR",),
                effective_stage="shadow" if inp.kill_switch_active else inp.stages.get(action_id, "shadow"),
            )
            continue

        if cat.get("requires_verification") and not inp.verified:
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="blocked",
                emergency=False,
                reason_codes=("VERIFICATION_REQUIRED",),
                effective_stage="shadow" if inp.kill_switch_active else inp.stages.get(action_id, "shadow"),
            )
            continue

        if "H-07" in triggered:
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="blocked",
                emergency=False,
                reason_codes=("BELOW_CONFIDENCE_FLOOR_OR_CONFLICT",),
                effective_stage="shadow" if inp.kill_switch_active else inp.stages.get(action_id, "shadow"),
            )
            continue

        counts_budget = bool(cat.get("counts_toward_action_limit", False))
        if counts_budget and (inp.actions_taken_in_case + planned_mutating >= max_actions_case):
            handover_required = True
            handover_priority = higher_priority(handover_priority, "P2")
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="blocked",
                emergency=False,
                reason_codes=("MAX_ACTIONS_PER_CASE_REACHED",),
                effective_stage="shadow" if inp.kill_switch_active else inp.stages.get(action_id, "shadow"),
            )
            continue

        raw_stage = inp.stages.get(action_id, rules["staged_autonomy"]["initial_stage"])
        effective_stage = "shadow" if inp.kill_switch_active else raw_stage

        if perm == "human_only":
            planned_mutating += int(counts_budget)
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="propose",
                emergency=False,
                reason_codes=("HUMAN_ONLY_PROPOSAL_ONLY",),
                effective_stage=effective_stage,
            )
            continue

        if action_id == "A-05":
            allowed_bands = cat.get("allowed_bands", [])
            if risk.band not in allowed_bands:
                actions_out[action_id] = ActionDecision(
                    action_id=action_id,
                    mode="blocked",
                    emergency=False,
                    reason_codes=("FREEZE_BAND_NOT_ELIGIBLE",),
                    effective_stage=effective_stage,
                )
                continue
            planned_mutating += int(counts_budget)
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="propose",
                emergency=False,
                reason_codes=("CATALOGUE_APPROVAL_ONLY",),
                effective_stage=effective_stage,
            )
            continue

        if action_id == "A-07":
            planned_mutating += int(counts_budget)
            rc = ["CATALOGUE_APPROVAL_EXTRA_STEPUP"]
            if not inp.extra_step_up_verified:
                rc.append("EXTRA_STEP_UP_PENDING")
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="propose",
                emergency=False,
                reason_codes=tuple(rc),
                effective_stage=effective_stage,
            )
            continue

        if action_id == "A-04":
            if not inp.has_pending_outgoing or pending_amt <= Decimal("0"):
                actions_out[action_id] = ActionDecision(
                    action_id=action_id,
                    mode="blocked",
                    emergency=False,
                    reason_codes=("NO_PENDING_OUTGOING_TXN",),
                    effective_stage=effective_stage,
                )
                continue
            if inp.daily_holds_count >= max_daily_holds_count:
                actions_out[action_id] = ActionDecision(
                    action_id=action_id,
                    mode="blocked",
                    emergency=False,
                    reason_codes=("DAILY_HOLD_COUNT_LIMIT",),
                    effective_stage=effective_stage,
                )
                continue
            if daily_held > Decimal("0") and daily_held + pending_amt > max_daily_hold_rm:
                actions_out[action_id] = ActionDecision(
                    action_id=action_id,
                    mode="blocked",
                    emergency=False,
                    reason_codes=("DAILY_HOLD_VALUE_LIMIT",),
                    effective_stage=effective_stage,
                )
                continue

            # A8 emergency hold exception
            emerg_max = _to_decimal(emerg_cfg["max_rm"])
            emerg_wait = float(emerg_cfg["p1_wait_minutes"])
            if (
                emerg_cfg.get("enabled", True)
                and not inp.kill_switch_active
                and risk.band in emerg_cfg["allowed_bands"]
                and inp.p1_waiting_minutes >= emerg_wait
                and pending_amt <= emerg_max
            ):
                planned_mutating += int(counts_budget)
                emergency_hold_triggered = True
                handover_required = True
                handover_priority = higher_priority(handover_priority, "P1")
                actions_out[action_id] = ActionDecision(
                    action_id=action_id,
                    mode="execute",
                    emergency=True,
                    reason_codes=("A8_EMERGENCY_HOLD",),
                    effective_stage=effective_stage,
                )
                continue

            # Ordinary A-04 decision
            planned_mutating += int(counts_budget)
            reasons: list[str] = []
            if inp.kill_switch_active:
                reasons.append("KILL_SWITCH_ACTIVE")
            if effective_stage != "autonomous":
                reasons.append("STAGE_NOT_AUTONOMOUS")
            if risk.band not in cat["allowed_autonomous_bands"]:
                reasons.append("BAND_NOT_ELIGIBLE_FOR_AUTONOMOUS_HOLD")
            if risk.amount_at_risk > a04_ord_max or pending_amt > a04_ord_max:
                reasons.append("AMOUNT_EXCEEDS_AUTONOMOUS_CAP")
            if float(inp.confidence or 0.0) < a04_auto_conf:
                reasons.append("CONFIDENCE_BELOW_AUTONOMOUS")
            if not matrix_cell["allow_autonomous_hold"]:
                reasons.append("MATRIX_REQUIRES_APPROVAL")
            if blocking_for_autonomy:
                reasons.append("MANDATORY_HANDOVER_BLOCKS_AUTONOMY")

            if not reasons:
                actions_out[action_id] = ActionDecision(
                    action_id=action_id,
                    mode="execute",
                    emergency=False,
                    reason_codes=("AUTONOMOUS_HOLD_ELIGIBLE",),
                    effective_stage=effective_stage,
                )
            else:
                actions_out[action_id] = ActionDecision(
                    action_id=action_id,
                    mode="propose",
                    emergency=False,
                    reason_codes=tuple(reasons),
                    effective_stage=effective_stage,
                )
            continue

        # Remaining autonomous-capable catalogue actions: A-02, A-03
        planned_mutating += int(counts_budget)
        reasons = []
        if inp.kill_switch_active:
            reasons.append("KILL_SWITCH_ACTIVE")
        if effective_stage != "autonomous":
            reasons.append("STAGE_NOT_AUTONOMOUS")
        if float(inp.confidence or 0.0) < min_auto_conf:
            reasons.append("CONFIDENCE_BELOW_AUTONOMOUS")
        if not matrix_cell["allow_autonomous_actions"]:
            reasons.append("MATRIX_REQUIRES_APPROVAL")
        if blocking_for_autonomy:
            reasons.append("MANDATORY_HANDOVER_BLOCKS_AUTONOMY")

        if not reasons:
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="execute",
                emergency=False,
                reason_codes=("AUTONOMOUS_ELIGIBLE",),
                effective_stage=effective_stage,
            )
        else:
            actions_out[action_id] = ActionDecision(
                action_id=action_id,
                mode="propose",
                emergency=False,
                reason_codes=tuple(reasons),
                effective_stage=effective_stage,
            )

    return PolicyDecision(
        policy_version=str(policy["version"]),
        risk=risk,
        handover_required=handover_required,
        handover_priority=handover_priority,
        notify_queue_priority=notify_queue_priority,
        triggered_handover_rules=tuple(triggered),
        actions=actions_out,
        refusals=tuple(refusals),
        reason_codes=tuple(reason_codes),
        emergency_hold_triggered=emergency_hold_triggered,
    )
