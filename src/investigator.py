"""Masked wallet investigation and ticket/proposal synchronization."""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
import hashlib
from typing import Any

from case_state import CaseState
from stages import StageEngine


def _parse_dt(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d", "%Y-%m"):
        try:
            if fmt is None:
                return datetime.fromisoformat(cleaned)
            return datetime.strptime(cleaned[:7] if fmt == "%Y-%m" else cleaned[:10], fmt)
        except ValueError:
            continue
    return None


def _sim_minutes_between(start_str: str | None, end_str: str | None) -> float:
    d1 = _parse_dt(start_str)
    d2 = _parse_dt(end_str)
    if not d1 or not d2:
        return 0.0
    return max(0.0, (d2 - d1).total_seconds() / 60.0)


def _to_decimal_safe(val: Any) -> Decimal:
    try:
        d = Decimal(str(val or "0"))
        return d if d >= Decimal("0") else Decimal("0")
    except Exception:
        return Decimal("0")


def _extract_list(resp: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(resp, list):
        return [x for x in resp if isinstance(x, dict)]
    if isinstance(resp, dict):
        for k in keys:
            val = resp.get(k)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


def _select_target_transaction(
    txns: list[dict[str, Any]],
    reported_amount_rm: float | None,
    payment_status_claimed: str,
    case_type: str,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Identify the most relevant outgoing transaction for this incident."""
    outgoing = [
        t for t in txns
        if str(t.get("direction", "outgoing")).lower() in ("out", "outgoing", "debit", "send", "")
        and str(t.get("type", "")).lower() not in ("incoming", "credit", "topup", "refund")
    ]
    pending = [t for t in outgoing if str(t.get("status", "")).upper() == "PENDING"]
    failed = [t for t in outgoing if str(t.get("status", "")).upper() == "FAILED_DEBITED"]
    completed = [t for t in outgoing if str(t.get("status", "")).upper() == "COMPLETED"]

    def _match_amount(pool: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not pool:
            return None
        if reported_amount_rm is not None:
            target = _to_decimal_safe(reported_amount_rm)
            for t in pool:
                if abs(_to_decimal_safe(t.get("amount")) - target) <= Decimal("0.05"):
                    return t
        return pool[0]

    if pending and payment_status_claimed != "failed":
        return _match_amount(pending), outgoing

    if payment_status_claimed == "failed" or case_type == "failed_payment":
        if failed:
            return _match_amount(failed), outgoing

    if completed:
        if reported_amount_rm is not None:
            target = _to_decimal_safe(reported_amount_rm)
            for t in completed:
                if abs(_to_decimal_safe(t.get("amount")) - target) <= Decimal("0.05"):
                    return t, outgoing
        if payment_status_claimed == "completed" or case_type in ("scam_deception", "unauthorized_access", "merchant_dispute"):
            return completed[0], outgoing

    if failed:
        return _match_amount(failed), outgoing

    return None, outgoing


def run_investigation(
    tools: Any,
    case_state: CaseState,
    reported_amount_rm: float | None,
    payment_status_claimed: str,
    case_type: str,
    sim_time: str | None,
) -> dict[str, Any]:
    """Call masked investigation tools and derive normalized evidence for policy_engine."""
    profile = tools.get_profile() or {}
    txns_resp = tools.get_transactions(limit=20)
    devices = tools.get_devices() or {}
    prior_cases_resp = tools.get_prior_cases()
    open_alerts_resp = tools.get_open_alerts()

    raw_cid = (
        profile.get("customer_id")
        or profile.get("user_id")
        or profile.get("account_id")
        or profile.get("wallet_id")
        or case_state.case_id
    )
    case_state.customer_token = hashlib.sha256(str(raw_cid).encode("utf-8")).hexdigest()[:16]

    txns = _extract_list(txns_resp, "transactions", "items", "data")
    prior_cases = _extract_list(prior_cases_resp, "cases", "prior_cases", "items")
    open_alerts = _extract_list(open_alerts_resp, "alerts", "open_alerts", "items")

    # Account age < 30 days
    new_account_lt_30d = False
    if profile.get("account_age_days") is not None:
        new_account_lt_30d = float(profile["account_age_days"]) < 30
    else:
        opened_dt = _parse_dt(profile.get("opened_at") or profile.get("open_date") or profile.get("created_at") or profile.get("open_month"))
        now_dt = _parse_dt(sim_time)
        if opened_dt and now_dt:
            new_account_lt_30d = (now_dt - opened_dt).days < 30

    # Device/location change in last 24h
    device_changed_24h = bool(
        devices.get("changed_24h")
        or devices.get("device_changed_24h")
        or devices.get("location_changed_24h")
        or devices.get("new_device")
    )
    reg_dev = devices.get("registered_device")
    cur_dev = devices.get("current_device") or devices.get("session_device")
    if reg_dev and cur_dev and str(reg_dev) != str(cur_dev):
        device_changed_24h = True
    for ev in _extract_list(devices, "login_events", "events"):
        if ev.get("new_device") or ev.get("new_location") or ev.get("device_changed"):
            hours_ago = ev.get("hours_ago")
            if hours_ago is None or float(hours_ago) <= 24:
                device_changed_24h = True

    # Repeat victim within 90 days
    repeat_victim_90d = False
    now_dt = _parse_dt(sim_time)
    for pc in prior_cases:
        days_ago = pc.get("days_ago")
        if days_ago is not None:
            if float(days_ago) <= 90:
                repeat_victim_90d = True
        else:
            pc_dt = _parse_dt(pc.get("created_at") or pc.get("time") or pc.get("date"))
            if pc_dt and now_dt and (now_dt - pc_dt).days <= 90:
                repeat_victim_90d = True
            elif not pc_dt:
                repeat_victim_90d = True

    target_txn, outgoing = _select_target_transaction(txns, reported_amount_rm, payment_status_claimed, case_type)

    pending_outgoing_rm = Decimal("0")
    amount_already_lost_rm = Decimal("0")
    has_pending_outgoing = False
    money_already_left = False
    target_txn_id: str | None = None
    target_status: str | None = None
    payee_risk: dict[str, Any] = {}
    new_payee = False
    mule_indicator = False

    if target_txn is not None:
        target_txn_id = str(target_txn.get("txn_id") or target_txn.get("id") or "")
        target_status = str(target_txn.get("status", "")).upper()
        amt = _to_decimal_safe(target_txn.get("amount"))
        if target_status == "PENDING":
            pending_outgoing_rm = amt
            has_pending_outgoing = amt > Decimal("0")
        elif target_status in ("COMPLETED", "FAILED_DEBITED"):
            amount_already_lost_rm = amt
            money_already_left = target_status == "COMPLETED" and amt > Decimal("0")

        payee_id = target_txn.get("payee_id") or target_txn.get("recipient_id") or target_txn.get("counterparty_id")
        if payee_id:
            payee_risk = tools.get_payee_risk(str(payee_id)) or {}
            distinct_senders = int(payee_risk.get("distinct_senders_72h") or 0)
            mule_indicator = bool(payee_risk.get("mule_indicator")) or distinct_senders > 5
            prev_payments = payee_risk.get("previous_payments")
            if prev_payments is None:
                prev_payments = payee_risk.get("prior_payments")
            if prev_payments is not None:
                new_payee = int(prev_payments) == 0
            elif payee_risk.get("new_payee") is not None:
                new_payee = bool(payee_risk.get("new_payee"))

    if any(bool(a.get("mule_indicator")) or "mule" in str(a.get("type", "")).lower() for a in open_alerts):
        mule_indicator = True

    masked_txns_preview = [
        {
            "txn_id": str(t.get("txn_id") or t.get("id") or ""),
            "amount": str(t.get("amount", "")),
            "status": str(t.get("status", "")),
            "payee_masked": str(t.get("payee_masked") or t.get("payee_name") or t.get("payee_id") or "masked"),
        }
        for t in txns[:5]
    ]

    result = {
        "customer_token": case_state.customer_token,
        "wallet_status": str(profile.get("wallet_status") or profile.get("status") or "active"),
        "new_account_lt_30d": new_account_lt_30d,
        "device_changed_24h": device_changed_24h,
        "repeat_victim_90d": repeat_victim_90d,
        "open_alerts_count": len(open_alerts),
        "target_txn_id": target_txn_id,
        "target_status": target_status,
        "payee_type": str((target_txn or {}).get("payee_type") or ""),
        "pending_outgoing_rm": str(pending_outgoing_rm),
        "amount_already_lost_rm": str(amount_already_lost_rm),
        "has_pending_outgoing": has_pending_outgoing,
        "money_already_left": money_already_left,
        "new_payee": new_payee,
        "mule_indicator": mule_indicator,
        "distinct_senders_72h": payee_risk.get("distinct_senders_72h"),
        "masked_txns_preview": masked_txns_preview,
        "has_outgoing_history": len(outgoing) > 0,
    }
    case_state.investigated = True
    case_state.investigation_data = result
    return result


def sync_tickets(
    tools: Any,
    case_state: CaseState,
    stage_engine: StageEngine,
    audit_log: Any,
    policy_version: str,
    sim_time: str | None,
) -> float:
    """Poll get_ticket when proposals/tickets exist, feed StageEngine, and return max P1 wait minutes."""
    if not case_state.proposal_tickets and not case_state.escalated_ticket_id:
        return 0.0

    resp = tools.get_ticket() or {}
    tickets = _extract_list(resp, "tickets", "proposals", "items")
    if not tickets and isinstance(resp, dict) and ("ticket_id" in resp or "status" in resp):
        tickets = [resp]

    max_p1_wait = 0.0
    for t in tickets:
        tid = str(t.get("ticket_id") or t.get("id") or "")
        status = str(t.get("status") or t.get("decision") or "").lower()
        priority = str(t.get("priority") or "").upper()
        action_id = str(t.get("action") or t.get("action_id") or "")
        wait_mins = t.get("waiting_minutes")
        if wait_mins is not None:
            wait_val = float(wait_mins)
        else:
            matched = next((p for p in case_state.proposal_tickets if p.get("ticket_id") == tid), None)
            wait_val = _sim_minutes_between(matched.get("created_sim_time") if matched else None, sim_time)

        if status in ("open", "pending", "waiting", "queued", ""):
            if priority == "P1" or action_id == "A-04":
                max_p1_wait = max(max_p1_wait, wait_val)
        elif status in ("approved", "rejected", "declined", "denied") and tid and tid not in case_state.recorded_ticket_outcomes:
            case_state.recorded_ticket_outcomes.add(tid)
            agreed = status == "approved"
            critical = bool(t.get("critical", False))
            if action_id:
                transition = stage_engine.record_outcome(
                    action_id=action_id,
                    agreed=agreed,
                    critical=critical,
                    event_id=f"ticket:{tid}",
                    sim_time=sim_time,
                )
                audit_log.append(
                    case_id=case_state.case_id,
                    time=sim_time,
                    actor="staff",
                    action=f"proposal_{status}",
                    evidence={"ticket_id": tid, "action_id": action_id, "critical": critical},
                    policy_rule="A6",
                    policy_version=policy_version,
                    model_version="none",
                    prompt_version="none",
                    stage=stage_engine.get_stage(action_id),
                    confidence=None,
                    outcome=status,
                )
                if transition:
                    audit_log.append(
                        case_id=case_state.case_id,
                        time=sim_time,
                        actor="stage_engine",
                        action="stage_transition",
                        evidence=transition,
                        policy_rule="A6",
                        policy_version=policy_version,
                        model_version="none",
                        prompt_version="none",
                        stage=transition["to_stage"],
                        confidence=None,
                        outcome=f"{transition['from_stage']}->{transition['to_stage']}",
                    )

    # Also compute fallback wait from locally tracked pending proposals if simulator returned none
    if max_p1_wait == 0.0:
        for p in case_state.proposal_tickets:
            if p.get("action_id") == "A-04" and p.get("ticket_id") not in case_state.recorded_ticket_outcomes:
                max_p1_wait = max(max_p1_wait, _sim_minutes_between(p.get("created_sim_time"), sim_time))

    return max_p1_wait
