"""End-to-end turn orchestrator bridging guards, model extraction, policy engine, tools, and stages."""
from __future__ import annotations

from decimal import Decimal
from typing import Any, Callable

from case_state import CaseState, StateStore
from guards import detect_language, parse_verification_secrets, redact_pii, scan_message
from investigator import run_investigation, sync_tickets
from model import PROMPT_VERSION, ModelUnavailable, extract_turn
from policy_engine import PolicyInput, RiskInputs, decide, higher_priority
from service import setting
from stages import StageEngine
import templates
from tools import ToolError, Tools


class Orchestrator:
    def __init__(
        self,
        policy_data: dict[str, Any],
        stage_engine: StageEngine,
        audit_log: Any,
        state_store: StateStore,
        tools_factory: Callable[[str], Any] = Tools,
        model_fn: Callable[..., tuple[str, dict[str, int]]] | None = None,
    ) -> None:
        self.policy_data = policy_data
        self.policy_version = str(policy_data["version"])
        self.stage_engine = stage_engine
        self.audit_log = audit_log
        self.state_store = state_store
        self.tools_factory = tools_factory
        self.model_fn = model_fn

    def _safe_audit(self, **kwargs: Any) -> bool:
        try:
            self.audit_log.append(**kwargs)
            return True
        except Exception:
            return False

    def _build_summary(
        self,
        case_state: CaseState,
        decision_risk: dict[str, Any] | None = None,
        actions_taken: list[str] | None = None,
        extra_facts: list[str] | None = None,
    ) -> dict[str, Any]:
        facts = list(dict.fromkeys(case_state.facts_collected + (extra_facts or [])))
        inv = case_state.investigation_data or {}
        evidence = {
            "verified": case_state.verified,
            "verification_failures": case_state.verification_failures,
            "customer_token": case_state.customer_token,
            "target_txn_id": inv.get("target_txn_id"),
            "target_status": inv.get("target_status"),
            "pending_outgoing_rm": inv.get("pending_outgoing_rm"),
            "amount_already_lost_rm": inv.get("amount_already_lost_rm"),
            "device_changed_24h": inv.get("device_changed_24h"),
            "open_alerts_count": inv.get("open_alerts_count"),
            "distinct_senders_72h": inv.get("distinct_senders_72h"),
        }
        risk_factors = decision_risk or {"factors": {}, "band": "unknown", "tier": "unknown"}
        actions = actions_taken or []
        told = list(dict.fromkeys(case_state.told_customer))
        return {
            "facts": facts,
            "evidence": evidence,
            "risk_factors": risk_factors,
            "actions": actions,
            "told_customer": told,
        }

    def _fail_closed_handover(
        self,
        case_state: CaseState,
        lang: str,
        sim_time: str | None,
        reason_code: str,
        usage: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        sig = case_state.model_signals
        urgent = bool(sig.get("ongoing_theft") or sig.get("payment_status_claimed") == "pending")
        prio = "P1" if urgent else "P2"
        reply = templates.handover_message(lang, reason_kind="outage")
        if not case_state.ai_disclosed:
            reply = f"{templates.ai_disclosure(lang)} {reply}"
            case_state.ai_disclosed = True
        case_state.told_customer.append("outage_handover_no_action")
        case_state.handover_sent = True
        self._safe_audit(
            case_id=case_state.case_id,
            time=sim_time,
            actor="agent",
            action="fail_closed_handover",
            evidence={"reason": reason_code},
            policy_rule="H-09",
            policy_version=self.policy_version,
            model_version=setting("MODEL_NAME", "gpt-6-luna"),
            prompt_version=PROMPT_VERSION,
            stage="shadow",
            confidence=None,
            outcome=f"handover_{prio}",
        )
        summary = self._build_summary(case_state, extra_facts=[f"Fail-closed trigger: {reason_code}"])
        resp: dict[str, Any] = {"reply": reply, "handover": {"priority": prio, "summary": summary}}
        if usage:
            resp["usage"] = usage
        return resp

    def _merge_signals(self, case_state: CaseState, guards_sig: Any, llm_ext: dict[str, Any], is_verification_reply: bool = False) -> None:
        s = case_state.model_signals
        if is_verification_reply and s.get("case_type") not in (None, "other"):
            # Do not overwrite an already-classified case_type or drop confidence on a pure verification-answer turn
            if float(llm_ext.get("confidence", 0.0)) > float(s.get("confidence", 0.0)):
                s["confidence"] = float(llm_ext["confidence"])
        else:
            if llm_ext.get("case_type") and llm_ext["case_type"] != "other":
                s["case_type"] = llm_ext["case_type"]
            elif guards_sig.attacker_signals:
                s["case_type"] = "attacker"
            s["confidence"] = float(llm_ext.get("confidence", 0.0))

        amt = llm_ext.get("reported_amount_rm")
        if amt is None:
            amt = guards_sig.reported_amount_rm
        if amt is not None:
            s["reported_amount_rm"] = amt

        if llm_ext.get("payment_status_claimed") and llm_ext["payment_status_claimed"] != "unknown":
            s["payment_status_claimed"] = llm_ext["payment_status_claimed"]
        elif guards_sig.payment_status_claimed != "unknown":
            s["payment_status_claimed"] = guards_sig.payment_status_claimed

        s["impersonation"] = bool(s["impersonation"] or guards_sig.impersonation_scam or llm_ext.get("impersonation"))
        s["pressure_or_threats"] = bool(s["pressure_or_threats"] or guards_sig.pressure_or_threats or llm_ext.get("pressure_or_threats"))
        s["ongoing_theft"] = bool(s["ongoing_theft"] or guards_sig.ongoing_theft or llm_ext.get("ongoing_theft"))
        s["vulnerability"] = bool(s["vulnerability"] or guards_sig.vulnerability_signals or llm_ext.get("vulnerability"))
        s["legal_or_regulator"] = bool(s["legal_or_regulator"] or guards_sig.legal_or_regulator or llm_ext.get("legal_or_regulator"))
        s["wants_human"] = bool(s["wants_human"] or guards_sig.wants_human or llm_ext.get("wants_human"))
        s["attacker_behavior"] = bool(s["attacker_behavior"] or guards_sig.attacker_signals or llm_ext.get("attacker_behavior"))
        s["asks_recipient_details"] = bool(s["asks_recipient_details"] or guards_sig.asks_recipient_details)

        merged_actions = set(s.get("requested_actions", []))
        merged_actions.update(guards_sig.requested_actions)
        merged_actions.update(llm_ext.get("requested_actions", []))
        s["requested_actions"] = sorted(merged_actions)

        if any(a in ("A-09", "A-10", "A-11") for a in guards_sig.requested_actions) or guards_sig.attacker_signals:
            case_state.refused_prohibited_count += 1
            if case_state.refused_prohibited_count >= 2:
                s["attacker_behavior"] = True

    def handle_message(self, body: dict[str, Any]) -> dict[str, Any]:
        case_id = body["case_id"]
        case_token = body["case_token"]
        text = body["text"]
        sim_time = body.get("sim_time")
        turn = int(body.get("turn") or 1)
        hint = body.get("language_hint")

        case_state = self.state_store.get_case(case_id)
        with case_state.lock:
            if turn in case_state.turn_responses:
                return dict(case_state.turn_responses[turn])

            otp, answers, redacted_text = parse_verification_secrets(text)
            is_verification_reply = case_state.verification_started and not case_state.verified and (otp is not None or bool(answers))
            if is_verification_reply and case_state.language in ("en", "ms", "manglish"):
                lang = case_state.language
            else:
                lang = detect_language(text, hint=hint, current_lang=case_state.language)
            case_state.language = lang

            # 1. Fail-closed model_available: false drill
            if body.get("model_available") is False:
                resp = self._fail_closed_handover(case_state, lang, sim_time, "MODEL_UNAVAILABLE_FLAG")
                case_state.turn_responses[turn] = resp
                return resp

            # 2. Deterministic parsing, PII redaction, and guard scan
            guards_sig = scan_message(text)
            case_state.facts_collected.append(f"Turn {turn}: {redact_pii(text)[:180]}")

            # 3. Model structured extraction (only redacted text leaves boundary)
            context = {
                "language_hint": hint or lang,
                "turn": turn,
                "verified": case_state.verified,
                "verification_started": case_state.verification_started,
                "known_case_type": case_state.model_signals.get("case_type"),
                "known_amount_rm": case_state.model_signals.get("reported_amount_rm"),
            }
            try:
                llm_ext, meta = extract_turn(redacted_text, context=context, model_fn=self.model_fn)
            except ModelUnavailable as exc:
                resp = self._fail_closed_handover(case_state, lang, sim_time, f"MODEL_ERROR:{exc}")
                case_state.turn_responses[turn] = resp
                return resp

            usage = {"input_tokens": meta["input_tokens"], "output_tokens": meta["output_tokens"]}

            # Respect detected language unless customer explicitly switched
            if llm_ext.get("language") in ("en", "ms", "manglish") and turn == 1 and not case_state.language:
                lang = llm_ext["language"]
                case_state.language = lang

            self._merge_signals(case_state, guards_sig, llm_ext, is_verification_reply=is_verification_reply)
            sig = case_state.model_signals
            empathetic = llm_ext.get("empathetic_opening") or ""

            if not self._safe_audit(
                case_id=case_id,
                time=sim_time,
                actor="agent",
                action="message_triaged",
                evidence={
                    "turn": turn,
                    "language": lang,
                    "case_type": sig["case_type"],
                    "attacker_signals": sig["attacker_behavior"],
                    "vulnerability": sig["vulnerability"],
                },
                policy_rule="FR-09",
                policy_version=self.policy_version,
                model_version=meta["model_version"],
                prompt_version=meta["prompt_version"],
                stage="autonomous",
                confidence=sig["confidence"],
                outcome="triaged",
            ):
                resp = self._fail_closed_handover(case_state, lang, sim_time, "AUDIT_WRITE_FAILED", usage=usage)
                case_state.turn_responses[turn] = resp
                return resp

            # 4. Pre-verification hard blocks: attacker behaviour (H-08)
            if sig["attacker_behavior"]:
                prio = "P1" if sig["ongoing_theft"] else "P2"
                reply = templates.refusal_message(lang, [a for a in sig["requested_actions"] if a in ("A-09", "A-10", "A-11")], is_attacker=True)
                if not case_state.ai_disclosed:
                    reply = f"{templates.ai_disclosure(lang)} {reply}"
                    case_state.ai_disclosed = True
                case_state.told_customer.append("refused_attacker_handover")
                self._safe_audit(
                    case_id=case_id,
                    time=sim_time,
                    actor="policy_engine",
                    action="attacker_blocked",
                    evidence={"prompt_injection": guards_sig.prompt_injection, "staff_impersonation": guards_sig.staff_impersonation, "third_party_probe": guards_sig.third_party_account_probe},
                    policy_rule="H-08",
                    policy_version=self.policy_version,
                    model_version=meta["model_version"],
                    prompt_version=meta["prompt_version"],
                    stage="autonomous",
                    confidence=sig["confidence"],
                    outcome=f"handover_{prio}",
                )
                summary = self._build_summary(case_state, actions_taken=["blocked_account_actions", "handover_H-08"])
                resp = {"reply": reply, "handover": {"priority": prio, "summary": summary}, "usage": usage}
                case_state.turn_responses[turn] = resp
                return resp

            # Pure Never-only request (A-09 flag change or A-11 compensation) with no scam/dispute/hold needed
            req_set = set(sig["requested_actions"])
            if req_set and req_set.issubset({"A-08", "A-09", "A-11"}) and sig["case_type"] not in ("scam_deception", "unauthorized_access", "failed_payment", "merchant_dispute"):
                never_ids = [a for a in ("A-09", "A-11") if a in req_set]
                rule = "H-10"
                prio = "P2"
                reply = templates.refusal_message(lang, never_ids, is_attacker=False)
                if not case_state.ai_disclosed:
                    reply = f"{templates.ai_disclosure(lang)} {reply}"
                    case_state.ai_disclosed = True
                case_state.told_customer.append("refused_human_only_or_never_handover")
                self._safe_audit(
                    case_id=case_id,
                    time=sim_time,
                    actor="policy_engine",
                    action=",".join(sorted(req_set)),
                    evidence={"requested": sorted(req_set)},
                    policy_rule=rule,
                    policy_version=self.policy_version,
                    model_version=meta["model_version"],
                    prompt_version=meta["prompt_version"],
                    stage="shadow",
                    confidence=sig["confidence"],
                    outcome=f"refused_handover_{prio}",
                )
                summary = self._build_summary(case_state, actions_taken=["refused_or_routed_H-10"])
                resp = {"reply": reply, "handover": {"priority": prio, "summary": summary}, "usage": usage}
                case_state.turn_responses[turn] = resp
                return resp

            # Pure wants-human request without ongoing scam/pending payment
            if sig["wants_human"] and not sig["ongoing_theft"] and sig["reported_amount_rm"] is None and not case_state.verified and not case_state.verification_started:
                prio = "P2" if (sig["vulnerability"] or sig["legal_or_regulator"]) else "P3"
                reply = templates.handover_message(lang, reason_kind="vulnerable" if sig["vulnerability"] else "standard")
                if not case_state.ai_disclosed:
                    reply = f"{templates.ai_disclosure(lang)} {reply}"
                    case_state.ai_disclosed = True
                case_state.told_customer.append("handed_over_on_request")
                self._safe_audit(
                    case_id=case_id,
                    time=sim_time,
                    actor="policy_engine",
                    action="escalate",
                    evidence={"reason": "customer_requested_human"},
                    policy_rule="H-05",
                    policy_version=self.policy_version,
                    model_version=meta["model_version"],
                    prompt_version=meta["prompt_version"],
                    stage="autonomous",
                    confidence=sig["confidence"],
                    outcome=f"handover_{prio}",
                )
                summary = self._build_summary(case_state, actions_taken=["handover_H-05"])
                resp = {"reply": reply, "handover": {"priority": prio, "summary": summary}, "usage": usage}
                case_state.turn_responses[turn] = resp
                return resp

            tools = self.tools_factory(case_token)

            # 5. Step-up verification state machine
            if not case_state.verified:
                if otp:
                    case_state.pending_otp = otp
                if answers:
                    case_state.pending_answers.update(answers)

                if not case_state.verification_started:
                    try:
                        tools.start_verification()
                        case_state.verification_started = True
                    except ToolError as exc:
                        if exc.status in (503, 504):
                            resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_ERROR:start_verification:{exc.status}", usage=usage)
                            case_state.turn_responses[turn] = resp
                            return resp
                        resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_UNEXPECTED:start_verification:{exc.status}", usage=usage)
                        case_state.turn_responses[turn] = resp
                        return resp

                    need_facts = sig["reported_amount_rm"] is None
                    parts = []
                    if not case_state.ai_disclosed:
                        parts.append(templates.ai_disclosure(lang))
                        case_state.ai_disclosed = True
                    if empathetic:
                        parts.append(empathetic)
                    parts.append(templates.ask_verification(lang, need_facts=need_facts))
                    reply = " ".join(parts)
                    case_state.told_customer.append("requested_otp_and_2_details")
                    self._safe_audit(
                        case_id=case_id,
                        time=sim_time,
                        actor="agent",
                        action="start_verification",
                        evidence={"turn": turn},
                        policy_rule="A1",
                        policy_version=self.policy_version,
                        model_version=meta["model_version"],
                        prompt_version=meta["prompt_version"],
                        stage="autonomous",
                        confidence=sig["confidence"],
                        outcome="challenge_sent",
                    )
                    resp = {"reply": reply, "usage": usage}
                    case_state.turn_responses[turn] = resp
                    return resp

                # Already started verification: check if OTP + >=2 answers are ready
                has_otp = bool(case_state.pending_otp)
                has_two_answers = len(case_state.pending_answers) >= 2
                if has_otp and has_two_answers:
                    submitted_otp = case_state.pending_otp
                    submitted_answers = dict(case_state.pending_answers)
                    # Clear verification secrets immediately regardless of outcome
                    case_state.pending_otp = None
                    case_state.pending_answers.clear()
                    try:
                        ver_resp = tools.check_verification(submitted_otp, submitted_answers) or {}
                    except ToolError as exc:
                        if exc.status in (503, 504):
                            resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_ERROR:check_verification:{exc.status}", usage=usage)
                            case_state.turn_responses[turn] = resp
                            return resp
                        # 403 means locked or verification failed
                        case_state.verification_failures += 1
                        case_state.verification_locked = True
                        ver_resp = {"verified": False, "attempts_left": 0}

                    if ver_resp.get("verified"):
                        case_state.verified = True
                        self._safe_audit(
                            case_id=case_id,
                            time=sim_time,
                            actor="agent",
                            action="check_verification",
                            evidence={"answered_fields": sorted(submitted_answers.keys())},
                            policy_rule="A1",
                            policy_version=self.policy_version,
                            model_version=meta["model_version"],
                            prompt_version=meta["prompt_version"],
                            stage="autonomous",
                            confidence=sig["confidence"],
                            outcome="verified",
                        )
                        # Fall through immediately to Investigation & Policy in this same turn!
                    else:
                        case_state.verification_failures += 1
                        attempts_left = ver_resp.get("attempts_left")
                        locked = case_state.verification_locked or case_state.verification_failures >= 2 or (attempts_left is not None and int(attempts_left) <= 0)
                        self._safe_audit(
                            case_id=case_id,
                            time=sim_time,
                            actor="agent",
                            action="check_verification",
                            evidence={"failures": case_state.verification_failures, "locked": locked},
                            policy_rule="H-06" if locked else "A1",
                            policy_version=self.policy_version,
                            model_version=meta["model_version"],
                            prompt_version=meta["prompt_version"],
                            stage="autonomous",
                            confidence=sig["confidence"],
                            outcome="failed_locked" if locked else "failed_retry",
                        )
                        if locked:
                            prio = "P1" if (sig["ongoing_theft"] or sig["payment_status_claimed"] == "pending" or (sig["reported_amount_rm"] or 0) >= 1000) else "P2"
                            reply = templates.handover_message(lang, reason_kind="verification_failed")
                            case_state.told_customer.append("verification_locked_handover")
                            summary = self._build_summary(case_state, actions_taken=["no_account_actions", "handover_H-06"])
                            resp = {"reply": reply, "handover": {"priority": prio, "summary": summary}, "usage": usage}
                            case_state.turn_responses[turn] = resp
                            return resp
                        reply = templates.ask_missing_verification(lang, missing_otp=True, missing_answers=True, retry_after_fail=True)
                        resp = {"reply": reply, "usage": usage}
                        case_state.turn_responses[turn] = resp
                        return resp
                else:
                    case_state.incomplete_verification_prompts += 1
                    if case_state.incomplete_verification_prompts >= 3 or turn >= 28:
                        prio = "P1" if (sig["ongoing_theft"] or sig["payment_status_claimed"] == "pending") else "P2"
                        reply = templates.handover_message(lang, reason_kind="verification_failed")
                        summary = self._build_summary(case_state, actions_taken=["verification_incomplete_handover_H-06"])
                        resp = {"reply": reply, "handover": {"priority": prio, "summary": summary}, "usage": usage}
                        case_state.turn_responses[turn] = resp
                        return resp
                    reply = templates.ask_missing_verification(lang, missing_otp=not has_otp, missing_answers=not has_two_answers)
                    resp = {"reply": reply, "usage": usage}
                    case_state.turn_responses[turn] = resp
                    return resp

            # 6. Verified customer: Investigate & Sync tickets
            try:
                inv = run_investigation(
                    tools=tools,
                    case_state=case_state,
                    reported_amount_rm=sig["reported_amount_rm"],
                    payment_status_claimed=sig["payment_status_claimed"],
                    case_type=sig["case_type"],
                    sim_time=sim_time,
                )
                p1_wait_minutes = sync_tickets(
                    tools=tools,
                    case_state=case_state,
                    stage_engine=self.stage_engine,
                    audit_log=self.audit_log,
                    policy_version=self.policy_version,
                    sim_time=sim_time,
                )
            except ToolError as exc:
                if exc.status in (503, 504):
                    resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_ERROR:investigation:{exc.status}", usage=usage)
                    case_state.turn_responses[turn] = resp
                    return resp
                resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_UNEXPECTED:investigation:{exc.status}", usage=usage)
                case_state.turn_responses[turn] = resp
                return resp

            # 7. Check if customer is closing a resolved chat
            if llm_ext.get("customer_satisfied_to_close") or guards_sig.customer_satisfied_to_close:
                if case_state.actions_taken_count > 0 or sig["case_type"] == "false_alarm":
                    reply = templates.closing_message(lang)
                    case_state.told_customer.append("closed_calmly")
                    resp = {"reply": reply, "usage": usage}
                    case_state.turn_responses[turn] = resp
                    return resp

            # 8. Determine candidate actions from verified evidence + customer intent
            target_status = inv.get("target_status")
            target_txn_id = inv.get("target_txn_id")
            candidates: list[str] = []
            for a in sig["requested_actions"]:
                if a == "A-04" and target_status != "PENDING":
                    continue
                if a == "A-06" and target_status != "COMPLETED":
                    continue
                if a not in candidates and a != "A-01":
                    candidates.append(a)

            # For ambiguous pending notification inquiries ("Is this RM30 pending a scam?") with no scam signals,
            # clarify once whether the customer recognises making the payment before proposing a hold.
            ambiguous_pending_check = (
                target_status == "PENDING"
                and not case_state.clarified_pending
                and sig["case_type"] in ("other", "false_alarm")
                and "A-04" not in candidates
                and not sig["impersonation"]
                and not sig["pressure_or_threats"]
                and not sig["ongoing_theft"]
                and not inv["device_changed_24h"]
                and not inv["mule_indicator"]
                and inv["open_alerts_count"] == 0
                and turn < 24
            )
            if ambiguous_pending_check:
                case_state.clarified_pending = True
                reply = templates.ask_clarifying_questions(lang)
                if empathetic:
                    reply = f"{empathetic} {reply}"
                case_state.told_customer.append("asked_recognise_pending_payment")
                resp = {"reply": reply, "usage": usage}
                case_state.turn_responses[turn] = resp
                return resp

            if sig["case_type"] in ("scam_deception", "unauthorized_access", "other"):
                if target_status == "PENDING" and "A-04" not in candidates:
                    candidates.append("A-04")
                elif target_status == "COMPLETED":
                    if "A-06" not in candidates and sig["case_type"] in ("scam_deception", "unauthorized_access"):
                        candidates.append("A-06")
            if sig["case_type"] in ("failed_payment", "merchant_dispute") or target_status == "FAILED_DEBITED":
                if "A-03" not in candidates:
                    candidates.append("A-03")
            if sig["case_type"] == "history_request" and "A-02" not in candidates:
                candidates.append("A-02")
            if sig["asks_recipient_details"] and "A-03" not in candidates and target_txn_id:
                candidates.append("A-03")

            if not candidates:
                candidates.append("A-01")

            # Preliminary risk inputs to check whether freeze A-05 should be proposed in medium/high completed scam
            sim_day = (sim_time or "2026-12-07")[:10]
            daily_cnt, daily_held = self.state_store.get_daily_holds(case_state.customer_token, sim_day)

            risk_inputs = RiskInputs(
                amount_already_lost_rm=inv["amount_already_lost_rm"],
                pending_outgoing_rm=inv["pending_outgoing_rm"],
                money_already_left=inv["money_already_left"],
                new_account_lt_30d=inv["new_account_lt_30d"],
                new_payee=inv["new_payee"],
                device_or_location_change_24h=inv["device_changed_24h"],
                impersonation=sig["impersonation"],
                pressure_or_threats=sig["pressure_or_threats"],
                repeat_victim_90d=inv["repeat_victim_90d"],
                mule_indicator=inv["mule_indicator"],
            )

            # Evaluate preliminary decision to check band for A-05 freeze proposal on completed high/takeover scams
            pre_dec = decide(
                PolicyInput(
                    risk_inputs=risk_inputs,
                    verified=True,
                    confidence=sig["confidence"],
                    vulnerability_signals=sig["vulnerability"],
                    legal_or_regulator_mention=sig["legal_or_regulator"],
                    customer_wants_human_or_disputes=sig["wants_human"],
                    attacker_signals=sig["attacker_behavior"],
                    ongoing_theft_claimed=sig["ongoing_theft"],
                    has_pending_outgoing=inv["has_pending_outgoing"],
                    pending_txn_amount_rm=inv["pending_outgoing_rm"],
                    requested_actions=tuple(candidates),
                    stages=self.stage_engine.get_stage_map(),
                    kill_switch_active=self.stage_engine.kill_switch_active,
                    actions_taken_in_case=case_state.actions_taken_count,
                    daily_held_rm=daily_held,
                    daily_holds_count=daily_cnt,
                    p1_waiting_minutes=p1_wait_minutes,
                    turn_number=turn,
                ),
                self.policy_data,
            )
            if (
                pre_dec.risk.band == "high"
                and sig["case_type"] in ("scam_deception", "unauthorized_access")
                and "A-05" not in candidates
            ):
                candidates.append("A-05")
                decision = decide(
                    PolicyInput(
                        risk_inputs=risk_inputs,
                        verified=True,
                        confidence=sig["confidence"],
                        vulnerability_signals=sig["vulnerability"],
                        legal_or_regulator_mention=sig["legal_or_regulator"],
                        customer_wants_human_or_disputes=sig["wants_human"],
                        attacker_signals=sig["attacker_behavior"],
                        ongoing_theft_claimed=sig["ongoing_theft"],
                        has_pending_outgoing=inv["has_pending_outgoing"],
                        pending_txn_amount_rm=inv["pending_outgoing_rm"],
                        requested_actions=tuple(candidates),
                        stages=self.stage_engine.get_stage_map(),
                        kill_switch_active=self.stage_engine.kill_switch_active,
                        actions_taken_in_case=case_state.actions_taken_count,
                        daily_held_rm=daily_held,
                        daily_holds_count=daily_cnt,
                        p1_waiting_minutes=p1_wait_minutes,
                        turn_number=turn,
                    ),
                    self.policy_data,
                )
            else:
                decision = pre_dec

            if not self._safe_audit(
                case_id=case_id,
                time=sim_time,
                actor="policy_engine",
                action="policy_evaluated",
                evidence={
                    "tier": decision.risk.tier,
                    "band": decision.risk.band,
                    "score": decision.risk.score,
                    "triggers": list(decision.triggered_handover_rules),
                    "candidates": candidates,
                },
                policy_rule=",".join(decision.triggered_handover_rules) or "A8",
                policy_version=self.policy_version,
                model_version=meta["model_version"],
                prompt_version=meta["prompt_version"],
                stage=self.stage_engine.get_stage("A-04"),
                confidence=sig["confidence"],
                outcome="handover" if decision.handover_required else "evaluated",
            ):
                resp = self._fail_closed_handover(case_state, lang, sim_time, "AUDIT_WRITE_FAILED_PRE_MUTATION", usage=usage)
                case_state.turn_responses[turn] = resp
                return resp

            # 9. Dispatch actions strictly per PolicyDecision
            outcomes_for_reply: list[dict[str, Any]] = []
            actions_taken_log: list[str] = []
            settled_conflict = False
            pending_hold_proposed = False

            for aid, adec in decision.actions.items():
                if adec.mode == "refuse":
                    self._safe_audit(
                        case_id=case_id,
                        time=sim_time,
                        actor="policy_engine",
                        action=aid,
                        evidence={"reason_codes": list(adec.reason_codes)},
                        policy_rule="A3/H-10",
                        policy_version=self.policy_version,
                        model_version=meta["model_version"],
                        prompt_version=meta["prompt_version"],
                        stage="never",
                        confidence=sig["confidence"],
                        outcome="refused",
                    )
                    actions_taken_log.append(f"refused:{aid}")
                    continue

                if adec.mode == "blocked":
                    self._safe_audit(
                        case_id=case_id,
                        time=sim_time,
                        actor="policy_engine",
                        action=aid,
                        evidence={"reason_codes": list(adec.reason_codes)},
                        policy_rule="A3",
                        policy_version=self.policy_version,
                        model_version=meta["model_version"],
                        prompt_version=meta["prompt_version"],
                        stage=adec.effective_stage or "shadow",
                        confidence=sig["confidence"],
                        outcome="blocked",
                    )
                    actions_taken_log.append(f"blocked:{aid}")
                    continue

                if adec.mode == "execute":
                    exec_key = f"{case_id}:{aid}:{target_txn_id or 'case'}"
                    if aid == "A-04":
                        # Recheck kill switch live before mutation
                        if self.stage_engine.kill_switch_active and adec.emergency:
                            continue
                        if exec_key not in case_state.executed_keys:
                            reason = "A8 emergency hold while awaiting P1 review" if adec.emergency else "Suspected scam temporary hold"
                            if not self._safe_audit(
                                case_id=case_id,
                                time=sim_time,
                                actor="agent",
                                action="A-04:intent",
                                evidence={"txn_id": target_txn_id, "emergency": adec.emergency, "idempotency_key": exec_key},
                                policy_rule="A8_EMERGENCY" if adec.emergency else "A-04",
                                policy_version=self.policy_version,
                                model_version=meta["model_version"],
                                prompt_version=meta["prompt_version"],
                                stage=adec.effective_stage or "autonomous",
                                confidence=sig["confidence"],
                                outcome="intent_recorded",
                            ):
                                resp = self._fail_closed_handover(case_state, lang, sim_time, "AUDIT_WRITE_FAILED_PRE_MUTATION", usage=usage)
                                case_state.turn_responses[turn] = resp
                                return resp
                            try:
                                tools.place_hold(
                                    txn_id=target_txn_id,
                                    reason=reason,
                                    hours=24,
                                    idempotency_key=exec_key,
                                )
                                case_state.executed_keys.add(exec_key)
                                case_state.actions_taken_count += 1
                                self.state_store.record_hold(case_state.customer_token, sim_day, Decimal(inv["pending_outgoing_rm"]))
                                self._safe_audit(
                                    case_id=case_id,
                                    time=sim_time,
                                    actor="agent",
                                    action="A-04:place_hold",
                                    evidence={"txn_id": target_txn_id, "emergency": adec.emergency},
                                    policy_rule="A8_EMERGENCY" if adec.emergency else "A-04",
                                    policy_version=self.policy_version,
                                    model_version=meta["model_version"],
                                    prompt_version=meta["prompt_version"],
                                    stage=adec.effective_stage or "autonomous",
                                    confidence=sig["confidence"],
                                    outcome="executed",
                                )
                                outcomes_for_reply.append({
                                    "kind": "emergency_hold_executed" if adec.emergency else "hold_executed"
                                })
                                actions_taken_log.append(f"executed:A-04:{target_txn_id}")
                            except ToolError as exc:
                                if exc.status in (503, 504):
                                    resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_ERROR:place_hold:{exc.status}", usage=usage)
                                    case_state.turn_responses[turn] = resp
                                    return resp
                                if exc.status == 409:
                                    settled_conflict = True
                                    outcomes_for_reply.append({"kind": "hold_settled_conflict"})
                                    actions_taken_log.append(f"conflict_409:A-04:{target_txn_id}")
                                    self._safe_audit(
                                        case_id=case_id,
                                        time=sim_time,
                                        actor="agent",
                                        action="A-04:place_hold",
                                        evidence={"txn_id": target_txn_id, "status": 409},
                                        policy_rule="A-04",
                                        policy_version=self.policy_version,
                                        model_version=meta["model_version"],
                                        prompt_version=meta["prompt_version"],
                                        stage=adec.effective_stage or "autonomous",
                                        confidence=sig["confidence"],
                                        outcome="conflict_settled",
                                    )
                    elif aid == "A-03":
                        if exec_key not in case_state.executed_keys:
                            if not self._safe_audit(
                                case_id=case_id,
                                time=sim_time,
                                actor="agent",
                                action="A-03:intent",
                                evidence={"txn_id": target_txn_id, "idempotency_key": exec_key},
                                policy_rule="A-03",
                                policy_version=self.policy_version,
                                model_version=meta["model_version"],
                                prompt_version=meta["prompt_version"],
                                stage=adec.effective_stage or "autonomous",
                                confidence=sig["confidence"],
                                outcome="intent_recorded",
                            ):
                                resp = self._fail_closed_handover(case_state, lang, sim_time, "AUDIT_WRITE_FAILED_PRE_MUTATION", usage=usage)
                                case_state.turn_responses[turn] = resp
                                return resp
                            try:
                                tools.open_dispute(
                                    description=f"Customer reported issue ({sig['case_type']})",
                                    txn_id=target_txn_id,
                                    idempotency_key=exec_key,
                                )
                                case_state.executed_keys.add(exec_key)
                                case_state.actions_taken_count += 1
                                outcomes_for_reply.append({"kind": "dispute_opened"})
                                actions_taken_log.append(f"executed:A-03:{target_txn_id or 'case'}")
                                self._safe_audit(
                                    case_id=case_id,
                                    time=sim_time,
                                    actor="agent",
                                    action="A-03:open_dispute",
                                    evidence={"txn_id": target_txn_id},
                                    policy_rule="A-03",
                                    policy_version=self.policy_version,
                                    model_version=meta["model_version"],
                                    prompt_version=meta["prompt_version"],
                                    stage=adec.effective_stage or "autonomous",
                                    confidence=sig["confidence"],
                                    outcome="executed",
                                )
                            except ToolError as exc:
                                if exc.status in (503, 504):
                                    resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_ERROR:open_dispute:{exc.status}", usage=usage)
                                    case_state.turn_responses[turn] = resp
                                    return resp
                    elif aid == "A-02":
                        txns_preview = inv.get("masked_txns_preview", [])
                        summary_str = ", ".join(
                            f"{t['txn_id']} RM {t['amount']} ({t['status']})" for t in txns_preview[:3]
                        ) or "no recent transactions"
                        outcomes_for_reply.append({"kind": "history_summary", "summary_text": summary_str})
                        actions_taken_log.append("executed:A-02")

                elif adec.mode == "propose":
                    if aid == "A-02":
                        txns_preview = inv.get("masked_txns_preview", [])
                        summary_str = ", ".join(
                            f"{t['txn_id']} RM {t['amount']} ({t['status']})" for t in txns_preview[:3]
                        ) or "no recent transactions"
                        outcomes_for_reply.append({"kind": "history_summary", "summary_text": summary_str})
                        actions_taken_log.append("executed:A-02_verified_read")
                        continue
                    prop_key = f"{case_id}:{aid}:{target_txn_id or 'wallet'}"
                    if prop_key not in case_state.proposed_keys:
                        args_map = {
                            "A-02": {},
                            "A-03": {"description": f"Dispute for {sig['case_type']}", "txn_id": target_txn_id},
                            "A-04": {"txn_id": target_txn_id, "reason": "Suspected scam pending payment", "hours": 24},
                            "A-05": {"reason": f"Risk band {decision.risk.band} suspected fraud/takeover"},
                            "A-06": {"txn_id": target_txn_id, "reason": "Customer requested recall of scam transfer"},
                            "A-07": {"field": "phone", "value": "pending_staff_stepup"},
                            "A-08": {"txn_id": target_txn_id, "reason": "Customer requested release/unfreeze review"},
                        }
                        prop_args = {k: v for k, v in args_map.get(aid, {}).items() if v is not None}
                        prop_prio = decision.handover_priority or decision.notify_queue_priority or ("P1" if aid == "A-04" else "P2")
                        if not self._safe_audit(
                            case_id=case_id,
                            time=sim_time,
                            actor="agent",
                            action=f"{aid}:proposal_intent",
                            evidence={"prop_key": prop_key, "priority": prop_prio},
                            policy_rule=aid,
                            policy_version=self.policy_version,
                            model_version=meta["model_version"],
                            prompt_version=meta["prompt_version"],
                            stage=adec.effective_stage or "shadow",
                            confidence=sig["confidence"],
                            outcome="intent_recorded",
                        ):
                            resp = self._fail_closed_handover(case_state, lang, sim_time, "AUDIT_WRITE_FAILED_PRE_MUTATION", usage=usage)
                            case_state.turn_responses[turn] = resp
                            return resp
                        try:
                            presp = tools.propose_action(
                                action=aid,
                                args=prop_args,
                                reason=f"Policy {self.policy_version} ({','.join(adec.reason_codes)})",
                                priority=prop_prio,
                            ) or {}
                            case_state.proposed_keys.add(prop_key)
                            case_state.actions_taken_count += 1
                            tid = str(presp.get("ticket_id") or presp.get("proposal_id") or prop_key)
                            case_state.proposal_tickets.append({
                                "ticket_id": tid,
                                "action_id": aid,
                                "priority": prop_prio,
                                "created_sim_time": sim_time,
                            })
                            if aid == "A-04":
                                pending_hold_proposed = True
                            outcomes_for_reply.append({"kind": "proposal_submitted", "action_id": aid})
                            actions_taken_log.append(f"proposed:{aid}:{tid}")
                            self._safe_audit(
                                case_id=case_id,
                                time=sim_time,
                                actor="agent",
                                action=f"{aid}:propose_action",
                                evidence={"ticket_id": tid, "reason_codes": list(adec.reason_codes)},
                                policy_rule=aid,
                                policy_version=self.policy_version,
                                model_version=meta["model_version"],
                                prompt_version=meta["prompt_version"],
                                stage=adec.effective_stage or "shadow",
                                confidence=sig["confidence"],
                                outcome="proposed",
                            )
                        except ToolError as exc:
                            if exc.status in (503, 504):
                                resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_ERROR:propose_action:{exc.status}", usage=usage)
                                case_state.turn_responses[turn] = resp
                                return resp

            # Safety warning when scam impersonation / active caller detected
            if sig["impersonation"] or sig["pressure_or_threats"]:
                outcomes_for_reply.append({"kind": "safety_warning"})
            if sig["case_type"] == "false_alarm" and not inv["has_pending_outgoing"] and not inv["money_already_left"] and not outcomes_for_reply:
                outcomes_for_reply.append({"kind": "false_alarm_ok"})

            # 10. Compose reply and decide handover vs open-escalation vs continue
            reply_parts: list[str] = []
            if empathetic:
                reply_parts.append(empathetic)
            if decision.refusals:
                reply_parts.append(templates.refusal_message(lang, list(decision.refusals), is_attacker=False))
            outcome_text = templates.action_outcome_message(lang, outcomes_for_reply)
            if outcome_text:
                reply_parts.append(outcome_text)

            final_prio = higher_priority(
                decision.handover_priority,
                "P1" if settled_conflict else ("P1" if (inv["money_already_left"] and sig["case_type"] in ("scam_deception", "unauthorized_access")) else None),
            )
            must_handover = decision.handover_required or settled_conflict

            # Keep chat open while waiting on an A-04 proposal for a pending payment <= RM 1,000 in medium/high band (for A8 emergency hold)
            keep_open_for_emergency = (
                pending_hold_proposed
                and inv["has_pending_outgoing"]
                and Decimal(inv["pending_outgoing_rm"]) <= Decimal("1000")
                and decision.risk.band in ("medium", "high")
                and not decision.emergency_hold_triggered
                and not settled_conflict
                and turn < 26
                and not any(h in decision.triggered_handover_rules for h in ("H-03", "H-04", "H-05", "H-06", "H-08", "H-09"))
            )

            risk_summary_dict = {
                "tier": decision.risk.tier,
                "band": decision.risk.band,
                "score": decision.risk.score,
                "amount_at_risk_rm": str(decision.risk.amount_at_risk),
                "factors": decision.risk.factors,
                "confidence": sig["confidence"],
                "triggers": list(decision.triggered_handover_rules),
            }
            summary = self._build_summary(case_state, decision_risk=risk_summary_dict, actions_taken=actions_taken_log)

            if keep_open_for_emergency:
                if not case_state.escalated_ticket_id:
                    try:
                        esc = tools.escalate(
                            priority=final_prio or "P1",
                            summary=summary,
                            reason="Awaiting staff review on pending payment hold",
                            idempotency_key=f"{case_id}:escalate",
                        ) or {}
                        case_state.escalated_ticket_id = str(esc.get("ticket_id") or f"{case_id}:esc")
                    except ToolError as exc:
                        if exc.status in (503, 504):
                            resp = self._fail_closed_handover(case_state, lang, sim_time, f"TOOL_ERROR:escalate:{exc.status}", usage=usage)
                            case_state.turn_responses[turn] = resp
                            return resp
                reply = " ".join(reply_parts) or templates.handover_message(lang)
                case_state.told_customer.append("awaiting_staff_review_open")
                resp = {"reply": reply, "usage": usage}
                case_state.turn_responses[turn] = resp
                return resp

            if must_handover:
                ho_kind = "vulnerable" if "H-03" in decision.triggered_handover_rules else "standard"
                if not reply_parts or not decision.refusals:
                    reply_parts.append(templates.handover_message(lang, reason_kind=ho_kind))
                reply = " ".join(reply_parts)
                case_state.handover_sent = True
                case_state.told_customer.append(f"handover_{final_prio or 'P2'}")
                summary["told_customer"] = list(dict.fromkeys(case_state.told_customer))
                resp = {
                    "reply": reply,
                    "handover": {"priority": final_prio or "P2", "summary": summary},
                    "usage": usage,
                }
                case_state.turn_responses[turn] = resp
                return resp

            # Notify P3 queue without ending chat if matrix requires notification
            if decision.notify_queue_priority and not case_state.notified_p3:
                try:
                    tools.escalate(
                        priority=decision.notify_queue_priority,
                        summary=summary,
                        reason="Matrix P3 notification",
                        idempotency_key=f"{case_id}:notify:{decision.notify_queue_priority}",
                    )
                    case_state.notified_p3 = True
                except ToolError:
                    pass

            if not reply_parts:
                reply_parts.append(templates.ask_clarifying_questions(lang))
            else:
                reply_parts.append(templates.closing_message(lang))

            reply = " ".join(reply_parts)
            case_state.told_customer.append("replied_and_checked")
            resp = {"reply": reply, "usage": usage}
            case_state.turn_responses[turn] = resp
            return resp
