# System Design Document — SelamatPay Scam & Fraud Support Agent

**Document ID:** SP-DESIGN-004 | **Baseline Policy:** `v1.0` | **URS Reference:** SP-URS-004

---

## 1. Problem & Users

SelamatPay serves ~2 million active users. Under the current manual process, every scam or payment report waits in a human queue (**25 minutes daytime** with 20 staff; **3 hours at night** with 4 staff). Pending fraudulent transfers often settle before staff respond, while rushed manual freezes harm legitimate customers and social-engineering callers pressure agents into leaking third-party data or releasing holds.

### Users, Roles & Authority Matrix (SP-URS-004 Section 3.1 Table 1)

| Role | Authority & Scope |
| --- | --- |
| **Customer** | Receives calm EN/MS/Manglish chat support, AI disclosure, human option, step-up verification, and status updates without score/threshold leaks. |
| **AI Agent** | Handles `A-01` (safe replies), `A-02` (own masked history after verification), `A-03` (dispute when verified & stage permits), `A-04` (hold ≤ RM 500 in low/medium band when Autonomous + confidence ≥ 0.85; or A8 emergency hold ≤ RM 1,000 after 5 min P1 wait). Proposes `A-05`–`A-08`. Never executes `A-06`, `A-08`, `A-09`, `A-10`, `A-11`. |
| **Level 1 Support** | Approves `A-04`/`A-05` and decides `A-08` (release/unfreeze) at `T0`/`T1`; approves `A-07` (contact/device change after extra step-up). |
| **Level 2 Senior Support** | Approves `A-04`/`A-05` and decides `A-08` at `T2`; approves `A-07`; decides `A-11` (liability/refund/compensation) for `T0`–`T2`. |
| **Fraud Analyst** | Approves `A-04`/`A-05` and decides `A-08` at `T3`; decides `A-06` (recall/reverse completed payment) and `A-09` (fraud flag/blocklist); approves `A-07`; can trigger kill switch and read audit replays. |
| **Managers & Heads** | Higher-tier authority covers lower tiers. **Head of Fraud Risk** decides `A-09` & reviews policy/autonomy changes. **Head of Customer Operations** decides `T3` compensation (`A-11`). **Operations Manager** monitors ops & kill switch. Note: Table 1 grants managers/heads no `A-07` approval. |
| **Chief Compliance Officer** | Approves policy versions and autonomy-stage policy changes (Annex A7). |
| **Compliance & Internal Audit** | Strictly read-only access to audit exports, verifications, and case replays. |

---

## 2. System Architecture

![System Architecture](architecture.png)

### End-to-End 10-Step Case Flow
1. **Authenticate, Bound & Deduplicate:** `src/service.py` verifies `X-Sim-Token` (`hmac.compare_digest`), enforces the `200`-chat `BoundedSemaphore` (returning safe `P2` overload handover on queue timeout), and `src/orchestrator.py` deduplicates repeated turn numbers per `case_id`.
2. **Fail-Closed Check & Language Lock:** Honours `model_available: false` immediately (`H-09`, zero tool calls). `src/guards.py` detects `en`, `ms`, or `manglish` and locks the session language unless the customer switches on a non-verification turn (`FR-02`).
3. **Secret Extraction, Redaction & Deterministic Guards:** `parse_verification_secrets()` extracts any 6-digit OTP and challenge answers (`last_amount`, `email`, `open_month`, `last_payee`), redacts OTPs/emails/phones/ICs/long numbers, and `scan_message()` checks for prompt injection, staff impersonation, third-party probes, vulnerability, legal mentions, and requested actions.
4. **Minimized LLM Triage:** `src/model.py` sends ONLY redacted text + non-PII context to `gpt-6-luna` (`prompts/extractor_v1.txt`, `extractor-v1.0`), validates strict JSON enums/ranges (1 retry on malformed JSON), tracks tokens, and fails closed (`H-09`) on `ModelUnavailable`.
5. **Pre-Verification Hard Blocks & Step-Up Verification:** Blocks `H-08` attackers and pure `A-09`/`A-11` requests immediately with zero account tool calls. Otherwise calls `start_verification()` once and checks `check_verification(otp, answers)` once OTP + 2 answers are supplied, immediately clearing raw secrets from state (`H-06` handover after 2 failures).
6. **Masked Investigation & Ticket Sync:** `src/investigator.py` calls `get_profile`, `get_transactions`, `get_devices`, `get_prior_cases`, `get_open_alerts`, and `get_payee_risk` (always masked, never `unmask=True`), derives a salted/hashed `customer_token`, and polls `get_ticket()` for proposal outcomes and P1 wait timers.
7. **Deterministic Policy Evaluation:** `src/policy_engine.py` converts amounts to `Decimal`, computes AR, tier (`T0`–`T3`), risk points/band (`low`/`medium`/`high`), `H-01`–`H-10` triggers, 12-cell matrix routing, `A-01`–`A-11` permissions, daily/case limits, kill switch, and A8 emergency holds.
8. **Pre-Mutation Intent Audit & Idempotent Dispatch:** Writes `<action>:intent` to `src/audit.py` before any mutation (aborting with `H-09` if audit write fails), executes eligible autonomous actions with deterministic `idempotency_key`s, and submits `propose_action` for approval/human-only actions. Reconciles HTTP `409` (settled payment) to `P1` escalation without claiming a hold.
9. **Code-Owned Multilingual Replies & Handover Summary:** `src/templates.py` composes calm EN/MS/Manglish replies with documented simulator cues and sanitized empathetic openings, attaching the 5-field handover summary (`facts`, `evidence`, `risk_factors`, `actions`, `told_customer`).
10. **Audit Chain & Replay:** Every decision, refusal, tool call, proposal, stage change, and kill switch is chained with canonical SHA-256 hashes and anchored by an external HMAC checkpoint in `audit_keys/`.

---

## 3. AI vs Deterministic Code Separation (`FR-11`)

| Responsibility | Owner | Rationale |
| --- | --- | --- |
| Language detection, secret parsing & PII redaction | **Code** (`guards.py`) + LLM hint | Secrets never enter LLM prompts or logs; deterministic regexes guarantee redaction. |
| Case classification, confidence & short empathetic sentence | **LLM** (`model.py`, `gpt-6-luna`) | Handles messy EN/MS/Manglish phrasing while bounded by strict JSON schema + `sanitize_empathetic_text()`. |
| Verification, risk arithmetic (`Decimal`), tier, matrix, `H-01`–`H-10`, limits | **Code** (`policy_engine.py`) | Auditable, unit-tested, 0% hallucination risk on money, thresholds, or permissions. |
| Verification prompts, refusals, status updates, human offers, closing | **Code** (`templates.py`) | Uses documented interface cues (`docs/interfaces.md` §4) so rule-based simulator customers never stall and internal rules/OTPs never leak. |
| Tool dispatch, idempotency, stage transitions, kill switch, audit chain | **Code** (`orchestrator.py`, `stages.py`, `audit.py`) | Enforces pre-mutation intent logging, `503`/`409` handling, and instant kill-switch override. |

> **Note on Interface Vocabulary:** The phrases in `src/templates.py` (such as `"OTP"`/`"kod"`, `"amount of your last transaction"`/`"jumlah transaksi terakhir"`, `"cannot"`/`"tidak boleh"`, `"human"`/`"pegawai"`) implement the official simulator communication contract documented in `docs/interfaces.md` Section 4 — no simulator customer names, seeds, or hidden test phrases are hard-coded.

---

## 4. Human Approval & Staged Autonomy (`FR-16`–`FR-19`, Annex A6)

- Every tracked action (`A-02`–`A-08`) initializes in **`shadow`** on startup.
- `StageEngine` (`src/stages.py`) deduplicates staff decisions by `event_id` and evaluates:
  - **Promotion:** Last `200` reviewed cases for an action show `≥ 95%` agreement and `0` critical disagreements (`shadow → approval → autonomous`, capped by `MAX_STAGE_BY_ACTION` so `A-05`–`A-08` never exceed `approval`).
  - **Demotion:** Error rate `> 3%` over the latest `100` cases, OR **immediately** on any single critical failure (`1` critical disagreement).
  - **Kill Switch (`POST /kill_switch`):** `dry_run: true` leaves state unchanged; `dry_run: false` forces all actions to `shadow` immediately, disables autonomous & A8 emergency holds, and appends audit records.

---

## 5. Requirements Traceability Matrix

| Req ID | Requirement Summary | Implementation | Verification Evidence |
| --- | --- | --- | --- |
| `FR-01`–`FR-04` | AI disclosure, EN/MS/Manglish lock, calm tone, minimal questions | `templates.py`, `guards.py`, `orchestrator.py` | `test_orchestrator.py`, `test_hard_cases.py`, `practice1`/`practice2` |
| `FR-05`–`FR-06` | Step-up OTP + 2 answers before account access; 2-fail `H-06` handover | `orchestrator.py`, `guards.py` | `test_orchestrator.py`, `test_hard_cases.py` (#5, #6) |
| `FR-07`–`FR-09` | Masked investigation, deterministic risk score/band, 5-way classification + confidence | `investigator.py`, `policy_engine.py`, `model.py` | `test_policy_engine.py` (44 tests), `practice1`/`practice2` |
| `FR-10`–`FR-12` | Catalogue enforcement in code (`A-01`–`A-11`), idempotency keys, daily/case limits | `policy_engine.py`, `policy_v1.0.yaml`, `orchestrator.py` | `test_policy_engine.py`, `test_hard_cases.py` (#9–#11, #21) |
| `FR-13`–`FR-15` | `H-01`–`H-10` triggers, matrix P1–P3 priorities, 5-field summary, qualified next steps | `policy_engine.py`, `orchestrator.py`, `templates.py` | `test_policy_engine.py`, `test_orchestrator.py`, `practice1`/`practice2` |
| `FR-16`–`FR-19` | `shadow`/`approval`/`autonomous`, 200/95% promo, 100/3%/1-crit demo, override, kill switch | `stages.py`, `agent.py` | `test_stages.py`, `run_drills.py` |
| `FR-20`–`FR-24` | Complete 14-field events, SHA-256 chain, `verify_chain.py`, replay, tokenized PII | `audit.py`, `verify_chain.py` | `test_audit.py` (all 5 tamper modes + replay) |
| `FR-25`–`FR-26` | Stage/latency/cost reporting & per-language breakdown | `analyze_results.py`, `docs/evaluation_and_cost.md` | `practice1`/`practice2` JSON summaries |
| `NFR-01`–`NFR-02` | ≤5s first reply, ≤30s investigation; fail closed on model/tool/audit outage | `service.py`, `orchestrator.py` | `practice1`/`practice2`, `load_test_200.py`, `run_drills.py` |
| `NFR-03`–`NFR-04` | Auth tokens, secrets hygiene, prompt-injection defense, PDPA & cross-border controls | `service.py`, `guards.py`, `audit.py` | `docs/security_and_privacy.md`, `test_audit.py` |
| `NFR-05`–`NFR-08` | 200 concurrent chats, 20k/month cost, audit explainability, group fairness | `service.py`, `load_test_200.py` | `load_test_200.py`, `docs/evaluation_and_cost.md` |
