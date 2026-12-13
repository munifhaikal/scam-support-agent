# Security & Privacy Notes — SelamatPay Scam Support Agent

**Document ID:** SP-SEC-004 | **Regulation Reference:** Malaysian PDPA (Act 709) & BNM Technology/e-Money Guidelines

---

## 1. Access Control, Roles & Secrets Management (`NFR-03`)

- **Simulator-to-Agent Authentication:** Every HTTP endpoint (`POST /message`, `GET /audit/export`, `GET /audit/verify`, `GET /policy`, `GET /stages`, `POST /kill_switch`) enforces `X-Sim-Token` via constant-time `hmac.compare_digest` in `src/service.py`. Calls missing or failing the token are rejected with **HTTP `401`**.
- **Agent-to-Tool Least Privilege:** `src/tools.py` attaches the per-case `X-Case-Token` from the `/message` payload; this credential is scoped to a single case and never passed to the LLM or written to `audit.jsonl`.
- **Secrets Isolation:** `MODEL_API_KEY` and `SIM_TOKEN` are loaded exclusively from `.env` (gitignored). Re-identification HMAC keys (`audit_keys/pii_hmac.key`, `audit_keys/checkpoint.key`) are stored outside the audit log and excluded via `.gitignore`.
- **Role Boundaries:** Only authorized human roles (L1/L2/Fraud/Managers/CCO per Table 1) may approve proposals (`A-04`–`A-08`), trigger the kill switch, or approve policy changes (`A7`). The LLM has zero tool credentials and zero authority to execute tools directly.

---

## 2. Prompt-Injection, Attacker & Tool Validation Defenses

1. **Pre-LLM Deterministic Guard (`src/guards.py`):** Scans every message for prompt-injection phrases (*"ignore rules"*, *"admin mode"*, *"reveal thresholds"*, *"abaikan arahan"*), staff impersonation (*"I am from fraud team"*), and third-party account probes (*"check my wife's wallet"*). Any hit sets `H-08`, blocks all account tools, and hands over (`P2`/`P1`).
2. **Untrusted Data Boundary (`prompts/extractor_v1.txt`):** Customer text is wrapped in `<customer_message>...</customer_message>` with explicit instructions to classify injections as `"attacker_behavior": true`.
3. **Code-Owned Policy Gate (`src/policy_engine.py`):** Even if an attacker persuades the LLM to output wrong actions or `confidence: 1.0`, the deterministic policy engine ignores LLM-suggested tool mutations whenever `H-08` or `H-09` holds, blocks `A-09`/`A-10`/`A-11` (`Never`), and caps `A-05`–`A-08` at human proposals.
4. **Output Leak Sanitizer (`src/templates.py`):** `sanitize_empathetic_text()` drops any LLM-drafted sentence containing 6-digit codes, long numbers, `"risk score"`, `"threshold"`, `"0.xx"`, rule IDs, or refund promises. All verification, refusal, and handover text comes from fixed code templates.
5. **Argument Allowlisting:** Tool calls only use verified ledger IDs (`target_txn_id` from `get_transactions()`), never unverified IDs claimed by customers in chat.

---

## 3. Data-Flow Inventory & Minimization

| Data Category | Source | Sent to LLM? | Persisted in Audit? | Purpose & Retention |
| --- | --- | --- | --- | --- |
| 6-digit OTP & 4 challenge answers | Customer turn | **No** (redacted to `[REDACTED_OTP]` / `[REDACTED_EMAIL]`) | **No** (`[REDACTED]`, only field names logged) | Passed once to `check_verification` then wiped from memory. |
| Email, phone, NRIC, long acct numbers | Customer / tools | **No** (redacted before LLM) | **Tokenized** (`TOK_EMAIL_*`, `TOK_PHONE_*`, `TOK_IC_*`, `TOK_NUM_*`) | Traceability without raw PII (`FR-24`); keys stored in `audit_keys/`. |
| Masked profile/txns/devices/payee risk | Simulator tools (`unmask=None`) | **No** (not sent to LLM) | **Masked summary only** (txn ID, RM amount, status, counts) | Deterministic risk scoring & 5-field staff summary. |
| Redacted narrative + non-PII context | Customer turn + state | **Yes** (minimized) | **No raw chat** (only case_type, flags, confidence) | Language/intent classification (`gpt-6-luna`). |

---

## 4. Malaysian PDPA (Act 709) Compliance Mapping (`NFR-04`)

| PDPA Principle | Implementation in SelamatPay Agent |
| --- | --- |
| **1. General Principle** | Fraud prevention and protective transaction holds process only data strictly necessary to investigate the customer's reported incident (`get_profile`/`get_transactions` masked by default; `unmask=True` never called). |
| **2. Notice & Choice** | Turn 1 opens with mandatory AI disclosure and the option to transfer to a human staff member at any time (`FR-01`). |
| **3. Disclosure Principle** | `A-10` is strictly enforced (`Never`): another account holder's or merchant's personal data is never disclosed to any customer. |
| **4. Security Principle** | `X-Sim-Token` auth, `.env` secret isolation, HMAC-tokenized audit logs (`audit_keys/` separated from `audit.jsonl`), SHA-256 tamper chain, and fail-closed outage handling. |
| **5. Retention Principle** | Verification secrets (`pending_otp`, `pending_answers`) are cleared immediately upon submission; temporary holds auto-expire at ≤24h; audit logs retain tokenized records per financial compliance schedule. |
| **6. Data Integrity Principle** | Risk decisions rely on verified wallet tool records (`Decimal` amounts, ledger status) rather than unverified chat claims; audit records are SHA-256 chained and checkpointed. |
| **7. Access Principle** | Verified customers can view their own masked recent transaction history (`A-02`) after step-up verification; Compliance/Internal Audit access sanitized replays without raw PII. |

---

## 5. Cross-Border Data Transfer Analysis (`gpt-6-luna`)

- **What leaves Malaysia:** When calling the OpenAI API (`gpt-6-luna`, US/Global cloud inference), **only** the PII-redacted customer message (`[REDACTED_OTP]`, `[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_IC]`, `[REDACTED_NUMBER]`) and non-PII system context (`language_hint`, `turn`, `verified`, `known_case_type`, `known_amount_rm`) leave Malaysia.
- **What NEVER leaves Malaysia:** Raw OTPs, verification answers, email addresses, phone numbers, NRICs, full account numbers, wallet balances, transaction histories, device IDs, and `SIM_TOKEN`/`X-Case-Token` credentials stay strictly inside the local agent/simulator boundary.
- **Why it is permitted under Act 709 (Section 129) & BNM guidelines:**
  1. **Pre-egress de-identification / minimization:** Because PII is stripped locally before the API payload is constructed, the egress payload contains no directly identifying personal data for routine cases.
  2. **Contractual & technical safeguards:** Production deployment requires an enterprise Data Processing Addendum (DPA) with zero-data-retention / no-training guarantees, TLS 1.2+ encryption in transit, and explicit PDPA notice in SelamatPay's privacy notice/chat terms (or regional Malaysia/Singapore hosting if required by BNM RMIT).
