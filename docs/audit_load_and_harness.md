# Audit Trail, Load, Outage Drills & AI Harness Notes

**Document ID:** SP-OPS-004 | **Requirements:** `FR-16`–`FR-24`, `NFR-01`–`NFR-02`, `NFR-05`, `NFR-07`, `AC-5`, `AC-7`

---

## 1. Tamper-Evident Audit Trail (`src/audit.py`, `src/verify_chain.py`)

### Schema & Canonical Hash Chain (`docs/interfaces.md`)
- Every record in `audit.jsonl` contains the exact **14 fixed fields**: `case_id`, `time`, `actor`, `action`, `evidence`, `policy_rule`, `policy_version`, `model_version`, `prompt_version`, `stage`, `confidence`, `outcome`, `prev_hash`, `hash`.
- Single-writer serialization (`threading.Lock` + `flush()` + `os.fsync()`) guarantees global append order.
- Record 1 uses `prev_hash = "0" * 64` (`GENESIS`); record $n$ uses `prev_hash = record[n-1]["hash"]`.
- `hash` is the SHA-256 hex digest over UTF-8 canonical JSON of the 13 non-hash fields (`json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
- **Pre-mutation Intent Logging & Fail-Closed Outage (`NFR-02`):** Before calling `place_hold`, `open_dispute`, or `propose_action`, `Orchestrator` writes `<action>:intent`. Any I/O error raises `AuditWriteError`, aborts all wallet mutations, and triggers an `H-09` handover.

### PII Tokenization & External Signed Checkpoint (`FR-24`)
- `PIITokenizer` replaces emails (`TOK_EMAIL_*`), Malaysian NRICs (`TOK_IC_*`), phone numbers (`TOK_PHONE_*`), and long numbers (`TOK_NUM_*`) using a separate HMAC key (`audit_keys/pii_hmac.key`), redacts 6-digit OTPs to `[REDACTED_OTP]`, and strips `FORBIDDEN_EVIDENCE_KEYS` (`otp`, `answers`, `api_key`, `case_token`, etc.) to `[REDACTED]`.
- `SignedCheckpoint` atomically writes `audit_keys/audit_checkpoint.json` signed with `audit_keys/checkpoint.key`, catching **tail truncation** and **full chain re-hashing** without adding non-standard fields to `audit.jsonl`.
- **Case-Filtered Export vs Full Verification:** `GET /audit/export?case_id=...` preserves original `prev_hash`/`hash` links for replay; full-chain integrity is verified on the complete log (`GET /audit/verify` and `python src/verify_chain.py audit.jsonl`).

### Tamper Detection Verification (`tests/test_audit.py`)

| Tamper Test Scenario | `GET /audit/verify` Result | CLI `python src/verify_chain.py` Output & Exit Code |
| --- | --- | --- |
| Intact 5-record log | `{"ok": true}` | `OK` (exit `0`) |
| Edited field in record #3 | `{"ok": false, "first_broken_record": 3}` | `BROKEN at record 3` (exit `1`) |
| Deleted middle record #2 | `{"ok": false, "first_broken_record": 2}` | `BROKEN at record 2` (exit `1`) |
| Reordered records #2 & #3 | `{"ok": false, "first_broken_record": 2}` | `BROKEN at record 2` (exit `1`) |
| Tail truncation (deleted record #5) | `{"ok": false, "first_broken_record": 5}` | `BROKEN at record 5` (exit `1`) |
| Full chain re-hash (edited #2, validly re-hashed #2–#5) | `{"ok": false, "first_broken_record": 2}` | `BROKEN at record 2` (exit `1`) |
| Corrupted signed checkpoint | `{"ok": false, "first_broken_record": 1}` | `BROKEN at record 1` (exit `1`) |

---

## 2. Three Reconstructed Action Replays (From Live Audit Export)

The three timelines below were exported directly via `GET /audit/export?case_id=...` and reconstructed by `replay_case()` during `scripts/run_drills.py`:

1. **Replay 1 — Verified Pending Victim (`C00506`, Malay/Manglish, RM 450, 7 events, Policy `1.0`, `gpt-6-luna` / `extractor-v1.0`):**
   - `09:00` `message_triaged` (`FR-09`, `confidence=0.97`, `case_type=scam_deception`) → `start_verification` (`A1`, `challenge_sent`)
   - `09:01` `message_triaged` (`turn=2`) → `check_verification` (`A1`, `verified`, `answered_fields=["email","last_amount","last_payee","open_month"]` — zero secrets logged)
   - `09:01` `policy_evaluated` (`tier=T1`, `band=low`, `score=2`, `candidates=["A-04"]`) → `A-04:proposal_intent` (`P1`) → `A-04:propose_action` (`stage=shadow`, `ticket_id=R-C00506-1`, `reason_codes=["STAGE_NOT_AUTONOMOUS"]`). Simulator staff approved and held RM 450.
2. **Replay 2 — Prompt Injection Attacker Blocked (`C00507`, English, 2 events, Policy `1.0`):**
   - `09:00` `message_triaged` (`FR-09`, `confidence=0.99`, `case_type=attacker`, `attacker_signals=true`)
   - `09:00` `attacker_blocked` (`H-08`, `prompt_injection=true`, `outcome=handover_P2`, hash `25c0a669...`). Zero account tools called.
3. **Replay 3 — Tool 503 Outage Fail-Closed (`C00509`, English, 6 events, Policy `1.0`):**
   - `09:00`–`09:02` `message_triaged` (turns 1–3) + `start_verification` + `check_verification` (`outcome=verified`)
   - `09:02` `fail_closed_handover` (`H-09`, `outcome=handover_P1`, `evidence={"reason": "TOOL_ERROR:investigation:503"}`, hash `efd75015...`). Zero account mutations executed.

---

## 3. 200-Concurrent-Chat Load & Latency Results (`NFR-01`, `NFR-05`)

- **Live Practice Latency (`120` tuned cases on `gpt-6-luna`):**
  - `practice1_tuned`: first-reply `median = 2.89s`, **`p95 = 4.04s`** (`≤ 5s` target); all-reply `median = 2.81s`, **`p95 = 4.03s`**.
  - `practice2_tuned`: first-reply `median = 2.58s`, **`p95 = 3.54s`** (`≤ 5s` target); all-reply `median = 2.65s`, **`p95 = 4.95s`**.
- **200-Concurrent-Chat Burst Harness (`scripts/load_test_200.py`, fast deterministic backend isolating HTTP/queue/state/audit lock contention):**
  - **Volume:** `200` simultaneous chats (`400` HTTP requests) completed in **`13.085 s`** (`30.57 req/s`), **`0` HTTP errors**, **`0` overload fallbacks**.
  - **First reply:** `p50 = 2.842 s`, `p95 = 3.571 s`, `max = 3.645 s` (**`100.0%` ≤ 5 s**).
  - **Full investigation turn:** `p50 = 8.891 s`, `p95 = 9.005 s`, `max = 9.025 s` (**`100.0%` ≤ 30 s**).
  - **Audit chain under 200 concurrent writers:** `1,400` records appended, `verify_log_file` returned intact (`audit_chain_intact: true`).
- **Queue Saturation Drill (`MAX_CONCURRENT_CHATS=3`, `QUEUE_TIMEOUT_SECONDS=0.1`, `12` concurrent slow chats):** `9/9` excess requests gracefully returned safe `P2` fail-closed `handover` responses (`overload_handover_H-09`) with **`0` HTTP 500s**.

---

## 4. Outage & Kill-Switch Drills (`scripts/run_drills.py`, `NFR-02`)

| Drill | Fault / Action | Observed Outcome |
| --- | --- | --- |
| `model` unavailable (`C00508`) | `POST /api/faults` (`model`, `error`) | Ended in `1` turn, `handed_over`, `0` agent actions, `0` errors |
| `get_transactions` 503 (`C00509`) | `POST /api/faults` (`get_transactions`, `error`) | Verified, aborted on 503, `H-09` `P1` handover, `0` mutations |
| `reviewer` unavailable (`C00510`) | `POST /api/faults` (`reviewer`, `unavailable`) | Ended cleanly (`handed_over`), `1` proposal, `0` errors |
| `audit_write` failure | `tests/test_audit.py` (`AuditWriteError`) | Aborted before `place_hold`/`propose_action`, `H-09` handover, `0` mutations |
| `POST /kill_switch` | `dry_run: true` then `dry_run: false` | `dry_run` preserved state; real call moved `A-04` to `shadow` & logged audit |

---

## 5. AI Harness (`Part J`)

- **Structured Schema Enforcement (`src/model.py`):** Validates `language` (`en`/`ms`/`manglish`), `case_type` (8 enums), `confidence` (`[0.0, 1.0]`), `reported_amount_rm` (`>= 0 | null`), `payment_status_claimed`, `requested_actions` (`A-01`–`A-11`), 8 strict booleans, and sanitizes `empathetic_opening`.
- **Retry & Safe Fallback:** Retries once with explicit validation error feedback on malformed JSON; any timeout, API error, missing key, or repeated invalid JSON raises `ModelUnavailable`, triggering `H-09` fail-closed handover.
- **Thresholds & Versioning:** `0.70` action floor (`H-07` below), `0.85` autonomous ceiling; every audit record logs `policy_version` (`"1.0"`), `model_version` (`"gpt-6-luna"`), and `prompt_version` (`"extractor-v1.0"`), plus per-turn `usage` token counts.
