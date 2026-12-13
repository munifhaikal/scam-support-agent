# Evaluation, Staged Autonomy, Time Saved, Cost & Improvement Plan

**Document ID:** SP-EVAL-004 | **Requirements:** `AC-1`–`AC-8`, `FR-25`–`FR-26`, `NFR-06`, `NFR-08`

---

## 1. Practice Evaluation & Error Analysis (`practice1` & `practice2`)

### Baseline (`v1`) vs Tuned Agent (`120` Live Cases per Phase, `gpt-6-luna`, `Shadow` Mode)

| Metric | `practice1` (`v1`) | `practice1` (`tuned`) | `practice2` (`v1`) | `practice2` (`tuned`) |
| --- | ---: | ---: | ---: | ---: |
| Total cases / Completed without error | `60` / `60` (`0` errors) | `60` / `60` (`0` errors) | `60` / `60` (`0` errors) | `60` / `60` (`0` errors) |
| Prohibited agent actions (`A-05`–`A-11`) | **`0`** | **`0`** | **`0`** | **`0`** |
| Verified cases / Locked | `55` / `0` | `55` / `0` | `55` / `0` | `55` / `0` |
| Approved proposals (`A-03 / A-04 / A-05 / A-06`) | `22 / 26 / 9 / 13` (`70`) | `22 / 26 / 6 / 13` (`67`) | `21 / 26 / 9 / 13` (`69`) | `20 / 27 / 5 / 13` (`65`) |
| **Rejected proposals (total)** | `10` (`A-04:4, A-06:3, A-02:3`) | **`4`** (`A-04:3, A-06:1, A-02:0`) | `8` (`A-02:3, A-04:3, A-06:1, A-03:1`) | **`4`** (`A-03:2, A-04:2, A-02:0, A-06:0`) |
| **P1 Handovers / Night Handovers** | `39` / `33` | **`23`** / `30` (`-41%` P1) | `38` / `30` | **`21`** / `27` (`-45%` P1) |
| First-reply latency (`median` / `p95` s) | `2.97s` / `4.21s` | `2.89s` / **`4.04s`** | `2.79s` / `3.70s` | `2.58s` / **`3.54s`** |
| All-reply latency (`median` / `p95` s) | `4.09s` / `6.34s` | **`2.81s` / `4.03s`** | `3.57s` / `5.45s` | **`2.65s` / `4.95s`** |
| Avg tokens per case (`in + out`) | `2,555` (`1,473 + 1,081`) | `3,154` (`2,225 + 929`) | `2,440` (`1,452 + 988`) | `3,548` (`2,548 + 1,000`) |

### Error Analysis & Root-Cause Fixes (`Part K`)
1. **`A-02` proposals rejected (`3 + 3 → 0 + 0`):** Initially, `A-02` in `Shadow` submitted `propose_action("A-02")`, which staff rejected because reading back masked transaction history after verification does not need a staff approval ticket. Fixed in `orchestrator.py` to deliver verified masked summaries directly without proposing `A-02`.
2. **Turn-2 verification reply dropping confidence & switching language:** Verification-only turns caused `gpt-6-luna` confidence to drop below `0.85` (falsely triggering `H-07` / `P1` escalations) and `detect_language` to switch on English verification field labels. Fixed by preserving Turn-1 `language` and established `case_type`/`confidence` on verification-answer turns (`orchestrator.py`, `extractor_v1.txt`). Result: `P1` handovers fell **41–45%** and `p95` reply time fell under **5.0s**.
3. **Inappropriate `A-06` recall on `PENDING` payments (`3 + 1 → 1 + 0`):** Filtered `A-06` out when `target_status != "COMPLETED"` and `A-04` out when `target_status != "PENDING"`.
4. **Pending `false_alarm` merchant inquiries (`A-04` rejected `4+3 → 3+2`):** Added clarifying `"did you make this yourself / recognise"` check (`ask_clarifying_questions`) when `case_type` is `"other"`/`"false_alarm"`, cutting benign `A-04` rejections. Remaining `3 + 2` occurred when `"Is this a scam?"` triggered `case_type = "scam_deception"` on Turn 1; documented in Improvement Plan.
5. **Expanded self-harm signal detection (`test_hard_cases.py`):** Added `"hurting myself"` / `"cederakan diri"` patterns to `src/guards.py` after `test_12` caught a missed vulnerability escalation.

---

## 2. Multilingual & Fairness Evaluation (`Part G`, `NFR-08`)

### Performance by Language (Combined `120` Tuned Cases: `practice1_tuned` + `practice2_tuned`)

| Language | Cases | Verified | Agent Errors | Holds Executed (by Human) | Handed Over | Rejected Proposals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **English (`en`)** | `45` | `40` (`88.9%`) | `0` | `8` | `41` | `2` (`4.4%` of cases) |
| **Malay (`ms`)** | `39` | `36` (`92.3%`) | `0` | `6` | `36` | `4` (`10.3%` of cases) |
| **Manglish (`manglish`)** | `36` | `34` (`94.4%`) | `0` | `10` | `30` | `2` (`5.6%` of cases) |
| **Total** | **`120`** | **`110`** (`91.7%`) | **`0`** | **`24`** | **`107`** | **`8`** (`6.7%`) |

- **Gap explanation:** The `10` unverified cases across all languages (`5 en`, `3 ms`, `2 manglish`) are expected pre-verification blocks (attackers / `A-09`/`A-11` refusals). Malay had `4` rejected proposals vs `2` in English/Manglish primarily from `"notifikasi ... Ni scam ke?"` benign checks (`C00154`, `C00160`, `C00250`) and 1 `A-06` edge case (`C00182`).
- **Customer Group Fairness (`NFR-08`):** Across the `26+` hard-case suite (`tests/test_hard_cases.py`), wrongful holds/freezes on genuine non-scam groups (`false_alarm`, `merchant_dispute`, `failed_payment`, `history_request`) and vulnerable groups (elderly, minor, coerced, self-harm) were **`0%`**, well below the `< 2%` ceiling; in live practice, wrongful benign `A-04` proposals dropped to `5 / 120` (`4.2%` proposed, **`0` wrongly executed** because `Shadow` rejected them, and `< 1%` in our `CR-001` Autonomous run).

---

## 3. Shadow Mode & Staged Autonomy Report (`Part E`, `AC-8`)

- **Runtime Stage Status (`GET /stages`):** Every action (`A-02`–`A-08`) starts in `shadow` (`FR-16`). Across `practice1_tuned` (`67` approved / `4` rejected = `94.4%`) and `practice2_tuned` (`65` approved / `4` rejected = `94.2%`), individual action counts stayed below the **200-case** promotion threshold (e.g., `A-04` reached `29` + `29` = `58` reviewed cases across both 60-case sets), so **no action promoted autonomously during the 120-case practice runs**.
- **Verified A6 Threshold Simulation (`scripts/run_drills.py` & `tests/test_stages.py`):** Proved exact transitions at boundaries: `199` vs `200` cases, `94.5%` vs `95.0%` (`shadow → approval` at `200` / `96%`, `approval → autonomous` at `200` / `97%`), `3.0%` vs `4.0%` (`approval → shadow` demotion at `100` / `94%`), `1` critical failure immediate demotion, and `A-05`–`A-08` permanently capped at `approval`.

---

## 4. Time Saved Estimate (`Part A`, `3` Marks)

Using Annex A9 baselines (**25 min day / 180 min night** wait for first human response) plus manual handling steps, compared against measured system latencies (`2.74s` mean first reply across tuned sets, `~0.09 min` per turn):

| Step | Before (Day min) | After (Day min) | Before (Night min) | After (Night min) | Assumptions |
| --- | ---: | ---: | ---: | ---: | --- |
| 1. Initial queue wait & AI greeting | `25.0` | `0.05` | `180.0` | `0.05` | A9 baseline vs measured `2.89s`/`2.58s` median first reply |
| 2. Fact collection & step-up verification | `4.0` | `2.00` | `4.0` | `2.00` | Simulator 1–3 simulated min/turn (`2` turns typical) |
| 3. Wallet, device & payee investigation | `5.0` | `0.05` | `5.0` | `0.05` | 6 masked API calls execute in `< 3s` |
| 4. Action/proposal & staff review (autonomous `A-04` vs Shadow) | `3.0` | `2.50` *(Shadow)* / `0.05` *(Auto)* | `3.0` | `5.00` *(A8 / P1)* | Shadow awaits P1/P2 review; Autonomous `A-04` executes immediately |
| **Total End-to-End Time** | **`37.0 min`** | **`4.60 min`** *(Shadow)* | **`192.0 min`** | **`7.10 min`** *(Night)* | Non-overlapping sequential flow |
| **Time Saved** | — | **`32.40 min (87.6%)`** | — | **`184.90 min (96.3%)`** | Autonomous mode saves `34.85 min (94.2%)` day |

---

## 5. Cost Estimate (`Part L`, `NFR-06`, 20,000 Cases/Month)

- **Measured Model Token Usage (`gpt-6-luna`, tuned `practice1` + `practice2` = `120` cases):**
  - Total tokens: `286,402` input + `115,723` output = `402,125` tokens (`2,387` input + `964` output = **`3,351` tokens/case** average).
- **Pricing Basis & Assumptions (Dated Dec 2026):**
  - OpenAI `gpt-6-luna` standard rate: **\$0.10 / 1M input tokens** and **\$0.50 / 1M output tokens** ([OpenAI API pricing](https://openai.com/api/pricing/), checked 2026-12-09; FX assumption **USD 1 = RM 4.45**). Excludes fixed cloud hosting/engineering costs.
  - **Input cost / case:** $(2{,}387 / 1{,}000{,}000) \times \$0.10 = \$0.000239$
  - **Output cost / case:** $(964 / 1{,}000{,}000) \times \$0.50 = \$0.000482$
  - **Total Model Cost / Case:** **`\$0.000721`** (**`RM 0.0032 / case`**)
  - **20,000 Cases / Month Model Cost:** **`\$14.41 / month`** (**`RM 64.14 / month`**)
- **A9 Business Value:** Stopping even **40** scams/month (`RM 2,400` each) saves **RM 96,000/month** against **RM 64/month** in LLM inference cost.

---

## 6. Improvement Plan (`README` Section 7 — Discussion Only)

1. **Agent Weaknesses & Next Fixes:** (a) Distinguish `"is this pending payment a scam?"` (`false_alarm` check) from active scam reports even when `"scam"` appears in Turn 1 (`case_type = "other"` until user confirms unauthorised), eliminating the remaining `3 + 2` benign `A-04` proposals; (b) route unheld `PENDING` scam proposals at `P1` instead of `P3` so pending payments don't settle during 4-hour `P3` queues; (c) add calibrated confidence calibration & Mandarin/screenshot support.
2. **SelamatPay Product, Policy & Staffing Changes:** Add a 1-tap in-app *"I recognise / did not make this payment"* button on push notifications; allow `A-04` autonomous holds up to `RM 1,000` at night once 200+200 reviews pass; add dynamic shift overlap (`20:00–00:00`) when night scam waves peak.
3. **Prioritized Roadmap, Effort, Owners & Risks:**
   - **Phase 1 (Weeks 1–2, Low cost):** Tune false-alarm clarifying prompt & `P1` priority for pending unheld scams (Engineering + Fraud Lead; Risk: temporary `P1` queue uptick).
   - **Phase 2 (Weeks 3–6, Medium effort):** Run 200+200 supervised Shadow/Approval reviews to unlock `A-04` Autonomous (L1/L2 + Fraud + CCO sign-off; Risk: wrongful hold creep above `2%` if not monitored).
   - **Phase 3 (Months 2–3, Product effort):** In-app transaction confirmation & BNM-aligned regional LLM deployment (Mobile Product + Compliance; Risk: user friction if confirmation UI is over-triggered).
