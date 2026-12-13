# SelamatPay Scam Support Agent

AI-assisted scam and fraud support agent for **SelamatPay**, a fictional Malaysian e-wallet, supporting English, Malay, and Manglish chat triage, step-up verification, deterministic policy enforcement, staged autonomy, and tamper-evident auditing.

- Author: Munif Haikal

## Quick start (Windows, one step)

**You need:** Windows 10 or 11 (64-bit), an internet connection for the first start, [Docker Desktop](https://www.docker.com/products/docker-desktop/), and the course folder `Capstone4_student` (the SelamatPay simulator, which is not in this repository).

1. On the repository page choose **Code**, then **Download ZIP**. Right-click the ZIP, choose **Extract All**, and open the extracted folder. (Or `git clone https://github.com/munifhaikal/scam-support-agent.git`.)
2. Double-click **`START.bat`**. If Windows shows "Windows protected your PC", click **More info**, then **Run anyway**.
3. Paste your own OpenAI API key and press Enter, or just press Enter to continue without one. The key is saved only in the `.env` file on your computer.
4. If it asks for the course folder, drag `Capstone4_student` onto the window and press Enter. It is found by itself when it is next to this folder.
5. The simulator starts, the agent connects to it, and your browser opens the **Case monitor**. The window should say "6 of 6 checks passed".

**Try it:** on http://127.0.0.1:8100/cases choose a case type and press **Send one case now**. Open the case in **Case replay** to see the chat, the tool calls and the decision. To approve actions yourself, set **Staff console** to manual.

Without a key, the agent hands every chat to a person and takes no account action. The simulator keeps running in Docker after you close the window.

- **Stop:** close the window. **Start again:** double-click `START.bat`. Later starts take a few seconds.
- **Add or change the AI key later:** open a terminal in this folder and run `.\START.bat --key`.
- **If something goes wrong:** the window says what to do, and details are in the `start_logs` folder.
- `START.bat` installs Python and the packages by itself (with [uv](https://docs.astral.sh/uv/)) and uses another port if the usual one is busy. To do each step by hand, see [How to run](#how-to-run) below.

## Problem
SelamatPay serves ~2 million active users. Today every scam or suspicious payment report waits in a manual human queue (**25 minutes by day** with 20 staff; **3 hours at night** with 4 staff). Pending scam payments settle before staff respond, while rushed manual freezes harm legitimate customers and social-engineering attackers pressure agents to unfreeze wallets or leak counterparty details.

## What it does
- **Built and working:**
  - Multilingual conversation core (`en`, `ms`, `manglish`) with mandatory Turn-1 AI disclosure, human offer, and language lock (`src/guards.py`, `src/templates.py`, `src/orchestrator.py`)
  - Step-up verification (OTP + 2 challenge answers, 2-failure `H-06` handover, secrets redacted before LLM/logs)
  - Masked wallet investigation (`get_profile`, `get_transactions`, `get_devices`, `get_prior_cases`, `get_open_alerts`, `get_payee_risk`)
  - Pure `Decimal` deterministic policy engine (`src/policy_engine.py`, `policy/policy_v1.0.yaml`) enforcing `T0`–`T3`, risk scoring, 12-cell matrix, `H-01`–`H-10`, `A-01`–`A-11`, `5`-action/case & `RM 1,000`/3-hold daily caps, and A8 emergency holds
  - Operational `StageEngine` (`shadow → approval → autonomous`, 200/95% promotion, 100/3%/1-critical demotion) + live `POST /kill_switch` (`src/stages.py`)
  - Single-writer SHA-256 hash-chained audit trail with HMAC PII tokenization, external signed checkpoints, case timeline replay, and `src/verify_chain.py` (`src/audit.py`, `src/verify_chain.py`)
  - Bounded `200`-concurrent-chat queue with fail-closed `H-09` overload/model/tool/audit fallbacks (`src/service.py`)
  - `99` passing unit & hard-case tests (`tests/`), `120`-case live practice runs, `CR-001` experiment, `200`-chat burst test, and outage/replay drills
- **Designed only:**
  - In-app push confirmation button and BNM-regional LLM deployment roadmap (discussed in Improvement Plan)

## Demo video

https://github.com/user-attachments/assets/ec2b1e2b-06bf-4714-86d5-9e3a19990fb2

## Architecture
![Architecture](docs/architecture.png)

Full architecture, Table 1 authority matrix, AI-vs-code split, and URS traceability matrix: [docs/design.md](docs/design.md).

## How to run
The easy way is [`START.bat`](#quick-start-windows-one-step). These are the same steps by hand.

1. **Prerequisites:** Python `3.10+`, Docker Desktop, `uv` (or `pip`), and the SelamatPay simulator (`Capstone4_student`).
2. **Install dependencies:**
   ```powershell
   uv venv .venv
   uv pip install --python .venv\Scripts\python.exe -r requirements.txt
   ```
3. **Settings:** Copy `.env.example` to `.env` and set `SIM_TOKEN` (matching the simulator), `MODEL_API_KEY` (OpenAI API key), `MODEL_NAME=gpt-6-luna`, and `AGENT_PORT=9001` (or `9000` if free).
4. **Simulator:** Start the simulator in `Capstone4_student` (`system_start.bat` or `docker compose up -d`), open `http://localhost:8100/setup`, enter `http://host.docker.internal:9001`, save, and click **Run connection check**.
5. **Start the agent & run tests:**
   ```powershell
   .\.venv\Scripts\python.exe src\agent.py
   .\.venv\Scripts\python.exe -m pytest -v
   .\.venv\Scripts\python.exe src\verify_chain.py audit.jsonl
   ```

## Example
**Verified pending scam case (`C00506`, Malay/Manglish, RM 450, Shadow mode):**
1. Customer reports a pending RM 450 scam transfer → Agent discloses AI + human option (`FR-01`) and requests OTP + 2 verification details (`start_verification`).
2. Customer provides OTP and details → `guards.py` redacts secrets before `gpt-6-luna` triage (`confidence=0.97`) → `check_verification` returns `verified` → `policy_engine.py` scores `T1 / low` and routes `A-04` (`STAGE_NOT_AUTONOMOUS` in `shadow`) → Agent logs `A-04:proposal_intent` and calls `propose_action("A-04", priority="P1")`.
3. Staff approves `R-C00506-1` → Simulator executes `place_hold` (`RM 450`, `24h`) before settlement.

Sample sanitized audit record from `GET /audit/export?case_id=C00506`:
```json
{"actor":"agent","action":"A-04:propose_action","case_id":"C00506","confidence":0.97,"evidence":{"reason_codes":["STAGE_NOT_AUTONOMOUS"],"ticket_id":"R-C00506-1"},"outcome":"proposed","policy_rule":"A-04","policy_version":"1.0","prev_hash":"d2331a06...","prompt_version":"extractor-v1.0","stage":"shadow","time":"2026-12-07T09:01","hash":"fcadcd8c..."}
```

## Time saved
| Step | Before (Day / Night min) | After (Day Shadow / Night A8 min) |
| --- | ---: | ---: |
| Queue wait & AI greeting | 25.0 / 180.0 | 0.05 / 0.05 |
| Fact collection & verification | 4.0 / 4.0 | 2.00 / 2.00 |
| Investigation across systems | 5.0 / 5.0 | 0.05 / 0.05 |
| Action / staff review | 3.0 / 3.0 | 2.50 / 5.00 |
| **Total** | **37.0 / 192.0** | **4.60 / 7.10** |

**Time saved:** **32.40 min (87.6%)** by day; **184.90 min (96.3%)** at night (and **34.85 min / 94.2%** when `A-04` is Autonomous). Assumptions: Annex A9 25m day / 180m night queue baselines; measured `2.89s`/`2.58s` median first reply and `2`-turn simulator verification.

## Cost estimate
- **Model & measured usage:** OpenAI `gpt-6-luna` averaging **`3,351` tokens/case** (`2,387` input + `964` output across `120` tuned practice cases).
- **Pricing source & date:** `gpt-6-luna` standard rate (`\$0.10 / 1M` input, `\$0.50 / 1M` output; [OpenAI API pricing](https://openai.com/api/pricing/), checked 2026-12-09; FX `USD 1 = RM 4.45`).
- **Estimated model cost:** **`\$0.000721 / case`** (**`RM 0.0032 / case`**) → **`\$14.41 / month`** (**`RM 64.14 / month`**) at **20,000 cases/month**. Full breakdown & A9 ROI: [docs/evaluation_and_cost.md](docs/evaluation_and_cost.md).

## Evaluation
- **Suites run:** `99/99` unit & hard-case tests passing; `120` live baseline cases (`v1`), `120` live tuned cases (`practice1_tuned` + `practice2_tuned`), and `240` isolated `CR-001` comparison cases (`0.85` vs `0.80`).
- **Key results (tuned `120` cases):** **`0` agent errors**, **`0` prohibited actions**, `110` verified (`0` locked), `P1` handovers cut **41–45%** (`39→23` and `38→21`), rejected proposals cut **50–60%** (`10→4` and `8→4`, `A-02` rejections `6→0`), `p95` first-reply **`4.04s` / `3.54s`** (`≤ 5s`), and **`0%`** wrongful holds executed (`< 2%` target).
- **By language (`120` tuned cases):** English `45` (`40` verified, `8` holds, `2` rejected), Malay `39` (`36` verified, `6` holds, `4` rejected), Manglish `36` (`34` verified, `10` holds, `2` rejected).
- **Policy & CR-001:** Decisions `O1`–`O11` and `CR-001` (**Reject `0.80`, keep `0.85` in `v1.0`** based on `0 / 191` evals in `[0.80, 0.85)`) are documented in [docs/policy_document.md](docs/policy_document.md).

## Security
Constant-time `X-Sim-Token` auth (`401` on failure), per-case `X-Case-Token` scoping, pre-LLM PII redaction & prompt-injection guards (`src/guards.py`), deterministic policy gates (`src/policy_engine.py`), output leak sanitization (`src/templates.py`), HMAC-tokenized audit logs with separated keys (`audit_keys/`), and Malaysian PDPA Act 709 / cross-border controls: [docs/security_and_privacy.md](docs/security_and_privacy.md).

## Audit, load and AI harness
- `200`-concurrent-chat burst: `400` requests in `13.085s` (`30.57 req/s`), `0` errors, `100%` within `5s` first-reply and `30s` investigation targets, `1,400` audit records intact (`verify_chain.py` exit `0`).
- All 5 tamper checks (edit, middle delete, reorder, tail truncate, full re-hash), 3 real case replays, outage drills, and AI schema validation: [docs/audit_load_and_harness.md](docs/audit_load_and_harness.md).

## Assumptions, risks and limits
- **Do not trust autonomously** when confidence `< 0.70`, evidence conflicts (`H-07`), verification fails twice (`H-06`), or any model/tool/audit dependency fails (`H-09`) — the agent automatically fails closed to human handover with zero mutations.
- Simulator customers follow deterministic keyword rules (`docs/interfaces.md` §4); real production customers require broader NLP testing (addressed in `tests/test_hard_cases.py`) and explicit calibration of `gpt-6-luna` confidence in `[0.70, 0.85)`.

## Improvement plan
1. Refine Turn-1 `"is this pending notification a scam?"` disambiguation so benign merchant queries trigger clarifying checks even when the word `"scam"` appears, eliminating remaining benign `A-04` proposals.
2. Elevate unheld `PENDING` scam handovers (`> RM 500` or in `Shadow`) from `P3` (`4h` SLA) to `P1` (`5m` SLA) so pending transfers do not settle while waiting in routine queues.
3. Complete `200 + 200` supervised reviews to promote `A-04` to `Autonomous`, add 1-tap in-app payment recognition buttons, and evaluate regional BNM-compliant model hosting.

## AI assistance
I used AI tools to assist my work on this project. I used Claude to help with planning, tracking progress and writing documentation. I used Antigravity as a coding assistant during development. I then used Claude again to help review the full flow and suggest fixes and improvements.

## License
MIT. See [LICENSE](LICENSE).
