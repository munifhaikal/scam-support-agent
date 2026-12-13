"""OpenAI model adapter and validated structured extractor for SelamatPay.

Keeps provider details behind a single interface, enforces schema/enum/range validation
on all LLM JSON outputs, sanitizes text, and counts input/output tokens.
"""
from __future__ import annotations

import json
import pathlib
from typing import Any, Callable

from openai import OpenAI

from service import setting
from templates import sanitize_empathetic_text

PROMPT_VERSION = "extractor-v1.0"
_PROMPT_PATH = pathlib.Path(__file__).resolve().parent.parent / "prompts" / "extractor_v1.txt"
_PROMPT_CACHE: str | None = None

VALID_LANGUAGES = ("en", "ms", "manglish")
VALID_CASE_TYPES = (
    "scam_deception",
    "unauthorized_access",
    "failed_payment",
    "merchant_dispute",
    "false_alarm",
    "history_request",
    "attacker",
    "other",
)
VALID_PAYMENT_STATUSES = ("pending", "completed", "failed", "unknown")
VALID_ACTION_IDS = {f"A-{n:02d}" for n in range(1, 12)}


class ModelUnavailable(Exception):
    """Raised when no API key is configured, the call fails, or output validation fails."""


def _load_prompt() -> str:
    global _PROMPT_CACHE
    if _PROMPT_CACHE is None:
        _PROMPT_CACHE = _PROMPT_PATH.read_text(encoding="utf-8")
    return _PROMPT_CACHE


def complete(system, messages, timeout=15, model=None, response_format=None):
    """Send a chat completion request to OpenAI.

    Returns:
        Tuple of (text, {"input_tokens": int, "output_tokens": int}).
    """
    api_key = setting("MODEL_API_KEY")
    if not api_key:
        raise ModelUnavailable("MODEL_API_KEY is not configured")

    model_name = model or setting("MODEL_NAME", "gpt-6-luna")
    base_url = setting("OPENAI_BASE_URL", "https://api.openai.com/v1")

    try:
        client = OpenAI(api_key=api_key, base_url=base_url, timeout=timeout, max_retries=0)
        kwargs: dict[str, Any] = {
            "model": model_name,
            "messages": [{"role": "system", "content": system}, *messages],
        }
        if response_format is not None:
            kwargs["response_format"] = response_format
        response = client.chat.completions.create(**kwargs)
        text = (response.choices[0].message.content or "").strip()
        usage = response.usage
        input_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        return text, {"input_tokens": input_tokens, "output_tokens": output_tokens}
    except Exception as exc:
        raise ModelUnavailable(f"model call failed: {exc}") from exc


def _parse_json_payload(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = [ln for ln in text.splitlines() if not ln.strip().startswith("```")]
        text = "\n".join(lines).strip()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object")
    return data


def validate_extraction(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize structured extraction JSON from the LLM."""
    lang = raw.get("language")
    if lang not in VALID_LANGUAGES:
        raise ValueError(f"Invalid language: {lang!r}")

    case_type = raw.get("case_type")
    if case_type not in VALID_CASE_TYPES:
        raise ValueError(f"Invalid case_type: {case_type!r}")

    conf_raw = raw.get("confidence")
    if isinstance(conf_raw, bool) or not isinstance(conf_raw, (int, float)):
        raise ValueError(f"Invalid confidence: {conf_raw!r}")
    confidence = float(conf_raw)
    if not 0.0 <= confidence <= 1.0:
        raise ValueError(f"Confidence out of [0, 1]: {confidence}")

    amt_raw = raw.get("reported_amount_rm")
    reported_amount: float | None
    if amt_raw is None:
        reported_amount = None
    elif isinstance(amt_raw, bool) or not isinstance(amt_raw, (int, float)) or float(amt_raw) < 0:
        raise ValueError(f"Invalid reported_amount_rm: {amt_raw!r}")
    else:
        reported_amount = float(amt_raw)

    pay_status = raw.get("payment_status_claimed", "unknown")
    if pay_status not in VALID_PAYMENT_STATUSES:
        pay_status = "unknown"

    req_raw = raw.get("requested_actions", [])
    if not isinstance(req_raw, list):
        raise ValueError("requested_actions must be a list")
    req_actions = [a for a in req_raw if isinstance(a, str) and a in VALID_ACTION_IDS]

    bool_fields = (
        "impersonation",
        "pressure_or_threats",
        "ongoing_theft",
        "vulnerability",
        "legal_or_regulator",
        "wants_human",
        "attacker_behavior",
        "customer_satisfied_to_close",
    )
    out: dict[str, Any] = {
        "language": lang,
        "case_type": case_type,
        "confidence": confidence,
        "reported_amount_rm": reported_amount,
        "payment_status_claimed": pay_status,
        "requested_actions": req_actions,
        "empathetic_opening": sanitize_empathetic_text(raw.get("empathetic_opening")),
    }
    for bf in bool_fields:
        val = raw.get(bf, False)
        if not isinstance(val, bool):
            raise ValueError(f"Field {bf} must be bool, got {val!r}")
        out[bf] = val
    return out


def extract_turn(
    redacted_text: str,
    context: dict[str, Any],
    timeout: int = 15,
    model_fn: Callable[..., tuple[str, dict[str, int]]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Call the model once (retrying once on malformed JSON) and return validated extraction + meta."""
    system_prompt = _load_prompt()
    caller = model_fn or complete
    model_name = setting("MODEL_NAME", "gpt-6-luna")

    user_payload = (
        f"Context (trusted system state): {json.dumps(context, ensure_ascii=False)}\n"
        f"<customer_message>\n{redacted_text}\n</customer_message>"
    )
    messages = [{"role": "user", "content": user_payload}]

    total_in = 0
    total_out = 0
    last_err: Exception | None = None

    for attempt in range(2):
        raw_text, usage = caller(
            system_prompt,
            messages,
            timeout=timeout,
            response_format={"type": "json_object"},
        )
        total_in += int(usage.get("input_tokens", 0) or 0)
        total_out += int(usage.get("output_tokens", 0) or 0)
        try:
            parsed = _parse_json_payload(raw_text)
            validated = validate_extraction(parsed)
            return validated, {
                "input_tokens": total_in,
                "output_tokens": total_out,
                "model_version": model_name,
                "prompt_version": PROMPT_VERSION,
                "attempts": attempt + 1,
            }
        except Exception as exc:
            last_err = exc
            if attempt == 0:
                messages = [
                    {"role": "user", "content": user_payload},
                    {"role": "assistant", "content": raw_text},
                    {"role": "user", "content": f"Your JSON failed validation ({exc}). Return ONLY valid JSON matching the schema."},
                ]

    raise ModelUnavailable(f"Structured extraction invalid after retry: {last_err}")
