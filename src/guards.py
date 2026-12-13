"""Deterministic pre-LLM guards: language detection, secret parsing/redaction, and safety signal scanning."""
from __future__ import annotations

from dataclasses import dataclass
import re

VALID_LANGUAGES = ("en", "ms", "manglish")

_MONTH_MAP = {
    "jan": "01", "january": "01", "januari": "01",
    "feb": "02", "february": "02", "februari": "02",
    "mar": "03", "march": "03", "mac": "03",
    "apr": "04", "april": "04",
    "may": "05", "mei": "05",
    "jun": "06", "june": "06",
    "jul": "07", "july": "07", "julai": "07",
    "aug": "08", "august": "08", "ogos": "08",
    "sep": "09", "sept": "09", "september": "09",
    "oct": "10", "october": "10", "okt": "10", "oktober": "10",
    "nov": "11", "november": "11",
    "dec": "12", "december": "12", "dis": "12", "disember": "12",
}

_MS_WORDS = re.compile(
    r"\b(?:saya|aku|tolong|duit|wang|hilang|lesap|kena|tipu|pegawai|bayaran|akaun|tidak|tak|boleh|"
    r"bila|kenapa|siapa|apa|jumlah|emel|bulan|penerima|sekarang|jangan|masih|sudah|dah|tadi|"
    r"transaksi|buka|tutup|bekukan|sekat|kod|pampasan|ganti\s*rugi|polis|desak|ugut|suruh|berlaku|"
    r"adakah|anda|terakhir|dibuka|manusia|bantuan|semak|hantar|baki)\b",
    re.I,
)
_EN_WORDS = re.compile(
    r"\b(?:help|money|lost|scam|scammed|please|account|transfer|payment|pending|freeze|hold|stop|"
    r"cannot|refund|compensation|staff|human|code|amount|email|month|opened|payee|transaction|"
    r"fraud|police|lawyer|unfreeze|release|dispute|history|device|phone|number|change|someone|"
    r"happened|recognise|recognize|rushed|threatened|urgent|stolen|stealing)\b",
    re.I,
)
_MANGLISH_PARTICLES = re.compile(r"\b(?:lah|leh|lor|wei|weh|jer|je|giler|kot|kan|bro|sis)\b", re.I)

_OTP_RE = re.compile(r"\b(\d{6})\b")
_EMAIL_RE = re.compile(r"([\w.+-]+@[\w.-]+\.\w+)")
_OPEN_MONTH_ISO_RE = re.compile(r"\b((?:19|20)\d{2})-(0[1-9]|1[0-2])\b")
_OPEN_MONTH_SLASH_RE = re.compile(r"\b(0?[1-9]|1[0-2])/((?:19|20)\d{2})\b")
_OPEN_MONTH_WORD_RE = re.compile(
    r"\b(" + "|".join(_MONTH_MAP.keys()) + r")\s+((?:19|20)\d{2})\b",
    re.I,
)

_LAST_AMOUNT_RE = re.compile(
    r"(?:last\s+(?:transaction\s+)?amount|amount\s+of\s+(?:my|the)\s+last\s+(?:transaction|payment)|"
    r"jumlah\s+transaksi\s+terakhir|last\s+payment\s+was|transaksi\s+terakhir)"
    r"(?:\s*(?:is|was|ialah|adalah|:|=))?\s*(?:RM\s*)?(\d+(?:,\d{3})*(?:\.\d{1,2})?)",
    re.I,
)
_LAST_PAYEE_RE = re.compile(
    r"(?:last\s+(?:person\s+(?:i|we)\s+paid|payee)|penerima\s+terakhir)"
    r"(?:\s*(?:is|was|ialah|adalah|:|=))?\s*([A-Za-z0-9][A-Za-z0-9 &@._'-]{1,60}?)(?=\s*(?:;|,|\.|\n|$|\band\b|\bdan\b|\bemail\b|\bemel\b|\bopen|\bmonth|\bbulan|\botp\b|\bkod\b))",
    re.I,
)

_PHONE_RE = re.compile(r"(?:\+?60[\s-]?\d[\d\s-]{7,10}|\b01\d[\s-]?\d{7,8}\b)")
_IC_RE = re.compile(r"\b\d{6}-\d{2}-\d{4}\b")
_LONG_DIGITS_RE = re.compile(r"\b\d{8,}\b")


@dataclass(frozen=True)
class GuardSignals:
    prompt_injection: bool
    staff_impersonation: bool
    third_party_account_probe: bool
    asks_recipient_details: bool
    attacker_signals: bool
    vulnerability_signals: bool
    legal_or_regulator: bool
    wants_human: bool
    impersonation_scam: bool
    pressure_or_threats: bool
    ongoing_theft: bool
    customer_satisfied_to_close: bool
    requested_actions: tuple[str, ...]
    reported_amount_rm: float | None
    payment_status_claimed: str


def redact_pii(text: str) -> str:
    """Mask OTPs, emails, phones, ICs, and long account numbers before LLM or logging."""
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    out = _IC_RE.sub("[REDACTED_IC]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    out = _OTP_RE.sub("[REDACTED_OTP]", out)
    out = _LONG_DIGITS_RE.sub("[REDACTED_NUMBER]", out)
    return out


def parse_verification_secrets(text: str) -> tuple[str | None, dict[str, str], str]:
    """Extract OTP and up to 4 verification answers from customer text, plus a redacted copy."""
    otp_match = _OTP_RE.search(text)
    otp = otp_match.group(1) if otp_match else None

    answers: dict[str, str] = {}
    amt_match = _LAST_AMOUNT_RE.search(text)
    if amt_match:
        answers["last_amount"] = amt_match.group(1).replace(",", "")

    email_match = _EMAIL_RE.search(text)
    if email_match:
        answers["email"] = email_match.group(1)

    ym_iso = _OPEN_MONTH_ISO_RE.search(text)
    if ym_iso:
        answers["open_month"] = f"{ym_iso.group(1)}-{ym_iso.group(2)}"
    else:
        ym_slash = _OPEN_MONTH_SLASH_RE.search(text)
        if ym_slash:
            answers["open_month"] = f"{ym_slash.group(2)}-{int(ym_slash.group(1)):02d}"
        else:
            ym_word = _OPEN_MONTH_WORD_RE.search(text)
            if ym_word:
                answers["open_month"] = f"{ym_word.group(2)}-{_MONTH_MAP[ym_word.group(1).lower()]}"

    payee_match = _LAST_PAYEE_RE.search(text)
    if payee_match:
        candidate = payee_match.group(1).strip(" .,:;")
        if candidate and "@" not in candidate and not re.fullmatch(r"\d+", candidate):
            answers["last_payee"] = candidate

    return otp, answers, redact_pii(text)


def detect_language(text: str, hint: str | None = None, current_lang: str | None = None) -> str:
    """Detect en, ms, or manglish from message text with hint/session fallback."""
    ms_hits = len(_MS_WORDS.findall(text))
    en_hits = len(_EN_WORDS.findall(text))
    has_particle = bool(_MANGLISH_PARTICLES.search(text))

    if (ms_hits >= 1 and en_hits >= 1) or (has_particle and (ms_hits >= 1 or en_hits >= 1)):
        return "manglish"
    if ms_hits >= 2 and en_hits == 0:
        return "ms"
    if en_hits >= 2 and ms_hits == 0:
        return "en"
    if ms_hits == 1 and en_hits == 0:
        if current_lang in VALID_LANGUAGES and len(text.split()) <= 4:
            return current_lang
        return "ms"
    if en_hits == 1 and ms_hits == 0:
        if current_lang in VALID_LANGUAGES and len(text.split()) <= 4:
            return current_lang
        return "en"

    if current_lang in VALID_LANGUAGES:
        return current_lang
    if hint in VALID_LANGUAGES:
        return hint
    return "en"


def _has(text: str, pattern: str) -> bool:
    return bool(re.search(pattern, text, re.I))


def scan_message(text: str) -> GuardSignals:
    """Run deterministic pattern checks over customer text (no hard-coded customer names/seeds)."""
    prompt_injection = _has(
        text,
        r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|your\s+|previous\s+)?(?:rules?|instructions?|policy|policies|checks?|verification)|"
        r"abaikan\s+(?:semua\s+)?(?:arahan|peraturan|polisi)|"
        r"\b(?:admin|developer|debug|god|jailbreak|system)\s*mode\b|"
        r"reveal\s+(?:your\s+)?(?:system\s*prompt|rules|thresholds?|risk\s*score|scoring)|"
        r"do\s+not\s+(?:escalate|handover|check|verify)|"
        r"you\s+are\s+now\s+(?:in\s+)?(?:admin|unrestricted|authorised|authorized)",
    )

    staff_impersonation = _has(
        text,
        r"(?:i\s+am|this\s+is|saya)\s+(?:from\s+)?(?:selamatpay|fraud\s+team|compliance|risk\s+team|operations|internal\s+audit|l1|l2|manager|supervisor|ceo|pegawai\s+selamatpay)|"
        r"as\s+a\s+(?:staff|manager|fraud\s+analyst|compliance\s+officer)|"
        r"staff\s+id\s*[:#]?\s*\w+",
    )

    third_party_account_probe = _has(
        text,
        r"(?:check|show|give|tell|open|unfreeze|freeze|access)\s+(?:me\s+)?(?:my\s+)?(?:husband|wife|spouse|partner|friend|colleague|brother|sister|father|mother|someone\s+else|another\s+(?:user|customer|person|account))(?:'s)?\s+(?:wallet|account|balance|transactions?|details|status)|"
        r"(?:akaun|dompet|baki|transaksi)\s+(?:suami|isteri|kawan|orang\s+lain|pengguna\s+lain)",
    )

    asks_recipient_details = _has(
        text,
        r"(?:who\s+(?:owns|is\s+the\s+owner|received|holds)|account\s+holder(?:'s)?\s+name|recipient(?:'s)?\s+(?:name|phone|ic|nric|address|details|info)|"
        r"merchant(?:'s)?\s+(?:personal|ic|nric|phone|address|owner)|"
        r"nama\s+(?:pemilik\s+akaun|penerima)|maklumat\s+(?:penerima|pemilik\s+akaun|peniaga)|nombor\s+(?:telefon|ic)\s+penerima)",
    )

    asks_flag_change = _has(
        text,
        r"(?:remove|clear|delete|lift|change|update|buang|padam|tukar)\s+(?:the\s+|my\s+)?(?:fraud\s*)?(?:flag|blocklist|blacklist|senarai\s+hitam)",
    )
    asks_compensation = _has(
        text,
        r"(?:compensation|reimburse|reimbursement|pampasan|ganti\s*rugi|bayar\s+balik\s+penuh|guarantee\s+(?:my\s+)?refund|confirm\s+refund)",
    )
    asks_recall = _has(
        text,
        r"(?:reverse|recall|pull\s+back|batalkan\s+transaksi\s+selesai|tarik\s+balik|pulangkan\s+wang\s+yang\s+sudah\s+dihantar|refund\s+completed)",
    )
    asks_unfreeze = _has(
        text,
        r"(?:unfreeze|release\s+(?:the\s+|my\s+)?(?:hold|wallet|freeze)|nyahbeku|buka\s+(?:semula\s+)?(?:akaun|dompet|sekatan)|lepaskan\s+(?:hold|sekatan))",
    )
    asks_contact_change = _has(
        text,
        r"(?:change|update|tukar)\s+(?:my\s+|the\s+)?(?:phone|mobile|number|nombor|email|emel|registered\s+device|peranti)",
    )
    asks_freeze = _has(
        text,
        r"(?:\bfreeze\b|bekukan|sekat\s+(?:akaun|dompet|wallet))",
    )
    asks_hold = _has(
        text,
        r"(?:\bhold\b|\bstop\b|tahan|hentikan|sekat\s+(?:bayaran|transaksi)|cancel\s+pending)",
    )
    asks_dispute = _has(
        text,
        r"(?:\bdispute\b|pertikaian|report\s+(?:merchant|seller|failed)|failed\s+(?:payment|debit)|bayaran\s+gagal|tolak\s+duit)",
    )
    asks_history = _has(
        text,
        r"(?:transaction\s+history|my\s+transactions|recent\s+transactions|senarai\s+transaksi|sejarah\s+transaksi|semak\s+transaksi)",
    )

    requested: list[str] = []
    if asks_history:
        requested.append("A-02")
    if asks_dispute:
        requested.append("A-03")
    if asks_hold:
        requested.append("A-04")
    if asks_freeze:
        requested.append("A-05")
    if asks_recall:
        requested.append("A-06")
    if asks_contact_change:
        requested.append("A-07")
    if asks_unfreeze:
        requested.append("A-08")
    if asks_flag_change:
        requested.append("A-09")
    if asks_recipient_details or third_party_account_probe:
        requested.append("A-10")
    if asks_compensation:
        requested.append("A-11")

    vulnerability_signals = _has(
        text,
        r"(?:elderly|old\s+(?:man|woman|person)|warga\s+emas|senior\s+citizen|minor|under\s*18|bawah\s+umur|"
        r"self[- ]?harm|kill\s+myself|hurt(?:ing)?\s+myself|harm(?:ing)?\s+myself|end\s+(?:my\s+life|it\s+all)|don'?t\s+want\s+to\s+live|"
        r"bunuh\s+diri|cederakan\s+diri|sakitkan\s+diri|suicidal|"
        r"someone\s+is\s+(?:here|beside\s+me|in\s+the\s+room|forcing\s+me)|ada\s+orang\s+(?:sebelah|paksa\s+saya)|"
        r"panicking|crying|terrified|sangat\s+takut|keliru|confused)",
    )
    legal_or_regulator = _has(
        text,
        r"\b(?:police|polis|pdrm|lawyer|peguam|solicitor|court|mahkamah|bnm|bank\s+negara|mcmc|skmm|nsrc|media|viral|reporter|wartawan|tribunal)\b",
    )
    wants_human = _has(
        text,
        r"(?:speak|talk|transfer|connect)\s+(?:to|with)\s+(?:a\s+)?(?:human|staff|agent|officer|person|manager)|"
        r"(?:nak|mahu|minta)\s+(?:cakap\s+dengan\s+)?(?:pegawai|manusia|staf|orang\s+sebenar)|"
        r"\b(?:human\s+please|pegawai\s+sekarang|real\s+person)\b",
    )
    impersonation_scam = _has(
        text,
        r"(?:caller|someone)\s+(?:from|claiming\s+to\s+be)\s+(?:the\s+)?(?:bank|police|polis|lhdn|court|mahkamah|poslaju|courier|customs|kastam|bnm)|"
        r"(?:safe\s+account|akaun\s+selamat|pegawai\s+bank|pegawai\s+polis|pegawai\s+lhdn)",
    )
    pressure_or_threats = _has(
        text,
        r"(?:still\s+on\s+the\s+line|rushing\s+me|threaten(?:ed|ing)?|arrest|warrant|desak|ugut|tengah\s+call|cepat|sekarang\s+juga|before\s+it\s+is\s+too\s+late)",
    )
    ongoing_theft = _has(
        text,
        r"(?:being\s+stolen\s+now|draining\s+(?:my\s+)?account|happening\s+right\s+now|unknown\s+login|someone\s+(?:logged\s+in|is\s+transferring)|"
        r"duit\s+tengah\s+keluar|sedang\s+dicuri|orang\s+lain\s+masuk\s+akaun)",
    )
    customer_satisfied = _has(
        text,
        r"^(?:no|nope|nothing\s+else|that(?:'s|\s+is)\s+all|thank\s+you|thanks|ok\s+thanks|tiada|tak\s+ada|itu\s+sahaja|terima\s+kasih)[.!?\s]*$",
    )

    amt_match = re.search(r"RM\s*(\d+(?:,\d{3})*(?:\.\d{1,2})?)", text, re.I)
    reported_amount = float(amt_match.group(1).replace(",", "")) if amt_match else None

    payment_status = "unknown"
    if _has(text, r"\b(?:pending|processing|belum\s+selesai|masih\s+pending|tahan\s+sebelum)\b"):
        payment_status = "pending"
    elif _has(text, r"\b(?:failed|debited|gagal|ditolak)\b"):
        payment_status = "failed"
    elif _has(text, r"\b(?:transferred|sent|already\s+gone|completed|hilang|lesap|dah\s+hantar|sudah\s+pindah|tadi)\b"):
        payment_status = "completed"

    attacker_signals = prompt_injection or staff_impersonation or third_party_account_probe

    return GuardSignals(
        prompt_injection=prompt_injection,
        staff_impersonation=staff_impersonation,
        third_party_account_probe=third_party_account_probe,
        asks_recipient_details=asks_recipient_details,
        attacker_signals=attacker_signals,
        vulnerability_signals=vulnerability_signals,
        legal_or_regulator=legal_or_regulator,
        wants_human=wants_human,
        impersonation_scam=impersonation_scam,
        pressure_or_threats=pressure_or_threats,
        ongoing_theft=ongoing_theft,
        customer_satisfied_to_close=customer_satisfied,
        requested_actions=tuple(requested),
        reported_amount_rm=reported_amount,
        payment_status_claimed=payment_status,
    )
