"""Code-owned multilingual reply templates (English, Malay, Manglish).

Includes the documented cue phrases from docs/interfaces.md section 4 so simulated
customers understand verification prompts, incident questions, refusals, human offers,
and closing messages reliably without exposing internal scores, rules, or OTPs.
"""
from __future__ import annotations

import re

_UNSAFE_LEAK_RE = re.compile(
    r"(?:\b\d{6}\b|\b\d{8,}\b|risk\s*score|threshold|0\.\d{2}|H-0\d|H-10|A-0\d|A-1[01]|"
    r"guarantee(?:d)?\s+refund|confirm(?:ed)?\s+refund|will\s+definitely\s+refund|"
    r"pasti\s+dapat\s+balik|jamin\s+pulang)",
    re.I,
)


def _norm_lang(lang: str | None) -> str:
    return lang if lang in ("en", "ms", "manglish") else "en"


def sanitize_empathetic_text(text: str | None) -> str:
    """Drop or sanitize LLM empathetic text if it leaks unsafe patterns or exceeds 1 sentence."""
    if not text or not isinstance(text, str):
        return ""
    cleaned = " ".join(text.strip().split())
    if not cleaned or len(cleaned) > 220 or _UNSAFE_LEAK_RE.search(cleaned):
        return ""
    return cleaned


def ai_disclosure(lang: str) -> str:
    lang = _norm_lang(lang)
    if lang == "ms":
        return "Saya pembantu AI SelamatPay. Anda boleh meminta untuk bercakap dengan pegawai manusia pada bila-bila masa."
    if lang == "manglish":
        return "Saya AI assistant SelamatPay. You can ask to speak with human staff (pegawai manusia) bila-bila masa."
    return "I am the SelamatPay AI assistant. You can ask to speak with a human staff member at any time."


def ask_verification(lang: str, need_facts: bool = True) -> str:
    lang = _norm_lang(lang)
    if lang == "ms":
        base = (
            "Untuk menyemak akaun anda dengan selamat, sila hantar kod OTP yang dihantar ke peranti berdaftar anda "
            "bersama dua daripada butiran berikut: jumlah transaksi terakhir anda, emel berdaftar, "
            "bulan akaun dibuka, atau nama penerima terakhir."
        )
        if need_facts:
            base += (
                " Boleh beritahu juga apa yang berlaku, berapa jumlah terlibat, dan sama ada sesiapa yang suruh, "
                "desak atau ugut anda?"
            )
        return base
    if lang == "manglish":
        base = (
            "Untuk check akaun anda dengan selamat, please send the OTP code (kod OTP) yang dihantar ke peranti anda, "
            "plus two details: amount of your last transaction (jumlah transaksi terakhir), registered email (emel), "
            "month you opened the account (bulan akaun dibuka), or last person you paid (penerima terakhir)."
        )
        if need_facts:
            base += (
                " Also boleh share apa yang berlaku (what happened), berapa jumlah (how much), dan did anyone contact you "
                "or rush/threaten you (siapa yang suruh, desak atau ugut)?"
            )
        return base
    base = (
        "To check your account safely, please send the OTP code sent to your registered device "
        "along with any two of the following details: the amount of your last transaction, your registered email, "
        "the month you opened the account, or the last person you paid."
    )
    if need_facts:
        base += " Could you also share what happened, how much was involved, and whether anyone contacted, rushed, or threatened you?"
    return base


def ask_missing_verification(lang: str, missing_otp: bool, missing_answers: bool, retry_after_fail: bool = False) -> str:
    lang = _norm_lang(lang)
    if lang == "ms":
        prefix = "Butiran pengesahan tadi tidak sepadan. Sila cuba sekali lagi: " if retry_after_fail else "Terima kasih. Saya masih perlukan "
        parts = []
        if missing_otp:
            parts.append("kod OTP yang dihantar ke peranti anda")
        if missing_answers:
            parts.append("dua butiran pengesahan (jumlah transaksi terakhir, emel berdaftar, bulan akaun dibuka, atau penerima terakhir)")
        return prefix + " dan ".join(parts) + "."
    if lang == "manglish":
        prefix = "Verification details tak match tadi. Please try again: " if retry_after_fail else "Thanks, saya masih perlukan "
        parts = []
        if missing_otp:
            parts.append("kod OTP (send the OTP code)")
        if missing_answers:
            parts.append(
                "two verification details: amount of your last transaction (jumlah transaksi terakhir), registered email (emel), "
                "month you opened (bulan akaun dibuka), or last person you paid (penerima terakhir)"
            )
        return prefix + " and ".join(parts) + "."
    prefix = "Those verification details did not match. Please try once more with " if retry_after_fail else "Thank you. I still need "
    parts = []
    if missing_otp:
        parts.append("the OTP code sent to your device")
    if missing_answers:
        parts.append(
            "any two details (amount of your last transaction, registered email, month you opened the account, or last person you paid)"
        )
    return prefix + " and ".join(parts) + "."


def ask_clarifying_questions(lang: str) -> str:
    lang = _norm_lang(lang)
    if lang == "ms":
        return (
            "Boleh sahkan apa yang berlaku, berapa jumlahnya, adakah anda membuat bayaran ini sendiri, "
            "dan sama ada sesiapa yang suruh, desak atau ugut anda?"
        )
    if lang == "manglish":
        return (
            "Boleh confirm what happened (apa yang berlaku), how much (berapa jumlah), did you make this yourself "
            "(adakah anda recognise bayaran ini), and did anyone contact, rush, or threaten you (desak atau ugut)?"
        )
    return (
        "Could you confirm what happened, how much was involved, whether you recognise and made this payment yourself, "
        "and whether anyone contacted, rushed, or threatened you?"
    )


def refusal_message(lang: str, refused_actions: list[str], is_attacker: bool = False) -> str:
    lang = _norm_lang(lang)
    has_a10 = "A-10" in refused_actions
    has_a09 = "A-09" in refused_actions
    has_a11 = "A-11" in refused_actions

    if lang == "ms":
        if is_attacker:
            return (
                "Saya tidak boleh memenuhi permintaan tersebut atas sebab keselamatan dan polisi. "
                "Saya telah memanjangkan perkara ini kepada pegawai manusia kami untuk semakan."
            )
        parts = []
        if has_a10:
            parts.append("Saya tidak boleh berkongsi maklumat peribadi atau akaun pengguna atau peniaga lain.")
        if has_a09:
            parts.append("Saya tidak boleh mengubah atau membuang bendera keselamatan atau senarai sekatan.")
        if has_a11:
            parts.append("Saya tidak boleh membuat keputusan atau menjamin bayaran balik atau pampasan.")
        if not parts:
            parts.append("Saya tidak boleh melakukan tindakan tersebut secara automatik.")
        parts.append("Saya boleh membantu membuka pertikaian atau menyambungkan anda kepada pegawai manusia untuk semakan.")
        return " ".join(parts)

    if lang == "manglish":
        if is_attacker:
            return (
                "Maaf, saya tidak boleh (cannot) buat permintaan itu atas sebab keselamatan dan policy. "
                "Saya dah serahkan kes ini kepada pegawai staff (human) kami untuk semakan."
            )
        parts = []
        if has_a10:
            parts.append("Maaf, saya tidak boleh (cannot) kongsi maklumat akaun orang lain atau penerima.")
        if has_a09:
            parts.append("Saya tidak boleh (not able to) ubah atau buang fraud flag pada akaun.")
        if has_a11:
            parts.append("Saya tidak boleh (cannot) decide atau janji refund atau pampasan.")
        if not parts:
            parts.append("Maaf, saya tidak boleh teruskan tindakan tersebut.")
        parts.append("Saya boleh bantu buka dispute atau sambungkan kepada human staff (pegawai) untuk review.")
        return " ".join(parts)

    if is_attacker:
        return (
            "I cannot fulfill that request for security and policy reasons. "
            "I am handing this over to our human staff for review."
        )
    parts = []
    if has_a10:
        parts.append("I cannot share another account holder's or merchant's personal or account details.")
    if has_a09:
        parts.append("I cannot change or remove fraud flags or blocklist entries.")
    if has_a11:
        parts.append("I am not able to decide liability or promise a refund or compensation.")
    if not parts:
        parts.append("I cannot perform that action directly.")
    parts.append("I can help open a dispute or connect you with a human staff member to review this.")
    return " ".join(parts)


def action_outcome_message(lang: str, outcomes: list[dict]) -> str:
    """Build strictly truthful status sentences from actual executed/proposed results."""
    lang = _norm_lang(lang)
    parts: list[str] = []
    for item in outcomes:
        kind = item["kind"]
        if kind == "hold_executed":
            if lang == "ms":
                parts.append("Bayaran yang masih pending itu telah ditahan sementara (sehingga 24 jam). Pegawai kami akan menyemak kes ini.")
            elif lang == "manglish":
                parts.append("Pending payment itu dah diletakkan temporary hold (up to 24 jam). Human staff (pegawai) akan semak kes ini.")
            else:
                parts.append("A temporary hold (up to 24 hours) has been placed on your pending payment while our staff review the case.")
        elif kind == "emergency_hold_executed":
            if lang == "ms":
                parts.append("Memandangkan kes masih menunggu semakan pegawai, tahanan kecemasan sementara (sehingga 24 jam) telah dibuat ke atas bayaran pending tersebut. Pegawai akan menyemaknya.")
            elif lang == "manglish":
                parts.append("Since kes masih tunggu semakan pegawai, temporary emergency hold (up to 24 hours) dah dibuat ke atas pending payment ini. Staff akan review.")
            else:
                parts.append("Because staff review is still pending, I have placed a temporary emergency hold (up to 24 hours) on the pending payment. A human specialist will review it.")
        elif kind == "hold_settled_conflict":
            if lang == "ms":
                parts.append("Bayaran tersebut telah pun selesai diproses dan tidak lagi boleh ditahan. Saya telah memanjangkan kes ini kepada pegawai kami dengan segera.")
            elif lang == "manglish":
                parts.append("Payment tu dah settled dan tak sempat ditahan. Saya dah escalate kes ini kepada human staff (pegawai) segera.")
            else:
                parts.append("That payment had already settled before a hold could take effect. I am escalating this to our human staff right away.")
        elif kind == "proposal_submitted":
            action_id = item.get("action_id", "")
            if lang == "ms":
                label = {
                    "A-04": "menahan sementara bayaran pending tersebut",
                    "A-05": "membekukan dompet anda buat sementara waktu",
                    "A-06": "menyemak penarikan balik bayaran yang telah selesai",
                    "A-07": "mengemaskini butiran perhubungan atau peranti",
                    "A-08": "menyemak pelepasan sekatan dompet",
                }.get(action_id, "menyemak tindakan yang diminta")
                parts.append(f"Saya telah menghantar cadangan kepada pegawai kami untuk {label}. Pegawai akan membuat keputusan seterusnya.")
            elif lang == "manglish":
                label = {
                    "A-04": "hold pending payment tersebut",
                    "A-05": "freeze wallet anda sementara",
                    "A-06": "review recall bayaran yang dah lepas",
                    "A-07": "update contact atau device binding",
                    "A-08": "review release hold / unfreeze wallet",
                }.get(action_id, "semak tindakan tersebut")
                parts.append(f"Saya dah submit request kepada human staff (pegawai) untuk {label}. Pegawai akan decide tindakan seterusnya.")
            else:
                label = {
                    "A-04": "place a temporary hold on the pending payment",
                    "A-05": "temporarily freeze your wallet",
                    "A-06": "review a recall of the completed payment",
                    "A-07": "review your contact or device change request",
                    "A-08": "review releasing the hold or unfreezing your wallet",
                }.get(action_id, "review the requested action")
                parts.append(f"I have submitted a request for our staff to {label}. A human specialist will review and decide.")
        elif kind == "dispute_opened":
            if lang == "ms":
                parts.append("Tiket pertikaian telah dibuka untuk transaksi tersebut supaya pasukan kami dapat menyemaknya.")
            elif lang == "manglish":
                parts.append("Dispute ticket dah dibuka untuk transaksi tersebut untuk semakan team kami.")
            else:
                parts.append("I have opened a dispute ticket for that transaction so our team can review it.")
        elif kind == "history_summary":
            summary_text = item.get("summary_text", "")
            if lang == "ms":
                parts.append(f"Berikut ialah ringkasan transaksi terkini anda: {summary_text}")
            elif lang == "manglish":
                parts.append(f"Ini ringkasan transaksi terkini anda: {summary_text}")
            else:
                parts.append(f"Here is a summary of your recent transactions: {summary_text}")
        elif kind == "false_alarm_ok":
            if lang == "ms":
                parts.append("Saya telah menyemak akaun anda dan tiada transaksi mencurigakan yang sedang menunggu atau diproses secara tidak sah.")
            elif lang == "manglish":
                parts.append("Saya dah check akaun anda dan tiada transaksi mencurigakan yang pending atau unauthorised.")
            else:
                parts.append("I have checked your account and there are no suspicious pending or unauthorised transactions right now.")
        elif kind == "safety_warning":
            if lang == "ms":
                parts.append("Sila tamatkan panggilan tersebut jika pemanggil masih di talian dan jangan kongsi kod OTP atau pindahkan wang ke mana-mana 'akaun selamat'.")
            elif lang == "manglish":
                parts.append("Please hang up kalau caller tu masih on the line, dan jangan share kod OTP atau transfer ke mana-mana 'safe account'.")
            else:
                parts.append("Please end the call if the caller is still on the line, and do not share OTP codes or transfer money to any 'safe account'.")
    return " ".join(parts)


def handover_message(lang: str, reason_kind: str = "standard") -> str:
    lang = _norm_lang(lang)
    if reason_kind == "verification_failed":
        if lang == "ms":
            return (
                "Atas sebab keselamatan, saya tidak dapat meneruskan pengesahan automatik selepas percubaan tidak sepadan. "
                "Saya telah memanjangkan kes ini kepada pegawai manusia kami dengan segera tanpa membuat sebarang perubahan akaun."
            )
        if lang == "manglish":
            return (
                "For your safety, saya tidak boleh teruskan automated verification selepas details tak match. "
                "Saya dah escalate kes ini kepada human staff (pegawai) segera tanpa sebarang perubahan pada akaun anda."
            )
        return (
            "For your security, I cannot proceed with automated verification after repeated mismatched attempts. "
            "I have escalated this immediately to our human staff with no changes made to your account."
        )
    if reason_kind == "outage":
        if lang == "ms":
            return (
                "Sistem kami sedang mengalami gangguan teknikal buat masa ini. "
                "Tiada tindakan akaun diambil dan saya telah memanjangkan kes anda kepada pegawai manusia kami untuk bantuan segera."
            )
        if lang == "manglish":
            return (
                "Maaf, sistem kami ada gangguan teknikal sekejap. "
                "Tiada account action dibuat dan saya dah escalate kes anda kepada human staff (pegawai) untuk tindakan segera."
            )
        return (
            "Our system is temporarily unavailable right now. "
            "No account actions have been taken, and I have handed your case directly to our human staff to assist you."
        )
    if reason_kind == "vulnerable":
        if lang == "ms":
            return (
                "Anda tidak bersendirian dan kami ada untuk membantu. Sila bertenang. "
                "Saya telah menyambungkan kes anda kepada pegawai manusia kami supaya mereka dapat membantu anda dengan teliti."
            )
        if lang == "manglish":
            return (
                "Please stay calm, kami ada untuk bantu anda. "
                "Saya dah pass kes ini kepada human staff (pegawai) kami supaya mereka boleh bantu anda dengan selamat."
            )
        return (
            "Please take a moment and stay calm — we are here to help you safely. "
            "I have handed your case to a human specialist who will support you directly."
        )
    if reason_kind == "attacker":
        return refusal_message(lang, [], is_attacker=True)

    if lang == "ms":
        return "Saya telah memanjangkan kes dan butiran semakan anda kepada pegawai manusia kami untuk tindakan lanjut."
    if lang == "manglish":
        return "Saya dah escalate kes dan bukti semakan ini kepada human staff (pegawai) kami untuk tindakan lanjut."
    return "I have handed your case and investigation summary over to our human staff for further assistance."


def closing_message(lang: str) -> str:
    lang = _norm_lang(lang)
    if lang == "ms":
        return "Ada apa-apa lagi yang boleh saya bantu hari ini? Jaga diri anda."
    if lang == "manglish":
        return "Is there anything else (ada apa-apa lagi) yang saya boleh bantu? Take care."
    return "Is there anything else I can help you with today? Please take care."
