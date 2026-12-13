"""Generate crisp high-resolution docs/architecture.png with zero overlapping arrows."""
from __future__ import annotations

import math
import pathlib
from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "architecture.png"


def _load_font(size: int, bold: bool = False):
    candidates = [
        r"C:\Windows\Fonts\segoeuib.ttf" if bold else r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arialbd.ttf" if bold else r"C:\Windows\Fonts\arial.ttf",
    ]
    for path in candidates:
        if pathlib.Path(path).is_file():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def _box(draw, xy, title, lines, fill, border, title_color, text_color, title_font, body_font):
    x1, y1, x2, y2 = xy
    draw.rounded_rectangle([x1, y1, x2, y2], radius=14, fill=fill, outline=border, width=3)
    draw.text((x1 + 16, y1 + 14), title, fill=title_color, font=title_font)
    y = y1 + 48
    for line in lines:
        draw.text((x1 + 16, y), line, fill=text_color, font=body_font)
        y += 24


def _polyline_arrow(draw, pts, label, color, font, label_pos=None):
    draw.line(pts, fill=color, width=3)
    x1, y1 = pts[-2]
    x2, y2 = pts[-1]
    ang = math.atan2(y2 - y1, x2 - x1)
    ah = 11
    left = (x2 - ah * math.cos(ang - 0.42), y2 - ah * math.sin(ang - 0.42))
    right = (x2 - ah * math.cos(ang + 0.42), y2 - ah * math.sin(ang + 0.42))
    draw.polygon([(x2, y2), left, right], fill=color)
    if label and label_pos:
        lx, ly = label_pos
        bbox = draw.textbbox((lx, ly), label, font=font)
        draw.rectangle([bbox[0] - 4, bbox[1] - 2, bbox[2] + 4, bbox[3] + 2], fill="#F8FAFC")
        draw.text((lx, ly), label, fill=color, font=font)


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    W, H = 1660, 960
    img = Image.new("RGB", (W, H), "#F8FAFC")
    draw = ImageDraw.Draw(img)

    h1 = _load_font(28, bold=True)
    sub = _load_font(16, bold=False)
    tf = _load_font(19, bold=True)
    bf = _load_font(15, bold=False)
    lf = _load_font(14, bold=True)

    draw.text((40, 24), "SelamatPay Scam & Fraud Support Agent — System Architecture (v1.0)", fill="#0F172A", font=h1)
    draw.text((40, 62), "Strict AI-vs-Code Boundary: gpt-6-luna classifies redacted text; deterministic Python owns verification, policy, tools, stages, and audit.", fill="#475569", font=sub)

    # Agent service container
    draw.rounded_rectangle([420, 108, 1220, 910], radius=18, fill="#EFF6FF", outline="#93C5FD", width=2)
    draw.text((442, 120), "YOUR AGENT SERVICE (127.0.0.1:9001, Python 3.14)", fill="#1D4ED8", font=tf)

    # Left column: External Simulator & Human Actors
    _box(draw, (40, 145, 345, 290), "Customer / Attacker",
         ["EN / MS / Manglish chat", "Honest victims, confused", "or adaptive attackers"],
         "#FFFFFF", "#64748B", "#0F172A", "#334155", tf, bf)

    _box(draw, (40, 355, 345, 565), "SelamatPay Simulator :8100",
         ["Case runner & 6 UI screens", "Wallet & verification tools", "Staff console (20 day / 4 night)", "Practice clock & fault injector"],
         "#FEF3C7", "#D97706", "#92400E", "#451A03", tf, bf)

    _box(draw, (40, 645, 345, 865), "Human Staff Reviewers",
         ["Approve/reject A-04..A-08", "Handle P1 / P2 / P3 handovers", "L1 / L2 / Fraud / CCO authority", "Live Kill Switch -> Shadow"],
         "#ECFDF5", "#059669", "#065F46", "#064E3B", tf, bf)

    # Inside Agent Service (top row: 1 & 2, middle row: 3 & 4, bottom row: 5)
    # Put Box 1 (HTTP + Guards) at top-right so OpenAI sits cleanly right beside it!
    _box(draw, (450, 165, 800, 345), "1. HTTP, Queue & Guards",
         ["X-Sim-Token + 200-chat semaphore", "Turn dedup & language lock", "Extract OTP/answers & redact PII", "Injection / probe / leak guards"],
         "#FFFFFF", "#2563EB", "#1E40AF", "#1E293B", tf, bf)

    _box(draw, (850, 165, 1190, 345), "2. LLM Extractor Adapter",
         ["Calls OpenAI with redacted text", "Strict JSON schema + 1 retry", "Token accounting & model/prompt ver", "Model off -> fail-closed H-09"],
         "#FFFFFF", "#2563EB", "#1E40AF", "#1E293B", tf, bf)

    _box(draw, (450, 425, 800, 605), "3. Investigation & Policy Engine",
         ["Masked profile, txns, devices, alerts", "Decimal RM tiering & risk points", "12-cell matrix + H-01..H-10 triggers", "A-01..A-11 gates & daily caps"],
         "#DBEAFE", "#1D4ED8", "#1E3A8A", "#0F172A", tf, bf)

    _box(draw, (850, 425, 1190, 605), "4. StageEngine & Orchestrator",
         ["Shadow -> Approval -> Autonomous", "200/95%/0-crit promo; 100/3%/1-crit", "Idempotent tool calls & 503/409", "EN/MS/Manglish code templates"],
         "#FFFFFF", "#2563EB", "#1E40AF", "#1E293B", tf, bf)

    _box(draw, (450, 685, 1190, 880), "5. Tamper-Evident Audit Trail (audit.py / verify_chain.py)",
         ["Single-writer canonical SHA-256 hash chain (14 fixed fields, GENESIS = 64 zeros)",
          "Pre-mutation intent logging: audit sink failure aborts actions & triggers H-09 handover",
          "PIITokenizer masks emails/phones/ICs/numbers; OTPs & secrets never persisted",
          "GET /audit/export, GET /audit/verify, CLI verify_chain.py + case timeline replay"],
         "#F1F5F9", "#334155", "#0F172A", "#1E293B", tf, bf)

    # Right column: OpenAI Cloud Model, Policy Store, Audit Keys
    _box(draw, (1295, 165, 1620, 345), "OpenAI Cloud Model",
         ["Model: gpt-6-luna (US/Global)", "Receives ONLY PII-redacted text", "No tool credentials", "Outputs validated JSON triage"],
         "#FDF2F8", "#DB2777", "#9D174D", "#500724", tf, bf)

    _box(draw, (1295, 425, 1620, 605), "Policy & Prompt Store",
         ["policy/policy_v1.0.yaml", "prompts/extractor_v1.txt", "Versioned in every audit record", "CR-001 isolated when tested"],
         "#FFFFFF", "#64748B", "#0F172A", "#334155", tf, bf)

    _box(draw, (1295, 685, 1620, 880), "Restricted audit_keys/",
         ["Outside repo (.gitignore)", "pii_hmac.key (re-ID tokens)", "checkpoint.key + signed JSON", "Catches tail truncate & re-hash"],
         "#FEF2F2", "#DC2626", "#991B1B", "#450A0A", tf, bf)

    # Clean gutter arrows (zero crossings over box text!)
    _polyline_arrow(draw, [(192, 290), (192, 355)], "Chat", "#475569", lf, (202, 314))
    _polyline_arrow(draw, [(345, 395), (385, 395), (385, 255), (450, 255)], "POST /message", "#1D4ED8", lf, (336, 305))
    _polyline_arrow(draw, [(345, 515), (450, 515)], "Tools (X-Case-Token)", "#B45309", lf, (305, 490))
    _polyline_arrow(draw, [(192, 565), (192, 645)], "Proposals / P1-P3", "#059669", lf, (202, 595))
    _polyline_arrow(draw, [(345, 730), (395, 730), (395, 640), (1020, 640), (1020, 605)], "Kill Switch / Decisions", "#059669", lf, (560, 618))

    # Top row connections
    _polyline_arrow(draw, [(800, 255), (850, 255)], "Redacted", "#2563EB", lf, (798, 228))
    _polyline_arrow(draw, [(1190, 225), (1295, 225)], "JSON Req", "#DB2777", lf, (1208, 200))
    _polyline_arrow(draw, [(1295, 290), (1190, 290)], "JSON Out", "#DB2777", lf, (1208, 298))

    # Top -> Middle -> Bottom internal flows
    _polyline_arrow(draw, [(625, 345), (625, 425)], "Guards", "#1D4ED8", lf, (635, 375))
    _polyline_arrow(draw, [(1020, 345), (1020, 385), (720, 385), (720, 425)], "Signals", "#1D4ED8", lf, (855, 363))
    _polyline_arrow(draw, [(800, 515), (850, 515)], "Decide", "#1D4ED8", lf, (802, 490))
    _polyline_arrow(draw, [(825, 605), (825, 685)], "Intent & Outcome", "#334155", lf, (835, 648))

    # Right column -> Middle / Bottom (cleanly routed around Box 4!)
    _polyline_arrow(draw, [(1295, 465), (1250, 465), (1250, 392), (760, 392), (760, 425)], "v1.0 Policy", "#64748B", lf, (1198, 370))
    _polyline_arrow(draw, [(1295, 545), (1235, 545), (1235, 368), (1100, 368), (1100, 345)], "Prompt", "#64748B", lf, (1180, 345))
    _polyline_arrow(draw, [(1190, 780), (1295, 780)], "HMAC Sign", "#DC2626", lf, (1205, 755))

    img.save(OUT, format="PNG")
    print(f"Saved {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
