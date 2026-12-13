"""One-step start for the scam support agent and its simulator. Run it with START.bat."""
from __future__ import annotations

import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from common import (PYTHON, ROOT, StartError, ask_openai_key, docker, ensure_docker, ensure_env, find_folder,
                    open_browser, pick_port, read_env, run, say, set_env, start_program, unset, uv, web_ok)

MODEL = "gpt-6-luna"
IMAGE = "selamatpay-sim-student:1.0"
SIMULATOR = "http://127.0.0.1:8100"
COURSE = ("docker-compose.yml", "selamatpay-sim-image.tar")


def settings() -> dict[str, str]:
    first_time = not (ROOT / ".env").exists()
    path = ensure_env()
    env = read_env(path)
    if unset(env.get("MODEL_API_KEY")):
        set_env(path, {"MODEL_API_KEY": ""})
    if first_time or "--key" in sys.argv:
        key = ask_openai_key(env.get("MODEL_NAME") or MODEL, "The agent then hands every chat to a person.")
        if key:
            set_env(path, {"MODEL_API_KEY": key})
    return read_env(path)


def start_simulator(env: dict[str, str]) -> str:
    """Start the simulator when needed and return the shared token it uses."""
    saved = Path(env.get("COURSE_DIR") or "")
    if env.get("COURSE_DIR") and (saved / "docker-compose.yml").is_file():
        folder = saved
    else:
        folder = find_folder(("Capstone4_student",), COURSE, "course folder Capstone4_student")
        set_env(ROOT / ".env", {"COURSE_DIR": folder.as_posix()})
    course_env = folder / ".env"
    if not course_env.exists():
        course_env.write_text((folder / ".env.example").read_text(encoding="utf-8-sig"), encoding="utf-8")
    token = read_env(course_env).get("SIM_TOKEN")
    if not token:
        token = secrets.token_hex(16)
        set_env(course_env, {"SIM_TOKEN": token})
    if not web_ok(f"{SIMULATOR}/health"):
        ensure_docker()
        if not docker("image", "inspect", IMAGE, quiet=True) and not docker("load", "-i", str(folder / COURSE[1])):
            raise StartError("The simulator image could not be loaded. Download the course package again.")
        if not docker("compose", "up", "-d", cwd=folder):
            raise StartError("The simulator could not start. Check that port 8100 is free.")
        for _ in range(60):
            if web_ok(f"{SIMULATOR}/health"):
                break
            time.sleep(1)
        else:
            raise StartError("The simulator did not answer on port 8100.")
    return token


def post(path: str, body: dict) -> dict:
    request = urllib.request.Request(SIMULATOR + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.loads(response.read() or b"{}")
    except (OSError, ValueError) as exc:
        raise StartError(f"The simulator did not accept the agent address ({exc}).") from exc


def agent_ok(port: int, token: str) -> bool:
    request = urllib.request.Request(f"http://127.0.0.1:{port}/policy", headers={"X-Sim-Token": token})
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status == 200
    except OSError:
        return False


def main(programs) -> None:
    say("[1/4] Installing what the agent needs (the first time takes a minute)...")
    if not PYTHON.exists():
        uv("venv", ".venv", "--python", "3.12")
    uv("pip", "install", "--quiet", "--python", str(PYTHON), "-r", "requirements.txt")
    say("[2/4] Checking the settings...")
    env = settings()
    say("[3/4] Starting the SelamatPay simulator...")
    token = start_simulator(env)
    say("[4/4] Starting the agent and connecting it to the simulator...")
    port = pick_port(int(env.get("AGENT_PORT") or 9000))
    programs["agent"] = start_program("agent", [str(PYTHON), os.path.join("src", "agent.py")],
                                      env={"AGENT_PORT": str(port), "SIM_TOKEN": token, "SIM_URL": SIMULATOR})
    for _ in range(60):
        if agent_ok(port, token):
            break
        if programs["agent"].poll() is not None:
            raise StartError("The agent stopped. The reason is in start_logs/agent.log")
        time.sleep(0.5)
    else:
        raise StartError("The agent did not start. The reason is in start_logs/agent.log")
    address = f"http://host.docker.internal:{port}"
    post("/api/agent", {"url": address})
    result = post("/api/check", {"url": address})
    checks = result.get("checks") or result.get("results") or []
    passed = sum(1 for c in checks if c.get("ok")) if isinstance(checks, list) else 0
    open_browser(f"{SIMULATOR}/cases")
    say()
    say(f"The agent is running and connected{f' ({passed} of {len(checks)} checks passed)' if checks else ''}.")
    say(f'Open {SIMULATOR}/cases and press "Send one case now" to try it.')
    say("Keep this window open. To stop the agent, close it or press Ctrl+C.")


if __name__ == "__main__":
    run(main)
