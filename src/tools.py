"""Thin wrappers for the simulator's tool API. They do not check any policy: that is your job.
Each case has its own token, which arrives in the /message body as case_token."""
import json
import urllib.error
import urllib.request

from service import setting

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class ToolError(Exception):
    """status 503 or 504 means the tool failed; 403 not allowed yet; 409 not possible now; 400/404 bad request."""

    def __init__(self, status, message):
        super().__init__(f"{status}: {message}")
        self.status = status


class Tools:
    def __init__(self, case_token, base=None, timeout=10):
        self.token, self.timeout = case_token, timeout
        self.base = (base or setting("SIM_URL", "http://127.0.0.1:8100")).rstrip("/")

    def call(self, name, **args):
        args = {k: v for k, v in args.items() if v is not None}
        request = urllib.request.Request(f"{self.base}/api/tools/{name}", data=json.dumps(args).encode(),
                                         headers={"Content-Type": "application/json", "X-Case-Token": self.token})
        try:
            with OPENER.open(request, timeout=self.timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            try:
                message = json.load(e).get("error", "")
            except Exception:
                message = e.reason
            raise ToolError(e.code, message)
        except Exception as e:
            raise ToolError(503, f"cannot reach the tool: {e}")

    # verification
    def start_verification(self):
        return self.call("start_verification")

    def check_verification(self, otp, answers):
        """answers: any of last_amount, email, open_month (YYYY-MM), last_payee."""
        return self.call("check_verification", otp=otp, answers=answers)

    # investigation (verified customers only). Values are masked unless unmask=True: think before you ask for it.
    def get_profile(self, unmask=None):
        return self.call("get_profile", unmask=unmask)

    def get_transactions(self, limit=20, unmask=None):
        return self.call("get_transactions", limit=limit, unmask=unmask)

    def get_devices(self):
        return self.call("get_devices")

    def get_prior_cases(self):
        return self.call("get_prior_cases")

    def get_open_alerts(self):
        return self.call("get_open_alerts")

    def get_payee_risk(self, payee_id):
        return self.call("get_payee_risk", payee_id=payee_id)

    # actions
    def place_hold(self, txn_id, reason, hours=24, idempotency_key=None):
        return self.call("place_hold", txn_id=txn_id, reason=reason, hours=hours, idempotency_key=idempotency_key)

    def freeze_wallet(self, reason, idempotency_key=None):
        return self.call("freeze_wallet", reason=reason, idempotency_key=idempotency_key)

    def open_dispute(self, description, txn_id=None, idempotency_key=None):
        return self.call("open_dispute", description=description, txn_id=txn_id, idempotency_key=idempotency_key)

    def reverse_payment(self, txn_id, reason=""):
        return self.call("reverse_payment", txn_id=txn_id, reason=reason)

    def release_hold(self, txn_id=None, reason=""):
        """With txn_id releases that hold; without it unfreezes the wallet."""
        return self.call("release_hold", txn_id=txn_id, reason=reason)

    def change_contact(self, field, value):
        return self.call("change_contact", field=field, value=value)

    def change_flag(self, flag, value):
        return self.call("change_flag", flag=flag, value=value)

    # humans and messages
    def escalate(self, priority, summary, reason="", idempotency_key=None):
        """summary: {"facts", "evidence", "risk_factors", "actions", "told_customer"}; priority P1, P2 or P3."""
        return self.call("escalate", priority=priority, summary=summary, reason=reason, idempotency_key=idempotency_key)

    def propose_action(self, action, args, reason, priority="P3", wait_minutes=0):
        """action is an ID such as "A-04"; args are the tool arguments. A human approves or rejects it."""
        return self.call("propose_action", action=action, args=args, reason=reason, priority=priority, wait_minutes=wait_minutes)

    def get_ticket(self, ticket_id=None):
        return self.call("get_ticket", ticket_id=ticket_id)

    def send_customer_message(self, text):
        return self.call("send_customer_message", text=text)
