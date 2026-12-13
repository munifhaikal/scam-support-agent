"""Loads and validates the machine-readable YAML policy file."""
import pathlib
import yaml

DEFAULT_POLICY_PATH = pathlib.Path(__file__).resolve().parent.parent / "policy" / "policy_v1.0.yaml"

REQUIRED_TOP_KEYS = ("version", "approved_by", "rules", "history")
REQUIRED_RULE_KEYS = (
    "verification",
    "tiers",
    "risk_factors",
    "bands",
    "confidence",
    "limits",
    "catalogue",
    "mandatory_handovers",
    "decision_matrix",
    "emergency_hold",
)


class PolicyValidationError(ValueError):
    """Raised when the policy YAML file is missing required fields or malformed."""


def load_policy(path=None):
    """Load and validate the YAML policy file, returning a dict ready for runtime and GET /policy."""
    policy_path = pathlib.Path(path) if path else DEFAULT_POLICY_PATH
    if not policy_path.is_file():
        raise FileNotFoundError(f"Policy file not found: {policy_path}")

    data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise PolicyValidationError("Policy root must be a mapping")

    missing_top = [k for k in REQUIRED_TOP_KEYS if k not in data]
    if missing_top:
        raise PolicyValidationError(f"Policy missing top-level keys: {', '.join(missing_top)}")

    rules = data.get("rules")
    if not isinstance(rules, dict):
        raise PolicyValidationError("Policy 'rules' must be a mapping")

    missing_rules = [k for k in REQUIRED_RULE_KEYS if k not in rules]
    if missing_rules:
        raise PolicyValidationError(f"Policy rules missing keys: {', '.join(missing_rules)}")

    if not isinstance(data.get("history"), list):
        raise PolicyValidationError("Policy 'history' must be a list")

    return data
