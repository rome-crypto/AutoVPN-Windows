"""Use egress evidence only; application and platform diagnostics are advisory."""

import json
import math
from dataclasses import dataclass, field

from health import URLS
from profiles import D

DEFAULT_REQUIRED = frozenset({"internet", "openai", "chatgpt", "youtube", "telegram"})
EGRESS_FAILURES = {
    "ip_block", "restricted", "challenge", "dns", "tls", "connect", "timeout",
    "connection_lost", "proxy_error", "transport_error",
}


@dataclass(frozen=True)
class Policy:
    required: frozenset = DEFAULT_REQUIRED
    weights: dict = field(default_factory=dict)
    confirmations: int = 2
    cooldown: int = 300

    def coverage(self, services):
        return sum(self.weights.get(service, 1) for service in services)


def read_policy():
    try:
        data = json.loads((D / "policy.json").read_text())
    except FileNotFoundError:
        return Policy()
    required = frozenset(data.get("required", DEFAULT_REQUIRED))
    weights = data.get("weights", {})
    confirmations = data.get("confirmations", 2)
    cooldown = data.get("cooldown", 300)
    if ("internet" not in required or not required <= URLS.keys()
            or not weights.keys() <= URLS.keys()
            or any(type(w) not in {int, float} or not math.isfinite(w) or not 0 <= w <= 100
                   for w in weights.values())
            or type(confirmations) is not int or not 2 <= confirmations <= 10
            or type(cooldown) is not int or not 60 <= cooldown <= 3600):
        raise ValueError("invalid policy")
    return Policy(required, weights, confirmations, cooldown)


def targets(reports, policy):
    return {
        service for name, report in reports.items() if name in {"http", "socks"}
        for service, result in report.items()
        if service in policy.required and result.state in EGRESS_FAILURES
    }


def incidents(prior, reports, policy):
    return {name: prior.get(name, 0) + 1 for name in targets(reports, policy)}
