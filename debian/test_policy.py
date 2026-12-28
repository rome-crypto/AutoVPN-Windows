import unittest

from health import Result
from policy import Policy, incidents, targets


class PolicyTests(unittest.TestCase):
    def test_auth_rate_limits_and_origin_outage_never_trigger_switch(self):
        baseline = {"internet": Result("ok"), "openai": Result("rate_limited"),
                    "chatgpt": Result("auth_error"), "youtube": Result("unavailable")}
        self.assertEqual(targets({"http": baseline, "socks": baseline}, Policy()), set())

    def test_proxy_ip_block_is_distinguished_from_account_failure(self):
        baseline = {"internet": Result("ok"), "openai": Result("ip_block")}
        self.assertEqual(targets({"http": baseline, "socks": baseline}, Policy()), {"openai"})

    def test_optional_probes_do_not_trigger_failover(self):
        report = {"internet": Result("ok"), "openai_auth": Result("timeout")}
        self.assertEqual(targets({"http": report}, Policy()), set())

    def test_auth_clears_previous_egress_failure_streak(self):
        baseline = {"openai": Result("auth_required"), "chatgpt": Result("timeout")}
        self.assertEqual(incidents({"openai": 2, "chatgpt": 1}, {"http": baseline}, Policy()),
                         {"chatgpt": 2})
