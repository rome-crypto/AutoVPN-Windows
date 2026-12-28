import subprocess
import unittest
from unittest.mock import patch

import health


def reply(code, headers="", body="", rc=0, error=""):
    data = f"HTTP/2 {code}\r\n{headers}\r\n{body}\n{code:03} 0.125"
    return subprocess.CompletedProcess([], rc, data.encode(), error.encode())


class HealthTests(unittest.TestCase):
    def test_endpoints_have_independent_success_criteria(self):
        cases = {
            "openai": (reply(401, body='{"error":{"message":"Missing authorization"}}'), "auth_required", True),
            "chatgpt": (reply(302, "location: /auth/login\r\n"), "ok", True),
            "youtube": (reply(204), "ok", True),
            "telegram": (reply(404, body='{"ok":false,"error_code":404}'), "ok", True),
            "internet": (reply(204), "ok", True),
        }
        for service, (response, state, reachable) in cases.items():
            with self.subTest(service=service), patch.object(health.sp, "run", return_value=response):
                result = health.probe(service, health.URLS[service], 10809)
                self.assertEqual((result.state, result.reachable, result.ms), (state, reachable, 125))

    def test_http_and_transport_failures_are_distinct(self):
        cases = [
            (reply(403, "cf-mitigated: challenge\r\n"), "challenge"),
            (reply(403, body='{"error":{"code":"unsupported_country_region_territory"}}'), "ip_block"),
            (reply(403, body="Access Denied"), "forbidden"),
            (reply(407), "proxy_auth"),
            (reply(503), "unavailable"),
            (reply(401, body="<html>Login</html>"), "invalid_response"),
            (reply(200, body="<html>Not an API</html>"), "invalid_response"),
            (reply(429), "rate_limited"),
            (reply(200, rc=6), "dns"),
            (reply(200, rc=60), "tls"),
            (reply(200, rc=28), "timeout"),
            (reply(200, rc=97), "proxy_error"),
        ]
        for response, expected in cases:
            with self.subTest(expected=expected), patch.object(health.sp, "run", return_value=response):
                result = health.probe("openai", health.URLS["openai"], 10809)
                self.assertEqual(result.state, expected)
                self.assertFalse(result.reachable)

    def test_redirect_to_foreign_host_is_not_treated_as_service_access(self):
        response = reply(302, "location: https://example.invalid/login\r\n")
        with patch.object(health.sp, "run", return_value=response):
            self.assertFalse(health.probe("chatgpt", health.URLS["chatgpt"], 10809).reachable)

    def test_fallback_does_not_hide_youtube_failure(self):
        def curl(args, **_):
            if args[-1] == health.URLS["youtube"]:
                return reply(503)
            if args[-1] == health.URLS["openai"]:
                return reply(401, body='{"error":{"message":"Missing authorization"}}')
            if args[-1] == health.URLS["telegram"]:
                return reply(404, body='{"ok":false,"error_code":404}')
            if args[-1] == health.URLS["chatgpt"]:
                return reply(401, body='{"detail":"Unauthorized"}')
            return reply(204 if args[-1] == health.INTERNET_FALLBACK else 503)

        with patch.object(health.sp, "run", side_effect=curl):
            report = health.probe_all()
        self.assertEqual(health.available(report), {"internet", "openai", "chatgpt", "telegram"})
        self.assertEqual(report["youtube"].state, "unavailable")
