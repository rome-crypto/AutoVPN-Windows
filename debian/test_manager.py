import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import manager as m
import profiles as p
import runtime as r
from health import Result, URLS
from policy import Policy

URI = (f"vless://{uuid4()}@example.org:443?security=tls&type=xhttp&path=%2Fa"
       "&extra=%7B%22noGRPCHeader%22%3Atrue%7D")


def live(up):
    results = {name: Result("ok", 250) if up else Result("timeout") for name in URLS}
    return {"http": results, "socks": results}


class Tests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(p, "modern_dns", return_value=True))
        for key in ("D", "PENDING", "PREVIOUS"):
            self.enterContext(patch.object(r, key, folder if key == "D" else folder / key))
        for key in ("D", "STATE", "SOURCES"):
            self.enterContext(patch.object(m, key, folder if key == "D" else folder / key))
        self.enterContext(patch.object(m, "read_policy", return_value=Policy()))
        self.enterContext(patch.object(r, "snapshot", return_value=r.pair(p.parse(URI))))

    def test_format(self):
        n = p.decode(
            base64.urlsafe_b64encode(
                ("vless://[\n" + URI + "#a\n" + URI + "#b").encode()
            ).rstrip(b"=")
        )
        self.assertEqual(len(n), 2)
        self.assertEqual(len(m.nodes_from([n])), 1)
        self.assertEqual(
            n[0]["outbound"]["streamSettings"]["xhttpSettings"]["path"], "/a"
        )
        self.assertNotEqual(p.parse(URI + "&sni=x")["tag"], n[0]["tag"])

    def test_tls(self):
        self.assertEqual(p.decode((URI + "&allowInsecure=1").encode()), [])
        with self.assertRaises(ValueError):
            p.safe({"downloadSettings": {"tlsSettings": {"allowInsecure": True}}})

    def test_score(self):
        h = {}
        m.record(h, "stable", live(True)["http"])
        m.record(h, "bad", live(False)["http"])
        m.record(h, "bad", live(True)["http"])
        self.assertLess(m.score(h["stable"]), m.score(h["bad"]))

    def test_switch(self):
        with (
            patch.object(
                r, "test", side_effect=lambda n: live(n == "up")["socks"]
            ),
            patch.object(r, "pair", side_effect=lambda n, *_: n),
            patch.object(r, "apply", return_value=True) as a,
        ):
            self.assertTrue(m.failover({}, {"a": "down", "b": "up"}, {}, "", set(), {}))
            a.assert_called_once_with("up", set(URLS))

    def test_unavailable(self):
        for result in ([], [p.parse(URI)]):
            groups = [[{"tag": "old"}], []]
            state = {}
            p.save(m.SOURCES, ["unused"])
            with (
                patch.object(m, "download", return_value=result),
                patch.object(r, "test", return_value={}),
                patch.object(m, "save") as write,
            ):
                m.refresh(state, groups, [0], {})
                write.assert_not_called()
                self.assertEqual(groups[0][0]["tag"], "old")

    def test_no_churn(self):
        with (
            patch.object(r, "live", return_value=live(True)),
            patch.object(r, "apply") as apply,
            patch.object(m, "download", return_value=[]),
        ):
            m.run("tick")
            apply.assert_not_called()

    def test_auth_rate_limit_and_upstream_5xx_do_not_switch(self):
        baseline = live(True)
        for report in baseline.values():
            report.update(openai=Result("rate_limited"), chatgpt=Result("auth_error"),
                          youtube=Result("unavailable"))
        p.save(m.STATE, {"incidents": {"openai": 2, "chatgpt": 2, "youtube": 2}})
        p.save(m.SOURCES, ["unused"])
        p.save(m.D / "cache-0.json", [p.parse(URI.replace("example.org", "example.net"))])
        with (
            patch.object(r, "live", return_value=baseline),
            patch.object(r, "test", return_value=live(True)["socks"]),
            patch.object(m, "download", return_value=[]),
            patch.object(r, "apply") as apply,
        ):
            self.assertEqual(m.run("tick"), 0)
            apply.assert_not_called()
        self.assertEqual(p.load(m.STATE, {})["incidents"], {})

    def test_offline(self):
        with (
            patch.object(r, "live", return_value=live(False)),
            patch.object(r, "apply") as apply,
            patch.object(m, "download", return_value=[]) as dl,
        ):
            p.save(m.SOURCES, ["a", "b", "c"])
            m.run("tick")
            m.run("tick")
            self.assertEqual(dl.call_count, 3)
            apply.assert_not_called()
            self.assertEqual(p.load(m.STATE, {})["status"], "DOWN")

    def test_dns_timeout_and_expired_subscription(self):
        import subprocess as sp

        replies = [
            sp.CompletedProcess([], 6, b""),
            sp.TimeoutExpired("curl", 12),
            sp.CompletedProcess([], 22, b""),
        ]
        with patch.object(p.sp, "run", side_effect=replies) as curl:
            self.assertEqual(p.download("https://example.invalid/private"), [])
            self.assertEqual(curl.call_count, 3)
            args = [call.args[0] for call in curl.call_args_list]
            self.assertIn("*", args[0])
            self.assertIn("-4", args[1])
            self.assertIn("-x", args[2])
            self.assertTrue(all("private" not in " ".join(cmd) for cmd in args))

    def test_reconnect_after_backoff(self):
        with (
            patch.object(r, "recover"),
            patch.object(r, "live", return_value=live(False)) as probe,
            patch.object(r, "apply") as apply,
            patch.object(m, "download", return_value=[]),
        ):
            m.run("tick")
            s = p.load(m.STATE, {})
            with patch.object(m.time, "time", return_value=s["due"] + 1):
                probe.return_value = live(True)
                m.run("tick")
            self.assertEqual(p.load(m.STATE, {})["status"], "OK")
            apply.assert_not_called()
