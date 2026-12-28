import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import health
import manager
import runtime
import profiles
from profiles import load, parse, save
from test_manager import URI


def report(*services, ms=100):
    return {name: health.Result("ok" if name in services else "unavailable", ms)
            for name in health.URLS}


class SelectionTests(unittest.TestCase):
    def test_candidate_cannot_trade_away_a_working_service(self):
        baseline = {"internet", "openai"}
        self.assertFalse(manager.improves({"internet", "chatgpt", "youtube"}, baseline))
        self.assertFalse(manager.improves({"internet", "youtube"}, {"internet"}, baseline))
        self.assertTrue(manager.improves({"internet", "openai", "chatgpt"}, baseline))

    def test_rank_uses_coverage_first_then_stability_and_latency(self):
        history = {}
        manager.record(history, "fast", report("internet", ms=25))
        manager.record(history, "unstable", report())
        manager.record(history, "unstable", report("internet", "chatgpt", ms=25))
        manager.record(history, "stable", report("internet", "chatgpt", ms=150))
        self.assertLess(manager.score(history["stable"]), manager.score(history["unstable"]))
        self.assertLess(manager.score(history["unstable"]), manager.score(history["fast"]))

class TransactionTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(profiles, "modern_dns", return_value=True))
        for key in ("CFG", "XRAYCFG", "PENDING", "PREVIOUS"):
            self.enterContext(patch.object(runtime, key, folder / key))
        self.enterContext(patch.object(runtime, "D", folder))
        self.enterContext(patch.object(runtime, "validate"))
        self.enterContext(patch.object(runtime, "ready", return_value=True))
        self.enterContext(patch.object(runtime, "listening", return_value=False))
        self.enterContext(patch.object(runtime.time, "sleep"))

    def test_failed_switch_restores_both_files_and_previous_pointer(self):
        old = runtime.pair(parse(URI))
        target = runtime.pair(parse(URI.replace("example.org", "example.net")))
        save(runtime.CFG, old["front"])
        save(runtime.XRAYCFG, old["back"])
        write = self.enterContext(patch.object(runtime, "ctl", return_value=True))
        self.enterContext(patch.object(runtime, "live", return_value={"http": report(), "socks": report()}))
        self.assertFalse(runtime.apply(target, {"internet"}, force=True))
        self.assertEqual(runtime.snapshot(), old)
        self.assertFalse(runtime.PENDING.exists())
        self.assertFalse(runtime.PREVIOUS.exists())
        self.assertTrue(any("restart" in call.args for call in write.call_args_list))

    def test_failed_first_install_restores_absence(self):
        target = runtime.pair(parse(URI))
        self.enterContext(patch.object(runtime, "ctl", return_value=True))
        self.enterContext(patch.object(runtime, "live", return_value={"http": report(), "socks": report()}))
        self.assertFalse(runtime.apply(target, {"internet"}))
        self.assertEqual(runtime.snapshot(), {"front": None, "back": None})
        self.assertFalse(runtime.PENDING.exists())

    def test_bootstrap_does_not_replace_an_unrelated_listener(self):
        target = runtime.pair(parse(URI))
        runtime.listening.return_value = True
        control = self.enterContext(patch.object(runtime, "ctl", return_value=True))
        self.assertFalse(runtime.apply(target, {"internet"}))
        control.assert_not_called()
        self.assertFalse(runtime.PENDING.exists())

    def test_successful_switch_and_manual_rollback_exchange_previous(self):
        old = runtime.pair(parse(URI))
        new = runtime.pair(parse(URI.replace("example.org", "example.net")))
        save(runtime.CFG, old["front"])
        save(runtime.XRAYCFG, old["back"])
        self.enterContext(patch.object(runtime, "ctl", return_value=True))
        passing = report("internet", "openai")
        self.enterContext(patch.object(runtime, "live", return_value={"http": passing, "socks": passing}))
        self.assertTrue(runtime.apply(new, {"internet", "openai"}))
        self.assertEqual(runtime.snapshot(), new)
        self.assertEqual(load(runtime.PREVIOUS, None), old)
        self.assertTrue(runtime.apply(load(runtime.PREVIOUS, None), {"internet"}, force=True))
        self.assertEqual(runtime.snapshot(), old)
        self.assertEqual(load(runtime.PREVIOUS, None), new)

    def test_loss_of_socks_service_reverts_even_when_http_works(self):
        old = runtime.pair(parse(URI))
        new = runtime.pair(parse(URI.replace("example.org", "example.net")))
        save(runtime.CFG, old["front"])
        save(runtime.XRAYCFG, old["back"])
        self.enterContext(patch.object(runtime, "ctl", return_value=True))
        self.enterContext(patch.object(runtime, "live", return_value={
            "http": report("internet", "openai"), "socks": report("internet")}))
        self.assertFalse(runtime.apply(new, {"internet", "openai"}))
        self.assertEqual(runtime.snapshot(), old)

    def test_failed_recovery_keeps_journal_for_retry(self):
        old = runtime.pair(parse(URI))
        save(runtime.PENDING, old)
        self.enterContext(patch.object(runtime, "ctl", return_value=False))
        with self.assertRaises(RuntimeError):
            runtime.recover()
        self.assertEqual(load(runtime.PENDING, None), old)

    def test_managed_config_guard_rejects_split_routes(self):
        active = runtime.pair(parse(URI))
        active["front"]["route"]["rules"] = [{"outbound": "direct"}]
        self.assertFalse(runtime.managed(active))
