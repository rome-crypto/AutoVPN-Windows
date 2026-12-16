import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

temp = tempfile.TemporaryDirectory()
os.environ["LOCALAPPDATA"] = temp.name
sys.path.insert(0, str(Path(__file__).parent / "app"))
import manager as m
import profiles as p


class Tests(unittest.TestCase):
    def test_selection(self):
        samples = {"a": [500], "b": [420], "c": [50]}
        results = {"a": (False, 500), "b": (False, 420), "c": (True, 50)}
        self.assertEqual(m.select(results, "a", samples), "a")
        results["a"] = None
        self.assertEqual(m.select(results, "a", samples), "b")
        results["b"] = None
        self.assertEqual(m.select(results, None, samples), "c")

    def test_refresh_and_failover(self):
        urls = ["https://example.org/" + x for x in "abc"]
        p.save(m.SOURCES, urls)
        p.save(m.DIRECT, [])
        p.save(m.cache(urls[0]), [{"tag": "old"}])
        manager = m.Manager()

        def connect(node):
            if node["tag"] == "old":
                manager.active = node
                return True
            return False

        with (
            patch.object(m, "download", side_effect=lambda u: [{"tag": u[-1]}]),
            patch.object(
                m,
                "probe",
                side_effect=lambda n: {"old": (False, 500), "c": (False, 100)}.get(
                    n["tag"]
                ),
            ),
            patch.object(manager, "connect", side_effect=connect),
        ):
            manager.rescan(True)
        self.assertEqual(set(manager.nodes), {"old", "c"})
        self.assertEqual(manager.active["tag"], "old")
        self.assertEqual(p.load(m.cache(urls[0]), []), [{"tag": "old"}])

    def test_hwid(self):
        self.assertEqual(p.bvpn_headers(), p.bvpn_headers())
        with patch.object(p.sp, "run") as run:
            run.return_value.returncode = 1
            for url in ["https://bvpn.cc/subs/test", "https://example.org/test"]:
                p.download(url)
                self.assertEqual(
                    b"x-hwid" in run.call_args.kwargs["input"], "bvpn.cc" in url
                )


if __name__ == "__main__":
    unittest.main()
