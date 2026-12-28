import unittest

from diagnostics import local_port, media_measurement, opencode_identity


class DiagnosticsTests(unittest.TestCase):
    def test_only_credential_free_loopback_addresses_are_accepted(self):
        self.assertEqual(local_port("http://127.0.0.1:49123"), 49123)
        self.assertIsNone(local_port("http://alice:secret@localhost:123"))
        self.assertIsNone(local_port("https://example.invalid:49123"))

    def test_stale_registration_is_misconfigured_after_port_change(self):
        api = {"version": "2.0", "pid": 42, "urls": ["http://127.0.0.1:41001"]}
        self.assertEqual(opencode_identity(api, 41001), "HEALTHY")
        self.assertEqual(opencode_identity(api, 41000), "MISCONFIGURED")
        self.assertEqual(opencode_identity("<html>sign in</html>", 41001), "MISCONFIGURED")

    def test_media_requires_a_complete_bounded_range(self):
        response = (b"HTTP/2 206\r\nContent-Range: bytes 0-3/4042\r\n"
                    b"Content-Type: video/mp4\r\n\r\nabcd")
        self.assertEqual(media_measurement(response, 0.1), {
            "status": "HEALTHY", "bytes": 4, "ms": 100, "bytes_per_second": 40,
        })
        self.assertEqual(media_measurement(response[:-1], 0.1)["status"], "UNAVAILABLE")
