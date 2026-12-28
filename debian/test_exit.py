from contextlib import redirect_stdout
from io import StringIO
import json
import socket
import tempfile
from pathlib import Path
from threading import Thread
import unittest
from unittest.mock import patch

import manager


class ExitTests(unittest.TestCase):
    def test_existing_controller_receives_only_requested_action(self):
        with tempfile.TemporaryDirectory() as temp, socket.socket(socket.AF_UNIX) as server:
            path = Path(temp) / "controller"
            server.bind(str(path))
            server.listen()
            received = []

            def serve():
                with server.accept()[0] as client, client.makefile("rb") as request:
                    received.append(json.loads(request.readline()))
                    client.sendall(b'{"ok":true,"message":"private fixture"}\n')

            worker = Thread(target=serve, daemon=True)
            worker.start()
            output = StringIO()
            with patch.object(manager, "PHONE_SOCKET", path), redirect_stdout(output):
                self.assertEqual(manager.phone_request("Exit off"), 0)
            worker.join(1)
            self.assertEqual(received, [{"action": "Exit off"}])
            self.assertNotIn("private fixture", output.getvalue())
