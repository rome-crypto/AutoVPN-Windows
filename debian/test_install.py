import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class InstallerTests(unittest.TestCase):
    def test_reinstall_preserves_private_config_and_does_not_activate_services(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / "home"
            home.mkdir()
            commands = root / "path"
            commands.mkdir()
            for name in ("sing-box", "xray"):
                executable = commands / name
                executable.write_text("#!/bin/sh\nexit 0\n")
                executable.chmod(0o700)
            systemctl = commands / "systemctl"
            systemctl.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$HOME/systemctl.calls"\n')
            systemctl.chmod(0o700)
            env = os.environ | {"HOME": str(home), "PATH": f"{commands}:{os.environ['PATH']}"}
            install = ["sh", str(HERE / "install.sh"), "--xray", str(commands / "xray")]
            subprocess.run(install, env=env, check=True, capture_output=True)
            config = home / ".config/vpn-manager"
            private = config / "subscriptions.json"
            private.write_text('["private-local-fixture"]')
            before = list((home / ".local/state/vpn-manager/backups").glob("*"))
            subprocess.run(install, env=env, check=True, capture_output=True)
            self.assertEqual(private.read_text(), '["private-local-fixture"]')
            self.assertEqual(private.stat().st_mode & 0o777, 0o600)
            self.assertEqual(config.stat().st_mode & 0o777, 0o700)
            self.assertTrue((home / ".local/bin/vpnctl").exists())
            self.assertEqual(list((home / ".local/state/vpn-manager/backups").glob("*")), before)
            self.assertFalse((home / "systemctl.calls").exists())
