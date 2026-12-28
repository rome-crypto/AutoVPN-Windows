"""Loopback-only test with real sing-box/Xray and isolated service control."""

import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import tempfile
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from uuid import uuid4

import health
import manager
import policy
import runtime as rt
from profiles import load, parse, save


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        code, body = {
            "/openai": (401, b'{"error":{"message":"Missing authorization"}}'),
            "/chatgpt": (401, b'{"detail":"Unauthorized"}'),
            "/telegram": (404, b'{"ok":false,"error_code":404}'),
            "/openai_auth": (200, b'{"issuer":"https://auth.openai.com","authorization_endpoint":"https://auth.openai.com/authorize"}'),
            "/telegram_web": (200, b"<html>Telegram</html>"),
            "/youtube_cdn": (404, b""),
        }.get(self.path, (204, b""))
        self.send_response(code)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        folder = Path(tmp)
        origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        # Reserve distinct fixture ports while the origin already owns its
        # listener. Choosing the origin later can consume a planned proxy port.
        with contextlib.ExitStack() as reservations:
            ports = []
            for _ in range(6):
                sock = reservations.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                ports.append(sock.getsockname()[1])
        front, back, vless, xhttp, dead, fixture_socks = ports
        for key in ("CFG", "XRAYCFG", "PENDING", "PREVIOUS"):
            stack.enter_context(patch.object(rt, key, folder / key))
        for module, key, value in (
            (rt, "XRAY", str(args.xray.resolve())), (rt, "D", folder), (rt, "PORT", front),
            (rt, "XRAYPORT", back), (manager, "D", folder),
            (manager, "SOURCES", folder / "sources"), (manager, "STATE", folder / "state"),
            (policy, "D", folder),
        ):
            stack.enter_context(patch.object(module, key, value))
        stack.enter_context(patch.dict(health.URLS, {
            name: f"http://127.0.0.1:{origin.server_port}/{name}" for name in health.URLS
        }))
        stack.enter_context(patch.object(health, "INTERNET_FALLBACK", health.URLS["internet"]))
        uid = str(uuid4())
        servers = folder / "servers"
        servers.mkdir()
        vless_config = {
            "inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": vless,
                          "users": [{"uuid": uid}]}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
        }
        vless_server = stack.enter_context(contextlib.ExitStack())
        vless_server.enter_context(rt.core(servers, vless_config, False))
        stack.enter_context(rt.core(servers, {
            "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": fixture_socks}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
        }, False))
        stack.enter_context(rt.core(servers, {
            "inbounds": [{"listen": "127.0.0.1", "port": xhttp, "protocol": "vless",
                          "settings": {"decryption": "none", "clients": [{"id": uid}]},
                          "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/test"}}}],
            "outbounds": [{"protocol": "socks", "settings": {
                "servers": [{"address": "127.0.0.1", "port": fixture_socks}]
            }}],
        }, True))
        old_node = parse(f"vless://{uid}@127.0.0.1:{vless}?type=tcp")
        new_node = parse(f"vless://{uid}@127.0.0.1:{xhttp}?type=xhttp&path=%2Ftest")
        bad_node = parse(f"vless://{uid}@127.0.0.1:{dead}?type=xhttp&path=%2Ftest")
        old = rt.pair(old_node)
        new = rt.pair(new_node)
        active = {}
        service_folder = folder / "active"
        service_folder.mkdir()

        def control(action, *units):
            for unit in units:
                running = active.get(unit)
                if action == "is-active":
                    return running is not None
                if running is not None:
                    running.close()
                    del active[unit]
                if action != "stop":
                    backend = unit == "vpn-xray"
                    path = rt.XRAYCFG if backend else rt.CFG
                    service = contextlib.ExitStack()
                    service.enter_context(rt.core(service_folder, load(path, None), backend))
                    active[unit] = service
                    stack.callback(service.close)
            return True

        stack.enter_context(patch.object(rt, "ctl", control))
        save(manager.SOURCES, ["local-test-fixture"])
        stack.enter_context(patch.object(manager, "download", return_value=[old_node]))
        assert manager.run("refresh") == 0 and rt.snapshot() == old
        assert rt.reachable(rt.live()) == set(health.URLS)
        save(folder / "cache-0.json", [old_node, new_node])
        vless_server.close()
        for expected, hold in ((old, 0), (old, manager.time.time() + 120), (new, 0)):
            state = load(manager.STATE, {})
            state.update(due=0, switch_after=hold)
            save(manager.STATE, state)
            assert manager.run("tick") == 0 and rt.snapshot() == expected
        assert load(manager.STATE, {})["switch_after"] > manager.time.time()
        assert not rt.apply(rt.pair(bad_node), set(health.URLS))
        assert rt.snapshot() == new and rt.reachable(rt.live()) == set(health.URLS)
        stack.enter_context(rt.core(servers, vless_config, False))
        assert manager.run("rollback") == 0 and rt.snapshot() == old
        assert rt.reachable(rt.live()) == set(health.URLS)
        print("Loopback integration: bootstrap, automatic dual-core switch, failed switch and CLI rollback OK")


if __name__ == "__main__":
    main()
