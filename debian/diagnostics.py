"""Read-only host and extended transport diagnostics; never used for switching."""

import base64
import hashlib
import json
import os
import re
import socket
import subprocess as sp
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

import health
from profiles import D


def command(*args):
    try:
        return sp.run(args, capture_output=True, text=True, timeout=6, check=True).stdout.strip()
    except (OSError, sp.SubprocessError):
        return None


def json_command(*args):
    try:
        return json.loads(command(*args) or "null")
    except ValueError:
        return None


def local_port(url):
    try:
        u = urlsplit(url)
        if (u.scheme == "http" and u.hostname in {"127.0.0.1", "::1", "localhost"}
                and u.username is None and not u.query and not u.fragment and u.path in {"", "/"}):
            return u.port
    except (ValueError, TypeError, AttributeError):
        pass
    return None


def loopback_listener(url):
    port = local_port(url)
    if not port:
        return None
    try:
        with socket.create_connection((urlsplit(url).hostname, port), timeout=0.25):
            return True
    except OSError:
        return False


def opencode_identity(info, port):
    if not isinstance(info, dict) or type(info.get("pid")) is not int or info["pid"] <= 1:
        return "MISCONFIGURED"
    if (not isinstance(info.get("version"), str) or not isinstance(info.get("urls"), list)
            or port not in {local_port(url) for url in info["urls"]}):
        return "MISCONFIGURED"
    return "HEALTHY"


def opencode(port):
    registration = command("opencode", "service", "status")
    endpoint = local_port(registration)
    if endpoint is None:
        return {"status": "UNKNOWN" if registration is None else "MISCONFIGURED",
                "reason": "no_valid_loopback_registration"}
    info = json_command("opencode", "api", "get", "/api/info")
    status = opencode_identity(info, endpoint) if info is not None else "UNAVAILABLE"
    result = {"status": status, "listener": loopback_listener(registration), "proxy_port_matches": None,
              "bypass_loopback": None, "bypass_tailnet_suffix": None}
    if status != "HEALTHY":
        return result
    result["remote_https_advertised"] = any(
        isinstance(url, str) and url.startswith("https://") for url in info["urls"]
    )
    try:
        with open(f"/proc/{info['pid']}/environ", "rb") as file:
            data = file.read(262144).decode(errors="replace")
        env = dict(item.split("=", 1) for item in data.split("\0") if "=" in item)
        proxies = [(env.get(key.lower()) or env.get(key)) for key in ("HTTP_PROXY", "HTTPS_PROXY")]
        result["proxy_port_matches"] = all(local_port(value) == port for value in proxies)
        bypass = set((env.get("no_proxy") or env.get("NO_PROXY") or "").lower().split(","))
        result["bypass_loopback"] = bool(bypass & {"127.0.0.1", "127.0.0.0/8", "*"})
        result["bypass_tailnet_suffix"] = bool(bypass & {".ts.net", "ts.net", "*"})
    except OSError:
        pass
    if not result["listener"] or result["proxy_port_matches"] is False or result["bypass_loopback"] is False:
        result["status"] = "MISCONFIGURED"
    return result


def platform(port):
    user_units = {
        "sing_box": "sing-box.service", "xray": "vpn-xray.service",
        "vpn_manager": "vpn-manager.service", "vpn_timer": "vpn-manager.timer",
        "opencode_service": "opencode.service", "relay": "relay.service",
        "homelab": "homelab-mini.service", "homelab_bot": "homelab-telegram.service",
    }
    system_units = {"tailscale": "tailscaled.service", "phone_exit": "phone-exit.service",
                    "phone_policy": "phone-policy.service", "phone_control": "phone-control.socket",
                    "nftables_unit": "nftables.service", "ssh": "ssh.service", "docker": "docker.service"}

    def unit(package):
        name, target, scope = package
        data = command("systemctl", *scope, "show", target, "-p", "LoadState",
                       "-p", "ActiveState", "--value")
        fields = set((data or "").splitlines())
        state = next((x for x in ("active", "inactive", "failed", "activating") if x in fields), "unknown")
        return name, {"status": "HEALTHY" if state == "active" else "UNKNOWN" if "loaded" not in fields
                      else "UNAVAILABLE", "unit_state": state}

    items = [(k, v, ("--user",)) for k, v in user_units.items()]
    items += [(k, v, ()) for k, v in system_units.items()]
    with ThreadPoolExecutor(5) as pool:
        reports = dict(pool.map(unit, items))
    if reports["vpn_timer"]["status"] == "HEALTHY" and reports["vpn_manager"]["unit_state"] == "inactive":
        reports["vpn_manager"]["status"] = "HEALTHY"
        reports["vpn_manager"]["reason"] = "timer_managed_oneshot_idle"
    tail = json_command("tailscale", "status", "--json")
    if isinstance(tail, dict):
        node = tail.get("Self") or {}
        reports["exit_advertisement"] = {"status": "HEALTHY" if node.get("ExitNodeOption") else "UNKNOWN",
                                         "advertised": bool(node.get("ExitNodeOption"))}
    serve = json_command("tailscale", "serve", "status", "--json")
    if isinstance(serve, dict):
        routes = [handler.get("Proxy") for web in (serve.get("Web") or {}).values()
                  for handler in (web.get("Handlers") or {}).values()]
        checks = [result for route in routes if (result := loopback_listener(route)) is not None]
        public = any((serve.get("AllowFunnel") or {}).values())
        reports["tailscale_serve"] = {"status": "DEGRADED" if public or not all(checks) else "HEALTHY",
                                      "routes": len(routes), "loopback_listeners": sum(checks), "funnel": public}
    else:
        reports["tailscale_serve"] = {"status": "UNKNOWN"}
    rules = [json_command("ip", "-j", family, "rule", "show") for family in ("-4", "-6")]
    marked = [sum("fwmark" in rule for rule in group) if isinstance(group, list) else None for group in rules]
    reports["policy_routing"] = {"status": "HEALTHY" if any(marked) else "UNKNOWN",
                                 "marked_ip4": marked[0], "marked_ip6": marked[1]}
    nft = command("nft", "list", "table", "inet", "phone_exit")
    capture = bool(nft and re.search(r"\btproxy\b", nft))
    reports["nftables_tproxy"] = {"status": "UNKNOWN" if nft is None else
                                  "HEALTHY" if capture else "DEGRADED", "capture": capture if nft is not None else None}
    reports["opencode_api"] = opencode(port)
    return reports


def mtproto(port):
    # Telegram Web's binary WebSocket transport; no MTProto session or account login.
    key = base64.b64encode(os.urandom(16)).decode()
    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    try:
        reply = sp.run(
            ["curl", "-q", "--noproxy", "", "-x", f"socks5h://127.0.0.1:{port}",
             "--http1.1", "-sS", "--max-time", "3", "--max-filesize", "4096", "-D", "-", "-o", "/dev/null",
             "-H", "Connection: Upgrade", "-H", "Upgrade: websocket", "-H", "Sec-WebSocket-Version: 13",
             "-H", "Sec-WebSocket-Protocol: binary", "-H", f"Sec-WebSocket-Key: {key}",
             "-H", "Origin: https://web.telegram.org", "https://kws1.web.telegram.org/apiws"],
            capture_output=True, timeout=5, text=True,
        )
    except (OSError, sp.SubprocessError):
        return {"status": "UNKNOWN"}
    lines = reply.stdout.splitlines()
    headers = {key.lower(): value.strip() for line in lines if ":" in line
               for key, value in [line.split(":", 1)]}
    ok = bool(lines and lines[0].split()[1:2] == ["101"] and headers.get("sec-websocket-accept") == accept
              and headers.get("sec-websocket-protocol") == "binary")
    return {"status": "HEALTHY" if ok else "UNAVAILABLE", "websocket_transport": ok}


def media_measurement(payload, elapsed):
    head, sep, body = payload.partition(b"\r\n\r\n")
    response_line = head.partition(b"\r\n")[0]
    media_range = re.search(rb"(?im)^content-range:\s*bytes 0-(\d+)/", head)
    if (not sep or response_line.split()[1:2] != [b"206"] or not media_range
            or not re.search(rb"(?im)^content-type:\s*(audio|video)/", head)
            or not 1 <= len(body) <= 32768 or len(body) != int(media_range[1]) + 1):
        return {"status": "UNAVAILABLE", "reason": "no_verified_media_range"}
    return {"status": "HEALTHY", "bytes": len(body), "ms": round(elapsed * 1000),
            "bytes_per_second": round(len(body) / max(elapsed, 0.001))}


def media(port):
    try:
        path = D / "media.url"
        if path.stat().st_mode & 0o077:
            return {"status": "MISCONFIGURED", "reason": "media_url_file_is_not_private"}
        with path.open() as file:
            url = file.read(8193).strip()
        address = urlsplit(url)
        if (len(url) > 8192 or any(ord(char) < 33 for char in url) or address.scheme != "https"
                or not (address.hostname or "").endswith(".googlevideo.com")
                or address.username is not None or address.port not in {None, 443}):
            return {"status": "MISCONFIGURED"}
        start = time.monotonic()
        with sp.Popen(
            ["curl", "-q", "-sS", "--noproxy", "", "-x", f"socks5h://127.0.0.1:{port}",
             "--max-time", "8", "--max-filesize", "32768", "--range", "0-32767", "--include", "-K", "-"],
            stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL,
        ) as process:
            process.stdin.write(("url = " + json.dumps(url) + "\n").encode())
            process.stdin.close()
            payload = process.stdout.read(40961)
            if len(payload) > 40960:
                process.kill()
            rc = process.wait(2)
        if rc:
            return {"status": "UNAVAILABLE", "reason": "no_verified_media_range"}
        return media_measurement(payload, time.monotonic() - start)
    except FileNotFoundError:
        return {"status": "UNKNOWN", "reason": "optional_local_signed_googlevideo_url_not_configured"}
    except (OSError, ValueError, sp.SubprocessError):
        return {"status": "UNKNOWN"}


def extended(port):
    jobs = {
        "direct_internet": lambda: health.probe("internet", health.URLS["internet"], None),
        "direct_ip": lambda: health.probe("ip", health.IP_URL, None),
        "vpn_ip": lambda: health.probe("ip", health.IP_URL, port),
        "telegram_mtproto_transport": lambda: mtproto(port),
        "youtube_media": lambda: media(port),
        "dns_direct": lambda: {"status": "HEALTHY" if command("getent", "ahosts", "www.gstatic.com")
                               else "UNAVAILABLE"},
    }
    with ThreadPoolExecutor(len(jobs)) as pool:
        checks = dict(zip(jobs, pool.map(lambda job: job(), jobs.values())))
    for name in ("direct_internet", "direct_ip", "vpn_ip"):
        r = checks[name]
        checks[name] = {"status": r.status, "reason": r.state, "ms": r.ms, "ip_family": r.ip_family}
        if name == "direct_internet":
            checks["tcp_direct"] = {"status": "HEALTHY" if r.phase in {"tcp", "tls"} else "UNAVAILABLE"}
            checks["tls_direct"] = {"status": "HEALTHY" if r.phase == "tls" else "UNAVAILABLE"}
    return checks
