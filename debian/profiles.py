import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess as sp
import tempfile
import uuid
from functools import lru_cache
from urllib.parse import parse_qs, unquote, urlsplit

os.umask(0o077)
D = pathlib.Path.home() / ".config/vpn-manager"
CFG = pathlib.Path.home() / ".config/sing-box/config.json"
PORT = 10809
UNIT = "sing-box.service"


def atomic(p, data):
    fd, name = tempfile.mkstemp(dir=p.parent)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(name, p)
    directory = os.open(p.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def save(p, obj):
    atomic(p, json.dumps(obj, indent=2).encode())


def load(p, default):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return default


def parse_singbox(link):
    u = urlsplit(link.strip())
    q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    security = q.get("security", "none")
    transport = q.get("type", "tcp")

    if q.get("encryption", "none") not in ("none", ""):
        raise ValueError("Unsupported encryption")

    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid address")

    n = {
        "type": "vless",
        "server": u.hostname,
        "server_port": u.port,
        "uuid": unquote(u.username),
    }

    if q.get("flow"):
        n["flow"] = q["flow"]

    if security in ("tls", "reality"):
        tls = {"enabled": True, "server_name": q.get("sni") or u.hostname}

        if q.get("alpn"):
            tls["alpn"] = q["alpn"].split(",")

        if q.get("fp") or security == "reality":
            tls["utls"] = {"enabled": True, "fingerprint": q.get("fp") or "chrome"}

        if security == "reality":
            tls["reality"] = {
                "enabled": True,
                "public_key": q["pbk"],
                "short_id": q.get("sid", ""),
            }

        n["tls"] = tls

    elif security not in ("none", ""):
        raise ValueError("Unsupported security")

    if transport in ("tcp", "raw"):
        if q.get("headerType", "none") not in ("none", ""):
            raise ValueError("Unsupported TCP header")

    elif transport == "ws":
        n["transport"] = {"type": "ws", "path": q.get("path") or "/"}
        if q.get("host"):
            n["transport"]["headers"] = {"Host": q["host"]}

    elif transport == "grpc":
        if q.get("mode") == "multi":
            raise ValueError("Unsupported gRPC mode")
        n["transport"] = {"type": "grpc", "service_name": q.get("serviceName", "")}

    elif transport == "httpupgrade":
        n["transport"] = {"type": "httpupgrade", "path": q.get("path") or "/"}
        if q.get("host"):
            n["transport"]["host"] = q["host"]

    elif transport in ("http", "h2"):
        n["transport"] = {"type": "http", "path": q.get("path") or "/"}
        if q.get("host"):
            n["transport"]["host"] = q["host"].split(",")

    else:
        raise ValueError("Unsupported transport")

    key = hashlib.sha256(json.dumps(n, sort_keys=True).encode()).hexdigest()[:16]
    n["tag"] = "vpn-" + key
    return n


@lru_cache(maxsize=1)
def modern_dns():
    version = sp.check_output(["sing-box", "version"], text=True, timeout=5)
    match = re.search(r"version (\d+)\.(\d+)", version)
    return bool(match and tuple(map(int, match.groups())) >= (1, 12))


def config(node, port):
    c = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "local-proxy",
                "listen": "127.0.0.1",
                "listen_port": port,
            }
        ],
        "outbounds": [node],
        "route": {"final": node["tag"]},
    }

    if modern_dns():
        c["dns"] = {
            "servers": [{"type": "local", "tag": "local-dns"}],
            "final": "local-dns",
        }
        c["route"]["default_domain_resolver"] = "local-dns"

    return c


XRAY = str(D / "bin/xray")
XRAYCFG = D / "xray.json"
XRAYUNIT = "vpn-xray.service"
XRAYPORT = 10810


def parse(link):
    u = urlsplit(link.strip())
    q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}

    if (
        u.scheme != "vless"
        or not u.hostname
        or not u.port
        or not u.username
        or u.password is not None
    ):
        raise ValueError("bad endpoint")
    if any(
        q.get(k, "").lower() not in ("", "false", "0")
        for k in ("allowInsecure", "insecure", "skip-cert-verify")
    ):
        raise ValueError("insecure")
    net = q.get("type") or "tcp"
    if net not in ("xhttp", "splithttp") and not (
        any(q.get(k) for k in ("fm", "pqv", "spx", "ech", "pcs", "authority"))
        or q.get("encryption", "none") not in ("none", "")
        or q.get("mode") == "multi"
        or q.get("headerType") == "http"
    ):
        return parse_singbox(link)

    user = {
        "id": unquote(u.username or ""),
        "encryption": q.get("encryption", "none") or "none",
    }

    if q.get("flow"):
        user["flow"] = q["flow"]

    xhttp = {"path": q.get("path") or "/", "mode": q.get("mode") or "auto"}

    if q.get("host"):
        xhttp["host"] = q["host"]

    if q.get("extra"):
        extra = json.loads(q["extra"])
        if extra is not None:
            if not isinstance(extra, dict):
                raise ValueError("Invalid XHTTP extra")
            xhttp["extra"] = extra

    security = q.get("security", "none")
    stream = {"network": "xhttp", "security": security, "xhttpSettings": xhttp}

    if net not in ("xhttp", "splithttp"):
        stream.pop("xhttpSettings")
        net = {"tcp": "raw"}.get(net, net)
        stream["network"] = net
        if net == "grpc":
            stream["grpcSettings"] = {
                "serviceName": q.get("serviceName", ""),
                "authority": q.get("authority", ""),
                "multiMode": q.get("mode") == "multi",
            }
        elif net in ("ws", "httpupgrade"):
            stream[net + "Settings"] = {
                "path": q.get("path") or "/",
                "host": q.get("host", ""),
            }
        elif net == "raw":
            if q.get("headerType") == "http":
                stream["rawSettings"] = {
                    "header": {
                        "type": "http",
                        "request": {
                            "path": [q.get("path") or "/"],
                            "headers": {
                                "Host": (q.get("host") or u.hostname).split(",")
                            },
                        },
                    }
                }
        else:
            raise ValueError("network")
    if security == "reality":
        reality = {
            "serverName": q.get("sni") or u.hostname,
            "fingerprint": q.get("fp") or "chrome",
            "password": q["pbk"],
            "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", ""),
        }
        if q.get("pqv"):
            reality["mldsa65Verify"] = q["pqv"]
        stream["realitySettings"] = reality

    elif security == "tls":
        tls = {
            "serverName": q.get("sni") or u.hostname,
            "fingerprint": q.get("fp") or "chrome",
        }
        if q.get("alpn"):
            tls["alpn"] = q["alpn"].split(",")
        for k, field in (
            ("ech", "echConfigList"),
            ("pcs", "pinnedPeerCertificateChainSha256"),
        ):
            if q.get(k):
                tls[field] = q[k]
        stream["tlsSettings"] = tls

    elif security != "none":
        raise ValueError("Unsupported security")

    if q.get("fm"):
        stream["finalmask"] = json.loads(q["fm"])

    safe(stream)
    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]
        },
        "streamSettings": stream,
    }

    key = hashlib.sha256(json.dumps(outbound, sort_keys=True).encode()).hexdigest()[:16]

    return {
        "type": "xray",
        "tag": ("xhttp-" if stream["network"] == "xhttp" else "xr-") + key,
        "server": u.hostname,
        "outbound": outbound,
    }


def xconfig(node, port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [node["outbound"]],
    }


def safe(value: object) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if (
                k.lower()
                in {
                    "allowinsecure",
                    "insecure",
                    "skip-cert-verify",
                    "disableSystemRoot".lower(),
                    "certificates",
                    "sockopt",
                    "proxysettings",
                    "keylogfile",
                    "masterkeylog",
                    "echkeyfile",
                    "certificatefile",
                    "keyfile",
                }
                and v
            ):
                raise ValueError("unsafe settings")
            safe(v)
    elif isinstance(value, list):
        for v in value:
            safe(v)


def decode(body: bytes) -> list[dict]:
    text = body.decode("utf-8-sig").strip()
    if "vless://" not in text:
        text = base64.urlsafe_b64decode("".join(text.split()) + "===").decode(
            "utf-8-sig"
        )
    result = []
    for line in text.splitlines():
        if line.strip().startswith("vless://"):
            try:
                result.append(parse(line))
            except (ValueError, KeyError, TypeError, RecursionError):
                continue
    return result


def bvpn_headers():
    path = D / "bvpn-hwid"
    if not path.exists():
        try:
            with path.open("x") as f:
                f.write(str(uuid.uuid4()))
        except FileExistsError:
            pass
    hwid = uuid.UUID(path.read_text().strip())
    return (
        f'header = "x-hwid: {hwid}"\n'
        'header = "x-device-os: Linux"\n'
        'header = "x-device-model: PC"\n'
        f'header = "x-ver-os: {os.uname().release}"\n'
    )


def download(url: str) -> list[dict]:
    if not url.startswith("https://") or any(ord(c) < 33 for c in url):
        return []
    bvpn = url.startswith("https://bvpn.cc/subs/")
    config = "url = " + json.dumps(url) + "\n"
    if bvpn:
        config += bvpn_headers()
    front = load(CFG, {})
    listeners = front.get("inbounds", []) if isinstance(front, dict) else []
    port = next((item["listen_port"] for item in listeners
                 if item.get("type") == "mixed" and item.get("listen") == "127.0.0.1"
                 and type(item.get("listen_port")) is int and 1 <= item["listen_port"] <= 65535), PORT)
    for route in (
        ["--noproxy", "*"],
        ["--noproxy", "*", "-4"],
        ["--noproxy", "", "-x", f"socks5h://127.0.0.1:{port}"],
    ):
        try:
            r = sp.run(
                [
                    "curl",
                    "-q",
                    "-gfsS" if bvpn else "-gfsSL",
                    "--proto",
                    "=https",
                    "--max-redirs",
                    "4",
                    "--max-filesize",
                    "4000000",
                    "--connect-timeout",
                    "4",
                    "--max-time",
                    "10",
                    "-A",
                    "Happ",
                    *route,
                    "-K",
                    "-",
                ],
                input=config.encode(),
                capture_output=True,
                timeout=12,
            )
            if not r.returncode and (nodes := decode(r.stdout)):
                return nodes
        except (ValueError, sp.TimeoutExpired):
            pass
    return []
