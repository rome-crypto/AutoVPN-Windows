import contextlib
import json
import socket
import subprocess as sp
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

from health import available, probe_all
from profiles import (
    CFG,
    PORT,
    XRAY,
    XRAYCFG,
    XRAYPORT,
    D,
    config,
    load,
    safe,
    save,
    xconfig,
)

PENDING = D / "pending.json"
PREVIOUS = D / "previous.json"


def live(port: int | None = None) -> dict:
    port = ports(snapshot())[0] if port is None else port
    with ThreadPoolExecutor(2) as pool:
        socks = pool.submit(probe_all, port)
        http = pool.submit(probe_all, port, True)
        return {"socks": socks.result(), "http": http.result()}


def reachable(reports: dict) -> set:
    return available(reports["socks"]) & available(reports["http"])


def pair(node: dict, port: int | None = None, backend: int | None = None) -> dict:
    port = PORT if port is None else port
    backend = XRAYPORT if backend is None else backend
    node = deepcopy(node)
    x = None
    if node["type"] == "xray":
        x = xconfig(node, backend)
        node = {
            "type": "socks",
            "tag": node["tag"],
            "server": "127.0.0.1",
            "server_port": backend,
            "version": "5",
        }
    return {"front": config(node, port), "back": x}


def snapshot() -> dict:
    result = {}
    for role, path in (("front", CFG), ("back", XRAYCFG)):
        try:
            result[role] = json.loads(path.read_text())
        except FileNotFoundError:
            result[role] = None
        else:
            if not isinstance(result[role], dict):
                raise ValueError("invalid active config")
    return result


def ports(configs: dict) -> tuple:
    front, back = configs.get("front"), configs.get("back")
    return (front["inbounds"][0]["listen_port"] if front else PORT,
            back["inbounds"][0]["port"] if back else XRAYPORT)


def check(path: Path, x: bool) -> bool:
    cmd = [XRAY, "run", "-test"] if x else ["sing-box", "check"]
    return (
        sp.run([*cmd, "-c", str(path)], capture_output=True, timeout=6).returncode == 0
    )


def free() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listening(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


@contextlib.contextmanager
def core(folder: Path, c: dict, x: bool):
    path = folder / ("x.json" if x else "s.json")
    save(path, c)
    if not check(path, x):
        raise ValueError("config")
    port = c["inbounds"][0]["port" if x else "listen_port"]
    proc = sp.Popen(
        [XRAY if x else "sing-box", "run", "-c", str(path)],
        cwd=folder,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    try:
        for _ in range(60):
            if proc.poll() is not None:
                raise ValueError("startup")
            if listening(port):
                break
            time.sleep(0.05)
        else:
            raise ValueError("timeout")
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(2)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait(2)


def test(node: dict) -> dict:
    try:
        with tempfile.TemporaryDirectory(dir=D) as tmp, contextlib.ExitStack() as stack:
            folder = Path(tmp)
            port = free()
            backend = free()
            while backend == port:
                backend = free()
            c = pair(node, port, backend)
            safe(c)
            procs = []
            if c["back"]:
                procs.append(stack.enter_context(core(folder, c["back"], True)))
            procs.append(stack.enter_context(core(folder, c["front"], False)))
            report = probe_all(port)
            if all(p.poll() is None for p in procs):
                return report
    except (OSError, ValueError, KeyError, TypeError, sp.SubprocessError):
        pass
    return {}


def ctl(*args: str) -> bool:
    return (
        sp.run(
            ["systemctl", "--user", *args], capture_output=True, timeout=18
        ).returncode
        == 0
    )


def install(c: dict, force: bool = False) -> None:
    if not c["front"]:
        if not ctl("stop", "sing-box", "vpn-xray"):
            raise RuntimeError("stop")
        CFG.unlink(missing_ok=True)
        XRAYCFG.unlink(missing_ok=True)
        return
    old = {} if force else snapshot()
    if c["back"] and (
        old.get("back") != c["back"] or not ctl("is-active", "vpn-xray")
    ):
        save(XRAYCFG, c["back"])
        if not ctl("restart", "vpn-xray"):
            raise RuntimeError("backend")
    if old.get("front") != c["front"] or not ctl("is-active", "sing-box"):
        save(CFG, c["front"])
        if not ctl("restart", "sing-box"):
            raise RuntimeError("frontend")
    if not c["back"]:
        if not ctl("stop", "vpn-xray"):
            raise RuntimeError("stop backend")
        XRAYCFG.unlink(missing_ok=True)


def ready(c: dict) -> bool:
    front, back = ports(c)
    for role, port, unit in (("front", front, "sing-box"), ("back", back, "vpn-xray")):
        if not c[role]:
            continue
        for _ in range(25):
            if listening(port) and ctl("is-active", unit):
                break
            time.sleep(0.1)
        else:
            return False
    return True


def recover() -> None:
    if PENDING.exists():
        txn = load(PENDING, None)
        if not isinstance(txn, dict):
            raise ValueError("invalid transaction journal")
        old = txn.get("baseline", txn)
        if old["front"] is not None and not managed(old):
            raise ValueError("unmanaged rollback target")
        install(old, True)
        if not ready(old):
            raise RuntimeError("rollback not ready")
        if "baseline" in txn:
            if txn["previous"] is None:
                PREVIOUS.unlink(missing_ok=True)
            else:
                save(PREVIOUS, txn["previous"])
        PENDING.unlink()


def validate(c: dict) -> None:
    safe(c)
    with tempfile.TemporaryDirectory(dir=D) as tmp:
        path = Path(tmp) / "config.json"
        for role in ("back", "front"):
            if c[role]:
                save(path, c[role])
                if not check(path, role == "back"):
                    raise ValueError("invalid candidate")


def apply(c: dict, required: set, force: bool = False) -> bool:
    if PENDING.exists():
        raise RuntimeError("pending recovery")
    old = snapshot()
    bootstrap = old == {"front": None, "back": None}
    if not managed(c) or (not bootstrap and not managed(old)):
        raise ValueError("unmanaged proxy configuration")
    front, back = ports(c)
    if not bootstrap and front != ports(old)[0]:
        raise ValueError("refusing to change the live listener port")
    if (bootstrap and listening(front)) or (c["back"] and not old["back"] and listening(back)):
        return False
    validate(c)
    save(PENDING, {"baseline": old, "previous": load(PREVIOUS, None)})
    try:
        install(c, force)
        if ready(c):
            for pause in (0.55, 1.3):
                time.sleep(pause)
                if required and required <= reachable(live(front)):
                    if old["front"] and old != c:
                        save(PREVIOUS, old)
                    PENDING.unlink()
                    return True
    except (OSError, RuntimeError, sp.SubprocessError):
        pass
    recover()
    return False


def unpack(c: dict) -> dict:
    n = c["front"]["outbounds"][0]
    if n["type"] == "socks":
        return {"type": "xray", "tag": n["tag"], "outbound": c["back"]["outbounds"][0]}
    return n


def managed(c: dict) -> bool:
    """Only alter the original loopback pair; leave custom route/TUN files alone."""
    try:
        n = unpack(c)
        if n["type"] not in {"vless", "xray"}:
            return False
        front, back = ports(c)
        if any(type(port) is not int or not 1 <= port <= 65535 for port in (front, back)) or front == back:
            return False
        expected = pair(n, front, back)
        if "dns" not in c["front"]:
            expected["front"].pop("dns", None)
            expected["front"]["route"].pop("default_domain_resolver", None)
        return expected == c
    except (AttributeError, IndexError, KeyError, TypeError):
        return False
