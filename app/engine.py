import contextlib
import os
import socket
import subprocess as sp
import tempfile
import time
from copy import deepcopy
from pathlib import Path

from profiles import (
    CURL,
    FLAGS,
    PORT,
    SING,
    URL,
    XRAY,
    XRAYPORT,
    D,
    config,
    safe,
    save,
    xconfig,
)


def health(port: int = PORT, http: bool = False, general: bool = False) -> float | None:
    scheme = "http" if http else "socks5h"
    try:
        r = sp.run(
            [
                CURL,
                "-q",
                "-s",
                "--noproxy",
                "",
                "--max-time",
                "8",
                "-x",
                f"{scheme}://127.0.0.1:{port}",
                "-o",
                os.devnull,
                "-w",
                "%{http_code} %{time_total}",
                "https://www.gstatic.com/generate_204" if general else URL,
            ],
            check=False,
            capture_output=True,
            creationflags=FLAGS,
            text=True,
            timeout=10,
        )
        status, delay = r.stdout.split()
        if not r.returncode and status == ("204" if general else "401"):
            return float(delay)
    except (ValueError, sp.TimeoutExpired):
        pass
    return None


def pair(node: dict, port: int = PORT, backend: int = XRAYPORT) -> dict:
    node = deepcopy(node)
    node.pop("_label", None)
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


def check(path: Path, x: bool) -> bool:
    cmd = [XRAY, "run", "-test"] if x else [SING, "check"]
    return (
        sp.run(
            [*cmd, "-c", str(path)],
            check=False,
            capture_output=True,
            timeout=10,
            creationflags=FLAGS,
        ).returncode
        == 0
    )


def free() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def core(folder: Path, c: dict, x: bool):
    path = folder / ("x.json" if x else "s.json")
    save(path, c)
    if not check(path, x):
        raise ValueError("config")
    port = c["inbounds"][0]["port" if x else "listen_port"]
    proc = sp.Popen(
        [XRAY if x else SING, "run", "-c", str(path)],
        creationflags=FLAGS,
        cwd=folder,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    try:
        for _ in range(160):
            if proc.poll() is not None:
                raise ValueError("startup")
            with socket.socket() as s:
                s.settimeout(0.1)
                if not s.connect_ex(("127.0.0.1", port)):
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


def test(node: dict, general: bool = False) -> float | None:
    try:
        with tempfile.TemporaryDirectory(dir=D) as tmp, contextlib.ExitStack() as stack:
            folder = Path(tmp)
            port = free()
            backend = free()
            if backend == port:
                return None
            c = pair(node, port, backend)
            safe(c)
            procs = []
            if c["back"]:
                procs.append(stack.enter_context(core(folder, c["back"], True)))
            procs.append(stack.enter_context(core(folder, c["front"], False)))
            delay = health(port, general=general)
            if all(p.poll() is None for p in procs):
                return delay
    except (OSError, ValueError, sp.TimeoutExpired):
        pass
    return None
