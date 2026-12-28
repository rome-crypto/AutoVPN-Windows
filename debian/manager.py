import argparse
import contextlib
import fcntl
import io
import json
import os
import re
import socket
import subprocess as sp
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import runtime as rt
import diagnostics
from health import URLS, available
from policy import Policy, incidents, read_policy, targets
from profiles import CFG, D, XRAYCFG, download, load, save

STATE = D / "stats.json"
SOURCES = D / "subscriptions.json"
RESCUE = Path.home() / ".local/state/vpn-rescue"
PHONE_SOCKET = Path("/run/phone-control.sock")
PHONE_LIMIT = 48 * 1024
COOLDOWN = 300
VERSION = "0.1.0"
HISTORY_LIMIT = 240


def event(name: str, **fields) -> None:
    print(json.dumps(dict(event=name, **fields)), flush=True)


def nodes_from(groups: list) -> dict:
    return {n["tag"]: n for group in groups for n in group}


def stats_for(report: dict, healthy: set) -> dict:
    return {name: asdict(result) | {"reachable": name in healthy, "status": result.status}
            for name, result in report.items()}


def record(stats: dict, key: str, report: dict, healthy: set | None = None) -> None:
    healthy = available(report) if healthy is None else healthy
    h = stats.setdefault(key, {})
    latencies = [report[name].ms for name in healthy if report[name].ms is not None]
    h["at"] = time.time()
    h["services"] = stats_for(report, healthy)
    h["coverage"] = len(healthy)
    h["ms"] = round(sum(latencies) / len(latencies)) if latencies else None
    failure = 1 - len(healthy) / len(URLS)
    h["errors"] = 0.8 * h.get("errors", 0) + 0.2 * failure
    if h["ms"] is not None:
        h["avg"] = 0.7 * h.get("avg", h["ms"]) + 0.3 * h["ms"]


def score(h: dict, policy: Policy = Policy()) -> tuple:
    services = h.get("services", {})
    coverage = (policy.coverage(k for k, v in services.items() if v["reachable"])
                if services else h.get("coverage", int(h.get("ms") is not None)))
    return (-coverage, h.get("avg", 1500) + 3000 * h.get("errors", 0))


def improves(candidate: set, current: set, protected: set = frozenset()) -> bool:
    return "internet" in candidate and candidate > current and candidate >= protected


def display_tag(tag: str) -> str:
    return tag if re.fullmatch(r"(?:vpn|xr|xhttp)-[0-9a-f]{16}", tag) else "unmanaged"


def show_report(reports: dict) -> None:
    for scheme, report in reports.items():
        for name, result in report.items():
            print(f"{scheme:5} {name:8} {result['state']:16} "
                  f"HTTP {result['http'] or '-'}  {result['ms'] if result['ms'] is not None else '-'} ms")


def show(s: dict, nodes: dict, key: str, detail: bool, policy: Policy) -> None:
    print("Selected:", display_tag(key) if key else "none")
    print("Proxy:", s.get("status", "unknown"))
    if s.get("checked"):
        print("Checked:", time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(s["checked"])))
    show_report(s.get("probes", {}))
    for index, _ in enumerate(load(SOURCES, [])):
        size = len(load(D / f"cache-{index}.json", []))
        status = "retry scheduled" if s.get(f"retry{index}") else "ready" if size else "pending"
        print(f"Source {index + 1}: {size} servers, {status}")
    if detail:
        stats = s.get("history", {})
        for tag in sorted(nodes, key=lambda tag: (score(stats.get(tag, {}), policy), tag)):
            h = stats.get(tag, {})
            services = " ".join(f"{n}={r['state']}" for n, r in h.get("services", {}).items())
            print("*" if key == tag else " ", display_tag(tag), h.get("ms"), "ms",
                  round(100 * h.get("errors", 0)), "% EWMA", services)


def save_reports(state: dict, reports: dict) -> set:
    result = rt.reachable(reports)
    status = "OK" if result == set(URLS) else "DEGRADED" if result else "DOWN"
    failures = {scheme: {name: r.state for name, r in report.items() if not r.reachable}
                for scheme, report in reports.items()}
    if status != state.get("status") or state.get("probe_failures") != failures:
        event("health", status=status, failures=failures)
    state.update(status=status, health_status={"OK": "HEALTHY", "DOWN": "UNAVAILABLE",
                                               "DEGRADED": "DEGRADED"}[status], checked=time.time(), probes={
        scheme: stats_for(report, available(report)) for scheme, report in reports.items()
    }, probe_failures=failures)
    sample = {scheme: {name: [r.reachable, r.ms] for name, r in report.items()}
              for scheme, report in reports.items()}
    state["samples"] = (state.get("samples", []) + [{"at": state["checked"], "probes": sample}])[-HISTORY_LIMIT:]
    return result


def phone_request(action: str, routes: dict | None = None) -> int:
    request = {"action": action}
    if routes is not None:
        request["routes"] = routes
    data = (json.dumps(request) + "\n").encode()
    if len(data) > PHONE_LIMIT:
        event("exit_request_too_large")
        return 1
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(90)
            connection.connect(str(PHONE_SOCKET))
            connection.sendall(data)
            with connection.makefile("rb") as stream:
                reply = stream.readline(PHONE_LIMIT + 1)
        if len(reply) > PHONE_LIMIT or not reply.endswith(b"\n"):
            raise ValueError("invalid controller reply")
        ok = json.loads(reply).get("ok") is True
    except (OSError, ValueError, AttributeError):
        event("exit_status_unknown")
        return 1
    event("exit", action=action, ok=ok)
    return int(not ok)


def print_checks(items):
    for name, result in items.items():
        extra = " ".join(f"{key}={value}" for key, value in result.items() if key != "status" and value is not None)
        print(f"{name}: {result['status']} {extra}".rstrip())


def doctor(json_output=False) -> int:
    port, backend = rt.ports(rt.snapshot())
    with ThreadPoolExecutor(3) as pool:
        jobs = {"services": pool.submit(diagnostics.platform, port),
                "transport": pool.submit(diagnostics.extended, port),
                "probes": pool.submit(rt.live, port)}
        data = {name: future.result() for name, future in jobs.items()}
    checks = {
        "sing-box": rt.ctl("is-active", "sing-box"),
        "manager timer": rt.ctl("is-active", "vpn-manager.timer"),
        "proxy config": CFG.exists() and rt.check(CFG, False),
        "private permissions": all(not p.stat().st_mode & 0o077 for p in (D, CFG, *D.glob("*.json")) if p.exists()),
        "linger": diagnostics.command("loginctl", "show-user", str(os.getuid()), "-p", "Linger", "--value") == "yes",
        "no pending transaction": not rt.PENDING.exists(),
    }
    if XRAYCFG.exists():
        checks["Xray"] = rt.check(XRAYCFG, True) and rt.ctl("is-active", "vpn-xray")
    if data["services"]["opencode_service"]["unit_state"] == "active":
        checks["OpenCode API and proxy"] = data["services"]["opencode_api"]["status"] == "HEALTHY"
    if (RESCUE / "cores.sha256").exists():
        checks["core checksums"] = sp.run(
            ["sha256sum", "-c", RESCUE / "cores.sha256"], cwd=Path.home(),
            capture_output=True, timeout=8,
        ).returncode == 0
    reports = data["probes"]
    data.update(local=checks, ports={"proxy": port, "xray_if_used": backend},
                probes={scheme: stats_for(report, available(report)) for scheme, report in reports.items()})
    if json_output:
        print(json.dumps(data))
    else:
        for name, ok in checks.items():
            print(name, "OK" if ok else "FAIL")
        print_checks(data["services"])
        print_checks(data["transport"])
        show_report(data["probes"])
    return int(not all(checks.values()) or not read_policy().required <= rt.reachable(reports))


def metrics(state):
    groups = {}
    samples = state.get("samples", [])
    for sample in samples:
        for scheme, report in sample["probes"].items():
            for name, observation in report.items():
                groups.setdefault(f"{scheme}.{name}", []).append(observation)
    result = {}
    for key, observations in groups.items():
        count = len(observations)
        delays = [ms for reachable, ms in observations if reachable and ms is not None]
        result[key] = {"samples": count, "percent": round(100 * sum(up for up, _ in observations) / count, 2),
                       "mean_ms": round(sum(delays) / len(delays)) if delays else None}
    return {"start": samples[0]["at"] if samples else None, "services": result}


def scan(nodes: dict, stats: dict) -> dict:
    with ThreadPoolExecutor(4) as pool:
        reports = dict(zip(nodes, pool.map(rt.test, nodes.values())))
    for key, report in reports.items():
        record(stats, key, report)
    return reports


def failover(s: dict, nodes: dict, stats: dict, key: str, current: set, tested: dict,
             policy: Policy = Policy(), confirmed: set | None = None) -> bool:
    now = time.time()
    eligible = {tag for tag in nodes.keys() - {key} if now >= stats.get(tag, {}).get("retest_after", 0)}
    keys = sorted(
        eligible - tested.keys(),
        key=lambda tag: (now - stats.get(tag, {}).get("at", 0) < COOLDOWN,
                         score(stats.get(tag, {}), policy), tag),
    )
    tested.update(scan({tag: nodes[tag] for tag in keys[:4]}, stats))
    candidates = sorted(
        (tag for tag in tested.keys() & eligible
         if improves(available(tested[tag]), current & policy.required)),
        key=lambda tag: (score(stats[tag], policy), tag),
    )
    if not candidates:
        return False
    # The current node may have recovered while we were staging candidates.
    # Preserve services reachable on either protocol even if its other protocol failed.
    protected = current & policy.required
    if key:
        fresh = rt.live()
        current = rt.reachable(fresh) & policy.required
        protected |= (available(fresh["socks"]) | available(fresh["http"])) & policy.required
        confirmed = (confirmed or set()) & targets(fresh, policy)
    for tag in candidates:
        required = available(tested[tag])
        if (improves(required, current, protected)
                and (not key or (required - current) & confirmed)):
            s["switch_after"] = time.time() + policy.cooldown
            save(STATE, s)
            ok = rt.apply(rt.pair(nodes[tag], *rt.ports(rt.snapshot())), required)
            if not ok:
                stats[tag]["retest_after"] = time.time() + 3 * policy.cooldown
            event("switch" if ok else "reverted", server=display_tag(tag))
            return ok
    return False


def refresh(s: dict, groups: list, indices: list, stats: dict) -> dict:
    urls = load(SOURCES, [])
    now = time.time()
    with ThreadPoolExecutor(2) as pool:
        fresh = dict(zip(indices, pool.map(download, [urls[i] for i in indices])))
    # Leave unchanged subscriptions alone; the live check and failover samples
    # maintain server history without probing the whole list every hour.
    candidates = nodes_from([g for i, g in fresh.items() if g != groups[i]])
    tested = scan(candidates, stats)
    for i, group in fresh.items():
        j = str(i)
        ok = bool(group) and (group == groups[i] or any(
            "internet" in available(tested[n["tag"]]) for n in group
        ))
        if ok:
            if group != groups[i]:
                save(D / f"cache-{i}.json", group)
                groups[i] = group
            s["last" + j] = now
        s["retry" + j] = 0 if ok else min(5, s.get("retry" + j, 0) + 1)
        s["next" + j] = now + (3600 if ok else 60 * 2 ** s["retry" + j])
        event("source", index=i + 1, imported=len(group), accepted=ok)
    return tested


def run(cmd: str, json_output=False) -> int:
    if cmd == "logs":
        result = sp.run(
            ["journalctl", "--user", "-u", "vpn-manager", "-n", "40", "--no-pager",
             "-o", "cat", "--grep", '^\\{"event":'],
            timeout=10, capture_output=json_output, text=True,
        )
        if json_output:
            print(json.dumps({"events": [json.loads(line) for line in result.stdout.splitlines()],
                              "exit_code": result.returncode}))
        return result.returncode
    if cmd == "doctor":
        return doctor(json_output)
    if cmd == "version":
        print(json.dumps({"version": VERSION}) if json_output else VERSION)
        return 0
    if cmd == "services":
        results = diagnostics.platform(rt.ports(rt.snapshot())[0])
        print(json.dumps(results)) if json_output else print_checks(results)
        return 0
    if cmd == "metrics":
        results = metrics(load(STATE, {}))
        if json_output:
            print(json.dumps(results))
        else:
            for name, stats in results["services"].items():
                print(f"{name}: {stats['percent']}% reachable; {stats['mean_ms']} ms; {stats['samples']} samples")
        return 0
    with open(D / "lock", "a") as lock:
        write = cmd not in {"status", "servers", "test"}
        try:
            fcntl.flock(lock, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            event("busy")
            return 0 if cmd == "tick" else 75
        return locked(cmd, write, json_output)


def locked(cmd: str, write: bool, json_output=False) -> int:
    if write:
        rt.recover()
    s = load(STATE, {})
    policy = read_policy()
    stats = s.setdefault("history", {})
    now = time.time()
    if cmd == "tick" and now < s.get("due", 0) <= now + COOLDOWN:
        return 0
    groups = [load(D / f"cache-{i}.json", []) for i, _ in enumerate(load(SOURCES, []))]
    nodes = nodes_from(groups)
    configs = rt.snapshot()
    managed = rt.managed(configs)
    key = rt.unpack(configs)["tag"] if managed else ""
    if cmd in {"status", "servers"}:
        if json_output:
            print(json.dumps({"selected": display_tag(key) if key else None, "status": s.get("health_status", "UNKNOWN"),
                              "probes": s.get("probes", {}), "checked": s.get("checked"),
                              "servers": [{"id": display_tag(tag), **stats.get(tag, {})}
                                          for tag in sorted(nodes, key=lambda tag: (score(stats.get(tag, {}), policy), tag))]
                              if cmd == "servers" else []}))
        else:
            show(s, nodes, key, cmd == "servers", policy)
        return 0
    if cmd == "test":
        reports = rt.live()
        if json_output:
            with contextlib.redirect_stdout(io.StringIO()):
                current = save_reports(s, reports)
        else:
            current = save_reports(s, reports)
        scan(nodes, stats)
        if json_output:
            print(json.dumps({"probes": s["probes"], "servers": [
                {"id": display_tag(tag), **stats.get(tag, {})} for tag in nodes]}))
        else:
            show(s, nodes, key, True, policy)
        return int(not policy.required <= current)
    if not managed and (configs["front"] is not None or configs["back"] is not None):
        event("unmanaged_config")
        return 1
    if cmd in {"restart", "rollback"}:
        target = configs if cmd == "restart" else load(rt.PREVIOUS, {})
        if not rt.managed(target):
            event("preflight_failed")
            return 1
        required = available(rt.test(rt.unpack(target)))
        if "internet" not in required:
            event("preflight_failed")
            return 1
        ok = rt.apply(target, required, force=True)
        event(cmd, ok=ok)
        if ok:
            s.update(switch_after=time.time() + policy.cooldown, failures=0, due=0, incidents={})
            save(STATE, s)
        return int(not ok)

    if cmd == "tick" and not managed and now >= s.get("switch_after", 0):
        verified = load(D / "verified.json", {})
        if rt.managed(verified) and not rt.ctl("is-active", "sing-box"):
            required = available(rt.test(rt.unpack(verified)))
            if policy.required <= required:
                s["switch_after"] = now + policy.cooldown
                save(STATE, s)
                if rt.apply(verified, required):
                    managed = True
                    key = rt.unpack(verified)["tag"]
                    event("verified_pair_restored")
    reports = rt.live() if managed else {"socks": {}, "http": {}}
    current = rt.reachable(reports)
    indices = [
        i for i in range(len(groups))
        if cmd == "refresh" or now >= s.get("next" + str(i), 0)
    ]
    tested = refresh(s, groups, indices, stats) if indices else {}
    nodes = nodes_from(groups)
    bootstrap = not managed and cmd == "refresh"
    prior = s.get("incidents", {})
    observed = incidents(prior, reports, policy)
    confirmed = {name for name, count in observed.items() if count >= policy.confirmations}
    if bootstrap or (managed and confirmed and now >= s.get("switch_after", 0)):
        if failover(s, nodes, stats, key, current.copy(), tested, policy, confirmed):
            managed = True
            key = rt.unpack(rt.snapshot())["tag"]
            reports = rt.live()
            observed = {}
    current = save_reports(s, reports)
    if key:
        record(stats, key, reports["http"], current)
    if managed and policy.required <= current:
        verified = rt.snapshot()
        if verified != load(D / "verified.json", None):
            save(D / "verified.json", verified)
    failures = min(5, max(observed.values(), default=0))
    wait = 40 if not failures else min(COOLDOWN, 10 * 2**failures)
    s.update(failures=failures, due=time.time() + wait, incidents=observed)
    s["history"] = {tag: value for tag, value in stats.items() if tag in nodes or tag == key}
    save(STATE, s)
    return int(cmd == "refresh" and (not managed or any(s["retry" + str(i)] for i in indices)))


def main() -> int:
    parser = argparse.ArgumentParser(prog="vpnctl")
    parser.add_argument("--json", action="store_true", help="emit a JSON object")
    parser.add_argument("command", nargs="?", default="tick",
                        choices="status doctor test servers refresh restart rollback logs services metrics version tick proxy exit".split())
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command == "exit":
        if args.args in ([], ["status"]):
            return run("services", args.json)
        if len(args.args) == 1 and args.args[0] in {"on", "off", "restart"}:
            return phone_request("Exit " + args.args[0])
        if len(args.args) == 2 and args.args[0] == "routes":
            try:
                with open(args.args[1], "rb") as file:
                    routes = json.loads(file.read(PHONE_LIMIT + 1))
                if not isinstance(routes, dict):
                    raise ValueError("invalid routes")
            except (OSError, ValueError):
                event("exit_routes_invalid")
                return 1
            return phone_request("Routes", routes)
        parser.error("exit status|on|off|restart|routes FILE")
    if args.command == "proxy":
        if not args.args:
            parser.error("proxy requires a command (e.g. vpnctl proxy opencode)")
        port = rt.ports(rt.snapshot())[0]
        proxy = f"http://127.0.0.1:{port}"
        extras = [os.environ[k] for k in ("NO_PROXY", "no_proxy") if os.environ.get(k)]
        bypass = ",".join(["localhost,127.0.0.1,::1,.local,.ts.net", *extras])
        env = os.environ | {k: proxy for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                                               "http_proxy", "https_proxy", "all_proxy")}
        env.update(NO_PROXY=bypass, no_proxy=bypass)
        os.execvpe(args.args[0], args.args, env)
    if args.args == ["--json"]:
        args.json = True
    elif args.args:
        parser.error("unexpected arguments")
    try:
        if args.json and args.command in {"tick", "refresh", "restart", "rollback"}:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = run(args.command)
            print(json.dumps({"events": [json.loads(line) for line in output.getvalue().splitlines()],
                              "exit_code": result}))
            return result
        return run(args.command, args.json)
    except Exception as exc:
        event("error", kind=type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
