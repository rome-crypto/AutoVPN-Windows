import contextlib
import hashlib
import logging
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from statistics import median

import engine
from profiles import CURL, FLAGS, SING, D, atomic, download, load, safe, save
from routes import SETS, tunnel

SOURCES = D / "subscriptions.json"
DIRECT = D / "direct.json"


def sources():
    urls = load(SOURCES, None)
    if not isinstance(urls, list) or not all(
        isinstance(u, str) and u.startswith("https://") for u in urls
    ):
        raise ValueError("subscriptions")
    return list(dict.fromkeys(urls))


def cache(url):
    return D / (hashlib.sha256(url.encode()).hexdigest() + ".json")


def update_rules():
    for name in SETS:
        path = D / (name + ".srs")
        if path.exists() and time.time() - path.stat().st_mtime < 86400:
            continue
        url = f"https://raw.githubusercontent.com/SagerNet/sing-{name.split('-')[0]}/rule-set/{name}.srs"
        r = subprocess.run(
            [CURL, "-q", "-fsS", "--max-time", "15", "--max-filesize", "8000000", url],
            check=False,
            capture_output=True,
            creationflags=FLAGS,
        )
        if r.returncode or not r.stdout.startswith(b"SRS"):
            continue
        with tempfile.TemporaryDirectory(dir=D) as tmp:
            from pathlib import Path

            test = Path(tmp) / "rules.srs"
            test.write_bytes(r.stdout)
            if not subprocess.run(
                [
                    SING,
                    "rule-set",
                    "decompile",
                    str(test),
                    "-o",
                    str(test.with_suffix(".json")),
                ],
                check=False,
                capture_output=True,
                creationflags=FLAGS,
                timeout=15,
            ).returncode:
                atomic(path, r.stdout)


def probe(node):
    for general in (False, True):
        delay = engine.test(node, general)
        if delay is not None:
            return (general, round(delay * 1000))
    return None


def select(results, current, history, manual=None):
    def rank(key):
        samples = history[key]
        penalty = 500 * samples.count(None) / len(samples)
        return results[key][0], median(x for x in samples if x is not None) + penalty

    valid = [k for k in results if results[k] is not None]
    if manual in valid:
        return manual
    if not valid:
        return None
    best = min(valid, key=rank)
    if current in valid:
        old, ms = rank(current)
        tier, new = rank(best)
        if old == tier and new + max(120, ms * 0.2) >= ms:
            return current
    return best


class Manager:
    def __init__(self):
        self.message = "Запуск…"
        self.active = self.manual = None
        self.nodes = {}
        self.results = {}
        self.history = {}
        self.enabled = True
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.refresh = True
        self.scan = True
        self.stack = contextlib.ExitStack()
        self.procs = []
        self.next_scan = self.next_refresh = 0
        self.revision = None

    def disconnect(self):
        self.stack.close()
        self.active = None
        self.procs = []

    def connect(self, node):
        self.disconnect()
        try:
            folder = engine.Path(
                self.stack.enter_context(tempfile.TemporaryDirectory(dir=D))
            )
            c = engine.pair(node)
            tunnel(c["front"])
            safe(c)
            for key in ("back", "front"):
                if c[key]:
                    proc = self.stack.enter_context(
                        engine.core(folder, c[key], key == "back")
                    )
                    self.procs.append(proc)
            if engine.health() is None and engine.health(general=True) is None:
                raise ValueError("health")
            self.active = node
            self.revision = DIRECT.stat().st_mtime_ns
            logging.getLogger(__name__).info("Туннель подключён")
            return True
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            subprocess.SubprocessError,
        ) as exc:
            logging.getLogger(__name__).warning(
                "Не удалось запустить туннель: %s", type(exc).__name__
            )
            self.disconnect()
            return False

    def rescan(self, refresh):
        urls = sources()
        old = {u: load(cache(u), []) for u in urls}
        fresh = {}
        self.message = "Проверка серверов…"
        with ThreadPoolExecutor(4) as pool:
            if refresh:
                fresh = dict(zip(urls, pool.map(download, urls)))
            candidates = {
                n["tag"]: n for group in [*old.values(), *fresh.values()] for n in group
            }

            def check(node):
                if self.stop.is_set() or not self.enabled:
                    return None
                return probe(node)

            results = dict(zip(candidates, pool.map(check, candidates.values())))
        if self.stop.is_set() or not self.enabled:
            return
        retry = False
        for u, group in fresh.items():
            if any(results[n["tag"]] for n in group):
                save(cache(u), group)
                old[u] = group
            else:
                retry = True
        nodes = {n["tag"]: n for group in old.values() for n in group}
        self.nodes = nodes
        self.results = {k: results[k] for k in nodes}
        for k, res in self.results.items():
            self.history[k] = (self.history.get(k, []) + [res[1] if res else None])[-5:]
        logging.getLogger(__name__).info(
            "Подписок: %d, серверов: %d, доступны: %d",
            len(urls),
            len(nodes),
            sum(map(bool, self.results.values())),
        )
        if refresh:
            self.next_refresh = time.time() + (300 if retry else 3600)
        self.next_scan = time.time() + 900
        previous = self.active
        current = previous["tag"] if previous else None
        chosen = select(self.results, current, self.history, self.manual)
        if current and current not in nodes:
            self.disconnect()
            previous = None
        if chosen and (chosen != current or self.revision != DIRECT.stat().st_mtime_ns):
            remaining = dict(self.results)
            while chosen and self.enabled and not self.stop.is_set():
                if self.connect(nodes[chosen]):
                    break
                remaining.pop(chosen)
                if previous and previous["tag"] in remaining:
                    chosen = previous["tag"]
                else:
                    chosen = select(remaining, None, self.history)
        if not self.active:
            self.message = (
                "Нет соединения — проверьте журнал" if urls else "Добавьте подписки"
            )
            self.next_scan = time.time() + 60
        else:
            self.message = "Подключено"

    def run(self, notify):
        with ThreadPoolExecutor(1) as pool:
            rules = pool.submit(update_rules)
            try:
                while not self.stop.is_set():
                    self.wake.clear()
                    try:
                        if not self.enabled:
                            self.disconnect()
                            self.message = "VPN выключен"
                        else:
                            if self.active:
                                alive = all(p.poll() is None for p in self.procs)
                                delay = engine.health() if alive else None
                                if delay is None:
                                    if not alive or engine.health(general=True) is None:
                                        self.disconnect()
                                        self.scan = True
                                    elif not (
                                        self.results.get(self.active["tag"]) or (False,)
                                    )[0]:
                                        self.scan = True
                            refresh = self.refresh or time.time() >= self.next_refresh
                            if refresh or self.scan or time.time() >= self.next_scan:
                                self.refresh = self.scan = False
                                self.rescan(refresh)
                                if rules.done():
                                    rules = pool.submit(update_rules)
                    except (
                        OSError,
                        ValueError,
                        TypeError,
                        KeyError,
                        subprocess.SubprocessError,
                    ) as exc:
                        self.message = "Ошибка — проверьте настройки"
                        logging.getLogger(__name__).error(
                            "Ошибка проверки: %s", type(exc).__name__
                        )
                    notify()
                    self.wake.wait(30)
            finally:
                self.disconnect()
