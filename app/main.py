import ctypes
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

from manager import DIRECT, FLAGS, SOURCES, D, Manager, load, save
from PIL import Image, ImageDraw
from pystray import Icon, Menu
from pystray import MenuItem as Item

LOG = D / "manager.log"
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.CreateJobObjectW.restype = ctypes.c_void_p
kernel.CreateMutexW.restype = ctypes.c_void_p


def guard():
    mutex = kernel.CreateMutexW(None, False, "Local\\AutoVPN11")
    if not mutex or ctypes.get_last_error() == 183:
        sys.exit(0)
    # KILL_ON_JOB_CLOSE: Windows closes both VPN cores after a forced exit.
    job = ctypes.c_void_p(kernel.CreateJobObjectW(None, None))
    limits = (ctypes.c_uint32 * 36)()
    limits[4] = 0x2000
    if not kernel.SetInformationJobObject(job, 9, limits, ctypes.sizeof(limits)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel.AssignProcessToJobObject(job, ctypes.c_void_p(-1)):
        raise ctypes.WinError(ctypes.get_last_error())


def badge(active):
    img = Image.new("RGBA", (64, 64))
    d = ImageDraw.Draw(img)
    d.ellipse((1, 1, 62, 62), fill="#00976a" if active else "#54647a")
    d.line([(15, 17), (32, 48), (49, 17)], fill="white", width=8)
    return img


def message(text):
    ctypes.windll.user32.MessageBoxW(None, text, "AutoVPN", 0x10040)


def edit(path):
    subprocess.Popen([str(SYSTEM / "notepad.exe"), str(path)])


def import_file():
    script = """
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.OpenFileDialog
$f.Filter = 'JSON / TXT|*.json;*.txt'
if ($f.ShowDialog() -eq 'OK') {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    [Console]::Write($f.FileName)
}
"""
    out = subprocess.check_output(
        [
            str(SYSTEM / "WindowsPowerShell/v1.0/powershell.exe"),
            "-NoProfile",
            "-STA",
            "-Command",
            script,
        ],
        creationflags=FLAGS,
    )
    if not out:
        return
    try:
        text = Path(out.decode()).read_text(encoding="utf-8-sig").strip()
        urls = json.loads(text) if text.startswith("[") else text.splitlines()
        if not urls or not all(
            isinstance(s, str) and s.startswith("https://") for s in urls
        ):
            raise ValueError()
        save(SOURCES, list(dict.fromkeys(urls)))
        m.enabled = True
        refresh()
    except (ValueError, OSError):
        message("Нужен JSON-массив ссылок или TXT с одной HTTPS-ссылкой на строку.")


def refresh():
    m.refresh = True
    m.wake.set()


def choose(key):
    def run():
        m.manual = key
        m.enabled = True
        m.scan = True
        m.wake.set()

    return run


def toggle():
    m.enabled = not m.enabled
    m.scan = True
    m.wake.set()


def label(n):
    tag = n["tag"]
    result = m.results.get(tag)
    name = n.get("_label") or n["server"]
    return f"{name} · {result[1]} мс" if result else name


def servers():
    return [
        Item(label(n), choose(k), checked=lambda item, key=k: m.manual == key)
        for k, n in m.nodes.items()
    ]


def startup(toggle=False):
    # Keep manual launch from the Start menu available when logon is disabled.
    script = """
    $ErrorActionPreference = 'Stop'
    $t = Get-ScheduledTask -TaskPath '\\' -TaskName AutoVPN11
    $trigger = $t.Triggers[0]
    """
    if toggle:
        script += """
        $trigger.Enabled = -not $trigger.Enabled
        Set-ScheduledTask -TaskName AutoVPN11 -TaskPath '\\' -Trigger $trigger | Out-Null
        $t = Get-ScheduledTask -TaskPath '\\' -TaskName AutoVPN11
        """
    script += "[Console]::Write([int]($t.Settings.Enabled -and $t.Triggers[0].Enabled))"
    try:
        result = subprocess.check_output(
            [
                str(SYSTEM / "WindowsPowerShell/v1.0/powershell.exe"),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            stderr=subprocess.DEVNULL,
            creationflags=FLAGS,
            timeout=12,
        ).strip()
        return {b"1": True, b"0": False}.get(result)
    except (OSError, subprocess.SubprocessError):
        return None


def toggle_startup():
    state = startup(True)
    if state is None or state == m.autostart:
        message("Проверьте задание AutoVPN11 в Планировщике заданий.")
    m.autostart = state


def quit_app(icon):
    m.stop.set()
    m.wake.set()
    icon.stop()


def setup(icon):
    icon.visible = True

    def update():
        icon.icon = badge(bool(m.active))
        icon.title = ("AutoVPN · " + (label(m.active) if m.active else m.message))[:60]
        icon.update_menu()

    if not load(SOURCES, []):
        message(
            "Выберите subscriptions.json или TXT со ссылками на подписки. Позже это можно сделать через значок V в трее."
        )
        import_file()
    m.run(update)


def main():
    guard()
    if not DIRECT.exists():
        save(DIRECT, [])
    if not SOURCES.exists():
        save(SOURCES, [])
    if "--smoke" in sys.argv:
        import engine
        import profiles
        import routes

        node = profiles.parse(
            "vless://00000000-0000-4000-8000-000000000001@vpn.example.org:443?security=tls"
        )
        c = routes.tunnel(engine.pair(node)["front"])
        save(D / "check.json", c)
        assert engine.check(D / "check.json", False)
        with engine.core(D, engine.pair(node, engine.free())["front"], False):
            badge(True)
        return
    m.autostart = startup()
    menu = Menu(
        Item(lambda _: m.message, None, enabled=False),
        Item(
            lambda _: label(m.active) if m.active else "Нет подключения",
            None,
            enabled=False,
        ),
        Item(
            lambda _: (
                f"Доступно: {sum(map(bool, m.results.values()))} / {len(m.nodes)}"
            ),
            None,
            enabled=False,
        ),
        Menu.SEPARATOR,
        Item(lambda _: "Выключить VPN" if m.enabled else "Включить VPN", toggle),
        Item("Выбрать лучший сервер", choose(None), checked=lambda _: m.manual is None),
        Item("Выбрать вручную", Menu(servers)),
        Item("Обновить подписки", refresh),
        Item("Импорт подписок (заменить)", import_file),
        Item("Редактировать подписки", lambda: edit(SOURCES)),
        Item("Прямые домены и IP", lambda: edit(DIRECT)),
        Item(
            lambda _: (
                "Автозапуск при входе"
                if m.autostart is not None
                else "Автозапуск: проверить задание"
            ),
            toggle_startup,
            checked=lambda _: bool(m.autostart),
        ),
        Item("Журнал", lambda: edit(LOG)),
        Item("Выход", quit_app),
    )
    Icon("AutoVPN", badge(False), "AutoVPN", menu).run(setup)


if __name__ == "__main__":
    from logging.handlers import RotatingFileHandler

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(message)s",
        handlers=[
            RotatingFileHandler(LOG, maxBytes=500000, backupCount=1, encoding="utf-8")
        ],
    )
    m = Manager()
    try:
        main()
    except Exception as exc:
        logging.getLogger(__name__).error("Запуск: %s", type(exc).__name__)
        if "--smoke" not in sys.argv:
            message("Ошибка запуска: " + type(exc).__name__)
        raise
