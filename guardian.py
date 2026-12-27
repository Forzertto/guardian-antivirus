# -*- coding: utf-8 -*-
"""
Guardian — сторожевой монитор для Windows.
Что делает:
 1. Следит за автозапуском (реестр Run/RunOnce + папка автозагрузки).
    Новый элемент автозапуска -> сообщение + запись в лог + предложение заблокировать.
 2. Следит за процессами. Если процесс из чёрного списка запущен — убивает его.
 3. Следит за сетевыми соединениями процессов. Неизвестному процессу,
    выйдевшему в интернет, задается вопрос (в консоли).
 4. Пишет всё в guardian.log рядом со скриптом.

Требования: pip install psutil
Запуск: запускать с правами администратора (нужны для убиения процессов и реестра).
"""

import os
import sys
import time
import psutil
import winreg
from datetime import datetime
from tkinter import Tk, messagebox

# ---------------- НАСТРОЙКИ ----------------

# Процессы, которые убиваем сразу и без вопросов (примеры вредоносных/спуферов).
KILL_LIST = {
    "taskkill.exe",        # подделки под системные утилиты
    "regsvr32.exe",        # часто используется вредоносами для загрузки DLL
    "wscript.exe",         # исполнение .vbs — частый вектор заражения
    "mshta.exe",           # HTA-исполнение
}

# Пути, откуда точно не должен запускаться автозапуск (подозрительные каталоги).
SUSPICIOUS_PATHS = ["\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
                    "\\downloads\\", "\\$recycle.bin\\"]

LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guardian.log")

# Ключи реестра, которые вредоносы чаще всего используют для автозапуска.
RUN_KEYS = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]

STARTUP_FOLDERS = [
    os.path.join(os.environ.get("APPDATA", ""),
                 r"Microsoft\Windows\Start Menu\Programs\Startup"),
    os.path.join(os.environ.get("PROGRAMDATA", ""),
                 r"Microsoft\Windows\Start Menu\Programs\Startup"),
]

def log(msg):
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line)

def alert(text):
    """Неблокирующее окно-предупреждение (в отдельном потоке, чтобы не замирать)."""
    import threading
    def _show():
        root = Tk()
        root.withdraw()
        messagebox.showwarning("Guardian — тревога", text)
        root.destroy()
    threading.Thread(target=_show, daemon=True).start()

# ---------------- РЕЕСТР: автозапуск ----------------

def snapshot_run_keys():
    """Читает все значения из Run-ключей. Возвращает {(root, ключ, имя): путь}."""
    snap = {}
    for root, subkey in RUN_KEYS:
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    snap[(root, subkey, name)] = str(value)
                    i += 1
        except OSError:
            pass
    return snap

def delete_run_value(root, subkey, name):
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
        return True
    except OSError as e:
        log(f"Не удалось удалить {subkey}\\{name}: {e}")
        return False

def watch_autoruns():
    known = snapshot_run_keys()
    log(f"Снимок автозапуска: {len(known)} записей. Слежу за изменениями...")
    while True:
        time.sleep(5)
        current = snapshot_run_keys()
        for item, path in current.items():
            if item not in known:
                low = path.lower()
                dangerous = any(s in low for s in SUSPICIOUS_PATHS)
                log(f"НОВАЯ запись автозапуска: {item[2]} -> {path}"
                    + (" [ПОДОЗРИТЕЛЬНЫЙ ПУТЬ!]" if dangerous else ""))
                if dangerous:
                    alert(f"Обнаружен подозрительный автозапуск!\n\n"
                          f"{item[2]}\n{path}\n\n"
                          f"Запись будет удалена из реестра.")
                    if delete_run_value(*item):
                        log(f"Автозапуск {item[2]} заблокирован (удалён).")
                    else:
                        alert("Не удалось удалить запись — запустите Guardian от админа.")
                else:
                    answer = messagebox.askyesno(
                        "Guardian",
                        f"Новый автозапуск:\n\n{item[2]}\n{path}\n\nУдалить его?")
                    if answer and delete_run_value(*item):
                        log(f"Автозапуск {item[2]} удалён по решению пользователя.")
                    else:
                        log(f"Автозапуск {item[2]} разрешён пользователем.")
        known = current
        # новые файлы в папках автозагрузки
        for folder in STARTUP_FOLDERS:
            if not os.path.isdir(folder):
                continue
            for fname in os.listdir(folder):
                full = os.path.join(folder, fname)
                marker = full + ".guardian_seen"
                if not full.endswith(".guardian_seen") and not os.path.exists(marker):
                    log(f"Новый файл в автозагрузке: {full}")
                    if os.access(folder, os.W_OK):
                        open(marker, "w").close()
                    alert(f"В автозагрузке появился новый файл:\n{full}")

# ---------------- ПРОЦЕССЫ ----------------

def watch_processes():
    while True:
        for proc in psutil.process_iter(["name", "exe"]):
            try:
                name = (proc.info["name"] or "").lower()
                exe = (proc.info["exe"] or "").lower()
                if name in KILL_LIST:
                    log(f"УБИТ процесс из чёрного списка: {name} (PID {proc.pid})")
                    alert(f"Заблокирован подозрительный процесс:\n{name} (PID {proc.pid})")
                    proc.kill()
                if exe and any(s in exe for s in SUSPICIOUS_PATHS):
                    log(f"Процесс из временной папки: {name} (PID {proc.pid}) {exe}")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        time.sleep(3)

# ---------------- СЕТЬ ----------------

TRUSTED_NET = {"chrome", "msedge", "firefox", "explorer", "svchost",
               "python", "pythonw", "steam", "discord", "yandex", "browser"}

def watch_network():
    seen = set()
    while True:
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.raddr and conn.raddr.ip not in ("127.0.0.1", "::1"):
                    pid = conn.pid
                    if pid and (pid, conn.raddr.ip) not in seen:
                        try:
                            p = psutil.Process(pid)
                            pname = p.name().lower()
                        except psutil.NoSuchProcess:
                            pname = "?"
                        if not any(pname.startswith(t) for t in TRUSTED_NET):
                            log(f"ВНЕШНЕЕ соединение: {pname} (PID {pid}) "
                                f"-> {conn.raddr.ip}:{conn.raddr.port} [{conn.status}]")
                        seen.add((pid, conn.raddr.ip))
        except psutil.AccessDenied:
            pass
        time.sleep(5)

# ---------------- ЗАПУСК ----------------

def main():
    log("Guardian запущен.")
    alert("Guardian включён.\nСлежу за автозапуском, процессами и сетью.")
    import threading
    threading.Thread(target=watch_autoruns, daemon=True).start()
    threading.Thread(target=watch_processes, daemon=True).start()
    threading.Thread(target=watch_network, daemon=True).start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log("Guardian остановлен пользователем.")

if __name__ == "__main__":
    if os.name != "nt":
        print("Программа рассчитана на Windows (реестр, автозагрузка).")
        sys.exit(1)
    main()
