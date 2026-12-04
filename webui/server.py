#!/usr/bin/env python3
"""Small, local-only control panel for zapret2.

The HTTP API deliberately exposes a short allow-list of operations. It never
accepts a command line, shell fragment, executable path, or arbitrary strategy
from the browser.
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 8192
MAX_LOG_LINES = 160

DEFAULT_SETTINGS = {
    "domain": "rutracker.org",
    "scanLevel": "quick",
    "ipVersion": "4",
    "repeats": 1,
    "protocols": {
        "http": True,
        "tls12": True,
        "tls13": False,
        "quic": False,
    },
}

PROFILES = {
    "standard": {
        "title": "Стандартный",
        "description": "HTTP и TLS: базовый универсальный сетап проекта.",
    },
    "tls-multisplit": {
        "title": "TLS · мультиразделение",
        "description": "Отдельная стратегия для TLS-соединений на 443 порту.",
    },
    "http-multisplit": {
        "title": "HTTP · мультиразделение",
        "description": "Отдельная стратегия для незашифрованного HTTP на 80 порту.",
    },
    "quic-fake": {
        "title": "QUIC · фейковый пакет",
        "description": "Для HTTP/3 и QUIC на UDP 443; включайте при необходимости.",
    },
}

ALLOWED_SCAN_LEVELS = {"veryquick", "quick", "standard"}
ALLOWED_IP_VERSIONS = {"4", "6", "46"}
PROTOCOL_KEYS = {"http", "tls12", "tls13", "quic"}


def _config_path() -> Path:
    """Per-user settings location; never accept a browser-selected file path."""
    if os.name == "nt":
        return Path.home() / "AppData" / "Roaming" / "zapret2-ui" / "settings.json"
    return Path.home() / ".config" / "zapret2-ui" / "settings.json"


def normalize_domain(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Укажите домен для проверки.")
    raw = value.strip().rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in "/\\:@?#"):
        raise ValueError("Введите только домен или IPv4-адрес, без https:// и пути.")
    try:
        host = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Не удалось преобразовать домен в допустимый IDN.") from exc
    if len(host) > 253:
        raise ValueError("Домен слишком длинный.")
    labels = host.split(".")
    if not labels or any(
        not label
        or len(label) > 63
        or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
        for label in labels
    ):
        raise ValueError("Домен содержит недопустимые символы или пустую часть.")
    return host


def validate_settings(payload: object, current: dict | None = None) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("Настройки должны быть объектом JSON.")
    base = copy.deepcopy(current or DEFAULT_SETTINGS)
    allowed = {"domain", "scanLevel", "ipVersion", "repeats", "protocols"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError("В запросе есть неизвестные поля настроек.")

    if "domain" in payload:
        base["domain"] = normalize_domain(payload["domain"])
    if "scanLevel" in payload:
        level = payload["scanLevel"]
        if level not in ALLOWED_SCAN_LEVELS:
            raise ValueError("Уровень проверки должен быть veryquick, quick или standard.")
        base["scanLevel"] = level
    if "ipVersion" in payload:
        version = str(payload["ipVersion"])
        if version not in ALLOWED_IP_VERSIONS:
            raise ValueError("Версия IP должна быть 4, 6 или 46.")
        base["ipVersion"] = version
    if "repeats" in payload:
        repeats = payload["repeats"]
        if isinstance(repeats, bool) or not isinstance(repeats, int) or not 1 <= repeats <= 5:
            raise ValueError("Число повторов должно быть от 1 до 5.")
        base["repeats"] = repeats
    if "protocols" in payload:
        protocols = payload["protocols"]
        if not isinstance(protocols, dict) or set(protocols) - PROTOCOL_KEYS:
            raise ValueError("Проверьте выбранные протоколы.")
        merged = dict(base["protocols"])
        for key, enabled in protocols.items():
            if not isinstance(enabled, bool):
                raise ValueError("Переключатели протоколов должны иметь значение true или false.")
            merged[key] = enabled
        if not any(merged.values()):
            raise ValueError("Для автоподбора выберите хотя бы один протокол.")
        base["protocols"] = merged

    return base


def _is_loopback_host_header(host_header: str) -> bool:
    if not host_header or any(ch in host_header for ch in "\\/@"):
        return False
    try:
        parsed = urlsplit("http://" + host_header)
        hostname = parsed.hostname
        if not hostname or parsed.username or parsed.password:
            return False
        if hostname.lower().rstrip(".") == "localhost":
            return True
        return ipaddress.ip_address(hostname).is_loopback
    except (ValueError, TypeError):
        return False


def _is_loopback_bind(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)


def _sanitize_log_line(raw: str) -> str | None:
    line = _strip_ansi(raw).strip()
    if not line:
        return None
    # Keep the panel approachable and don't echo the CLI strategy syntax.
    if re.search(r"(?:^|\s)--(?:filter-|lua-|payload|wf-|new(?:\s|=)|qnum=|out-range|in-range)", line):
        if "SUMMARY" in line.upper():
            return "Проверка завершена, найденные варианты обрабатываются…"
        return None
    if re.match(r"^(?:cc|gcc|clang|make)(?:\s|\[)", line):
        return "Сборка исходников…"
    line = "".join(ch for ch in line if ch >= " " or ch == "\t")
    return line[:360] or None


class Controller:
    def __init__(self, demo: bool = False, config_path: Path | None = None):
        self.demo = demo
        self.config_path = config_path or _config_path()
        self._lock = threading.RLock()
        self._process: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._status = "stopped"
        self._phase = "idle"
        self._action: str | None = None
        self._selected_profile: str | None = None
        self._stop_requested = False
        self._windows_child_pid: int | None = None
        self._generation = 0
        self._logs: deque[dict[str, str]] = deque(maxlen=MAX_LOG_LINES)
        self._settings = self._load_settings()
        self._append_log("Панель готова. Выберите автоподбор или готовую стратегию.")
        if self.demo:
            self._append_log("ДЕМО-РЕЖИМ: действия показываются для предпросмотра и ничего не меняют в системе.")

    def _load_settings(self) -> dict:
        try:
            saved = json.loads(self.config_path.read_text(encoding="utf-8"))
            return validate_settings(saved)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return copy.deepcopy(DEFAULT_SETTINGS)

    def _save_settings(self, settings: dict) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.config_path.with_suffix(".tmp")
        temp.write_text(json.dumps(settings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        os.replace(temp, self.config_path)

    def _append_log(self, message: str) -> None:
        clean = _sanitize_log_line(message)
        if not clean:
            return
        with self._lock:
            self._logs.append({"time": datetime.now().astimezone().strftime("%H:%M:%S"), "text": clean})

    def _find_windows_binary(self) -> Path | None:
        candidates = [
            ROOT / "binaries" / "windows-x86_64" / "winws2.exe",
            ROOT / "binaries" / "windows-x86" / "winws2.exe",
            ROOT / "binaries" / "windows-x64" / "winws2.exe",
            ROOT / "binaries" / "windows-i386" / "winws2.exe",
            ROOT / "nfq2" / "winws2.exe",
            ROOT / "winws2.exe",
        ]
        for item in candidates:
            if item.is_file():
                return item
        binaries = ROOT / "binaries"
        if binaries.is_dir():
            try:
                return next(binaries.rglob("winws2.exe"), None)
            except OSError:
                return None
        return None

    @staticmethod
    def _is_admin() -> bool:
        if os.name == "nt":
            try:
                import ctypes
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except (AttributeError, OSError):
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    @staticmethod
    def _build_identity() -> tuple[int, int, str, str] | None:
        """Drop root before running make; the checkout may be user-writable."""
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            return None
        try:
            import pwd
            uid = int(os.environ.get("SUDO_UID", "0"))
            if uid <= 0:
                return None
            account = pwd.getpwuid(uid)
            gid = int(os.environ.get("SUDO_GID", str(account.pw_gid)))
            return uid, gid, account.pw_dir, account.pw_name
        except (ImportError, KeyError, OSError, ValueError):
            return None

    def capabilities(self) -> dict:
        if self.demo:
            return {
                "platform": "linux",
                "supported": True,
                "isAdmin": True,
                "canStart": True,
                "canBuild": True,
                "binaryReady": True,
                "missing": [],
            }

        if sys.platform.startswith("linux"):
            missing = []
            for command in ("bash", "nft", "curl"):
                if shutil.which(command) is None:
                    missing.append(command)
            binary = ROOT / "nfq2" / "nfqws2"
            binary_ready = binary.is_file() and os.access(binary, os.X_OK)
            has_make = shutil.which("make") is not None
            is_admin = self._is_admin()
            can_build = has_make and (not is_admin or self._build_identity() is not None)
            if not binary_ready and not has_make:
                missing.append("nfqws2 и make для сборки")
            elif not binary_ready and not can_build:
                missing.append("безопасная сборка от имени пользователя, владеющего checkout")
            if not is_admin:
                missing.append("права root")
            can_start = is_admin and not any(item in missing for item in ("bash", "nft", "curl")) and binary_ready
            return {
                "platform": "linux",
                "supported": True,
                "isAdmin": is_admin,
                "canStart": can_start,
                "canBuild": can_build,
                "binaryReady": binary_ready,
                "missing": missing,
            }

        if os.name == "nt":
            missing = []
            script = ROOT / "start.ps1"
            binary = self._find_windows_binary()
            powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
            if not script.is_file():
                missing.append("start.ps1")
            if binary is None:
                missing.append("winws2.exe (положите Windows-сборку в binaries/)")
            if powershell is None:
                missing.append("PowerShell")
            is_admin = self._is_admin()
            if not is_admin:
                missing.append("права администратора")
            can_start = is_admin and binary is not None and powershell is not None and script.is_file()
            return {
                "platform": "windows",
                "supported": True,
                "isAdmin": is_admin,
                "canStart": can_start,
                "canBuild": False,
                "binaryReady": binary is not None,
                "missing": missing,
            }

        return {
            "platform": sys.platform,
            "supported": False,
            "isAdmin": False,
            "canStart": False,
            "canBuild": False,
            "binaryReady": False,
            "missing": ["Панель управления поддерживает Linux и Windows."],
        }

    def state(self) -> dict:
        with self._lock:
            proc = self._process
            status = self._status
            phase = self._phase
            action = self._action
            selected = self._selected_profile
            logs = list(self._logs)
            settings = copy.deepcopy(self._settings)
            windows_pid = self._windows_child_pid
        if proc is not None and proc.poll() is not None:
            with self._lock:
                if self._process is proc and self._status not in {"stopped", "error", "stopping"}:
                    code = proc.returncode
                    if action == "build" and code == 0:
                        self._status, self._phase = "stopped", "ready"
                    elif code == 0:
                        self._status, self._phase = "stopped", "idle"
                    else:
                        self._status, self._phase = "error", "failed"
                    status, phase = self._status, self._phase
                    logs = list(self._logs)
        return {
            "status": status,
            "phase": phase,
            "action": action,
            "selectedProfile": selected,
            "settings": settings,
            "capabilities": self.capabilities(),
            "profiles": PROFILES,
            "logs": logs,
            "demo": self.demo,
            "hasWindowsChild": bool(windows_pid),
        }

    def update_settings(self, payload: object) -> dict:
        with self._lock:
            updated = validate_settings(payload, self._settings)
            if not self.demo:
                try:
                    self._save_settings(updated)
                except OSError as exc:
                    raise RuntimeError(f"Не удалось сохранить настройки: {exc}") from exc
            self._settings = updated
        self._append_log("Настройки сохранены — они будут использованы при следующем запуске.")
        return self.state()

    def _child_environment(self, settings: dict) -> dict[str, str]:
        allowed = {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"}
        if os.name == "nt":
            allowed |= {"SYSTEMROOT", "WINDIR", "USERPROFILE", "TEMP", "TMP", "PATHEXT", "COMSPEC"}
        env = {key: value for key, value in os.environ.items() if key in allowed}
        env.setdefault("PATH", os.defpath)
        env["ZAPRET2_UI"] = "1"
        env["DOMAIN"] = normalize_domain(settings["domain"])
        env["REPEATS"] = str(settings["repeats"])
        env["CANDIDATES"] = "5"
        env["SCANLEVEL"] = settings["scanLevel"]
        env["IPVS"] = settings["ipVersion"]
        env["ENABLE_HTTP"] = "1" if settings["protocols"]["http"] else "0"
        env["ENABLE_HTTPS_TLS12"] = "1" if settings["protocols"]["tls12"] else "0"
        env["ENABLE_HTTPS_TLS13"] = "1" if settings["protocols"]["tls13"] else "0"
        env["ENABLE_HTTP3"] = "1" if settings["protocols"]["quic"] else "0"
        env["PARALLEL"] = "0"
        env["SKIP_DNSCHECK"] = "1"
        return env

    def _command(self, kind: str, profile: str | None = None) -> list[str]:
        if kind == "build":
            if not sys.platform.startswith("linux"):
                raise RuntimeError("Сборка кнопкой сейчас доступна только в Linux.")
            make = shutil.which("make")
            if not make:
                raise RuntimeError("Не найден make. Установите инструменты сборки и попробуйте снова.")
            return [make, "-C", str(ROOT)]

        if sys.platform.startswith("linux"):
            script = ROOT / "start.sh"
            if not script.is_file():
                raise RuntimeError("Не найден start.sh в папке проекта.")
            if kind == "auto":
                return ["bash", str(script), "1"]
            if kind == "random":
                return ["bash", str(script), "2"]
            if kind == "profile" and profile in PROFILES:
                return ["bash", str(script), "profile", profile]
            raise ValueError("Неизвестный режим запуска.")

        if os.name == "nt":
            script = ROOT / "start.ps1"
            powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
            if not powershell or not script.is_file():
                raise RuntimeError("Не найден PowerShell или start.ps1.")
            if kind == "auto":
                return [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script), "1"]
            if kind == "random":
                return [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script), "2"]
            if kind == "profile" and profile in PROFILES:
                return [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script), "profile", profile]
            raise ValueError("Неизвестный режим запуска.")

        raise RuntimeError("Панель управления поддерживает Linux и Windows.")

    def _start_process(self, kind: str, profile: str | None = None) -> dict:
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                raise RuntimeError("Сначала остановите уже запущенную операцию.")
            if kind != "build":
                caps = self.capabilities()
                if not caps["canStart"]:
                    raise RuntimeError(self._capability_message(caps))
            elif not self.capabilities()["canBuild"]:
                raise RuntimeError("Сборка недоступна: нужен Linux и установленный make.")

            settings = copy.deepcopy(self._settings)
            command = self._command(kind, profile)
            env = self._child_environment(settings)
            popen_options = {}
            creationflags = 0
            if kind == "build" and os.name != "nt" and self._is_admin():
                identity = self._build_identity()
                if identity is None:
                    raise RuntimeError("Сборку можно запускать только от имени пользователя, владеющего checkout. Откройте панель через webui/run-ui.sh.")
                build_uid, build_gid, build_home, build_user = identity
                env["HOME"] = build_home
                env["USER"] = build_user
                env["LOGNAME"] = build_user
                popen_options.update(user=build_uid, group=build_gid, extra_groups=[])
            if os.name == "nt":
                creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.Popen(
                    command,
                    cwd=str(ROOT),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    env=env,
                    creationflags=creationflags,
                    **popen_options,
                )
            except OSError as exc:
                self._status, self._phase = "error", "failed"
                self._append_log(f"Не удалось запустить операцию: {exc}")
                raise RuntimeError(f"Не удалось запустить операцию: {exc}") from exc

            self._generation += 1
            generation = self._generation
            self._process = proc
            self._action = kind
            self._selected_profile = profile
            self._stop_requested = False
            self._windows_child_pid = None
            if kind == "build":
                self._status, self._phase = "building", "building"
                self._append_log("Начинаю сборку из исходников. Это может занять несколько минут.")
            elif kind in {"auto", "random"}:
                self._status, self._phase = "testing", "testing"
                label = "автоподбор" if kind == "auto" else "экспериментальный перебор"
                self._append_log(f"Запущен {label} для {settings['domain']}.")
            else:
                self._status, self._phase = "starting", "starting"
                self._append_log(f"Запускаю сетап «{PROFILES[profile]['title']}».")
            if not self.capabilities()["binaryReady"] and kind != "build":
                self._append_log("Движок не найден в папке проекта — мастер попробует собрать его автоматически.")
            self._reader = threading.Thread(target=self._read_process, args=(proc, generation, kind), daemon=True)
            self._reader.start()
            return self.state()

    @staticmethod
    def _capability_message(caps: dict) -> str:
        missing = caps.get("missing") or []
        if missing:
            return "Не выполнены требования: " + ", ".join(missing) + "."
        return "Запуск недоступен на этой платформе."

    def start(self, payload: object) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("Некорректный запрос запуска.")
        kind = payload.get("type")
        if kind not in {"auto", "random", "profile"}:
            raise ValueError("Выберите автоподбор, экспериментальный режим или готовый сетап.")
        profile = None
        if kind == "profile":
            profile = payload.get("profile")
            if not isinstance(profile, str) or profile not in PROFILES:
                raise ValueError("Выбран неизвестный готовый сетап.")

        if self.demo:
            return self._demo_start(kind, profile)
        return self._start_process(kind, profile)

    def build(self) -> dict:
        if self.demo:
            return self._demo_start("build", None)
        return self._start_process("build")

    def _demo_start(self, kind: str, profile: str | None) -> dict:
        with self._lock:
            if self._status in {"testing", "starting", "running", "building", "stopping"}:
                raise RuntimeError("Сначала остановите уже запущенную операцию.")
            self._generation += 1
            generation = self._generation
            self._action = kind
            self._selected_profile = profile
            if kind == "build":
                self._status, self._phase = "building", "building"
                self._append_log("Демо: имитация сборки, системные файлы не меняются.")
            elif kind in {"auto", "random"}:
                self._status, self._phase = "testing", "testing"
                self._append_log(f"Демо: проверяю варианты для {self._settings['domain']}.")
            else:
                self._status, self._phase = "starting", "starting"
                self._append_log(f"Демо: подготовлен сетап «{PROFILES[profile]['title']}».")
        threading.Thread(target=self._demo_worker, args=(generation, kind, profile), daemon=True).start()
        return self.state()

    def _demo_worker(self, generation: int, kind: str, profile: str | None) -> None:
        steps = [
            (1.1, "Проверяю доступность целевого сайта и варианты стратегии…"),
            (1.2, "Подобран наиболее подходящий вариант для этой проверки."),
            (1.0, "Демо: здесь приложение запустило бы выбранную стратегию."),
        ] if kind in {"auto", "random"} else [
            (1.0, "Проверяю конфигурацию и необходимые компоненты…"),
            (1.0, "Демо: сетап готов к работе; реальные правила не применялись."),
        ]
        if kind == "build":
            steps = [(1.2, "Демо: сборка завершена; бинарные файлы не создавались.")]
        for delay, message in steps:
            time.sleep(delay)
            with self._lock:
                if generation != self._generation or self._status == "stopped":
                    return
                self._append_log(message)
        with self._lock:
            if generation != self._generation:
                return
            if kind == "build":
                self._status, self._phase = "stopped", "ready"
            else:
                self._status, self._phase = "running", "running"

    def stop(self, wait: bool = False) -> dict:
        with self._lock:
            if self.demo:
                self._generation += 1
                if self._status in {"running", "testing", "starting", "building", "stopping"}:
                    self._status, self._phase = "stopped", "idle"
                    self._append_log("Демо-операция остановлена.")
                return self.state()
            proc = self._process
            if proc is None or proc.poll() is not None:
                if self._status not in {"error", "stopped"}:
                    self._status, self._phase = "stopped", "idle"
                return self.state()
            if self._status != "stopping":
                self._stop_requested = True
                self._status, self._phase = "stopping", "stopping"
                self._append_log("Останавливаю стратегию и очищаю правила, созданные этим запуском…")
        if wait:
            self._stop_worker(proc)
        else:
            threading.Thread(target=self._stop_worker, args=(proc,), daemon=True).start()
        return self.state()

    @staticmethod
    def _taskkill(pid: int) -> None:
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        candidate = Path(system_root) / "System32" / "taskkill.exe"
        taskkill = str(candidate) if candidate.is_file() else (shutil.which("taskkill.exe") or "taskkill.exe")
        try:
            subprocess.run(
                [taskkill, "/PID", str(pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError:
            pass

    def _stop_worker(self, proc: subprocess.Popen[str]) -> None:
        if os.name == "nt":
            with self._lock:
                child_pid = self._windows_child_pid
            if child_pid and child_pid > 0:
                self._taskkill(child_pid)
            self._taskkill(proc.pid)
            try:
                proc.wait(timeout=4)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        else:
            try:
                proc.terminate()
                proc.wait(timeout=7)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        with self._lock:
            if self._process is proc:
                self._status, self._phase = "stopped", "idle"
                self._windows_child_pid = None
                self._append_log("Работа остановлена.")

    def _read_process(self, proc: subprocess.Popen[str], generation: int, kind: str) -> None:
        stream = proc.stdout
        if stream is not None:
            try:
                for raw in stream:
                    line = _strip_ansi(raw).strip()
                    pid_match = re.fullmatch(r"ZAPRET2_UI_PID=(\d+)", line)
                    if pid_match:
                        with self._lock:
                            if generation == self._generation:
                                self._windows_child_pid = int(pid_match.group(1))
                        continue
                    clean = _sanitize_log_line(line)
                    if not clean:
                        continue
                    self._consume_line(clean, generation, kind)
            except (OSError, UnicodeError):
                pass
            finally:
                try:
                    stream.close()
                except OSError:
                    pass
        code = proc.wait()
        with self._lock:
            if generation != self._generation or self._process is not proc:
                return
            if self._stop_requested:
                self._status, self._phase = "stopped", "idle"
                self._windows_child_pid = None
                return
            if kind == "build" and code == 0:
                self._status, self._phase = "stopped", "ready"
                self._append_log("Сборка завершена. Можно запускать стратегии.")
            elif code == 0:
                self._status, self._phase = "stopped", "idle"
                self._append_log("Процесс завершился.")
            else:
                self._status, self._phase = "error", "failed"
                self._append_log(f"Операция завершилась с кодом {code}. Проверьте требования и журнал выше.")

    def _consume_line(self, line: str, generation: int, kind: str) -> None:
        with self._lock:
            if generation != self._generation or self._stop_requested:
                return
            low = line.lower()
            if "запускаю проверку" in low or "проверяю стандартную" in low or "кандидат" in low:
                if kind in {"auto", "random"}:
                    self._status, self._phase = "testing", "testing"
            if "выбрана рабочая стратегия" in low or "выбранная стратегия" in low:
                self._status, self._phase = "starting", "starting"
                self._append_log("Проверка нашла подходящую стратегию; запускаю её.")
                return
            if "запуск zapret2 с выбранной стратегией" in low or "winws2 запущен" in low or "✅ zapret2 работает" in line:
                self._status, self._phase = "running", "running"
                self._append_log("Стратегия запущена. Трафик обрабатывается локально.")
                return
            if kind == "build" and ("error:" in low or "ошибка" in low or "could not" in low):
                self._append_log(line)
                return
            self._append_log(line)

    def shutdown(self) -> None:
        self.stop(wait=True)


def _json_bytes(payload: object) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def make_handler(controller: Controller, demo: bool):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Zapret2LocalUI/1.0"
        sys_version = ""

        def log_message(self, fmt: str, *args) -> None:
            # Keep the console log concise and don't record browser paths or IPs.
            return

        def _send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            csp = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; object-src 'none'; base-uri 'none'"
            )
            if not demo:
                self.send_header("X-Frame-Options", "DENY")
                csp += "; frame-ancestors 'none'"
            self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _json(self, status: int, payload: object) -> None:
            self._send(status, _json_bytes(payload))

        def _host_is_allowed(self) -> bool:
            host = self.headers.get("Host", "")
            return True if demo else _is_loopback_host_header(host)

        def _origin_is_same(self) -> bool:
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if not origin or not host:
                return False
            try:
                parsed = urlsplit(origin)
            except ValueError:
                return False
            if parsed.scheme not in {"http", "https"} or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                return False
            if parsed.netloc.lower() != host.lower():
                return False
            fetch_site = self.headers.get("Sec-Fetch-Site", "")
            return fetch_site in {"", "same-origin"}

        def do_GET(self) -> None:  # noqa: N802
            if not self._host_is_allowed():
                self._json(403, {"error": "Панель принимает соединения только с локального адреса."})
                return
            path = urlsplit(self.path).path
            if path == "/api/state":
                self._json(200, controller.state())
                return
            static = {
                "/": "index.html",
                "/index.html": "index.html",
                "/app.js": "app.js",
                "/styles.css": "styles.css",
            }
            if path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return
            filename = static.get(path)
            if filename:
                try:
                    data = (STATIC_DIR / filename).read_bytes()
                except OSError:
                    self._json(404, {"error": "Файл интерфейса не найден."})
                    return
                content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
                if content_type.startswith("text/") or content_type in {"application/javascript"}:
                    content_type += "; charset=utf-8"
                self._send(200, data, content_type)
                return
            self._json(404, {"error": "Страница не найдена."})

        def do_POST(self) -> None:  # noqa: N802
            if not self._host_is_allowed() or not self._origin_is_same():
                self._json(403, {"error": "Запрос отклонён: ожидается same-origin обращение к локальной панели."})
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._json(415, {"error": "Ожидается JSON-запрос."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = MAX_BODY_BYTES + 1
            if length <= 0 or length > MAX_BODY_BYTES:
                self._json(413, {"error": "Размер запроса недопустим."})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._json(400, {"error": "Не удалось прочитать JSON."})
                return

            path = urlsplit(self.path).path
            try:
                if path == "/api/settings":
                    result = controller.update_settings(payload)
                elif path == "/api/start":
                    result = controller.start(payload)
                elif path == "/api/stop":
                    result = controller.stop()
                elif path == "/api/build":
                    result = controller.build()
                else:
                    self._json(404, {"error": "Действие не найдено."})
                    return
            except (ValueError, RuntimeError) as exc:
                self._json(400, {"error": str(exc)})
                return
            self._json(200, result)

    return Handler


class LocalHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description="Локальная веб-панель zapret2")
    parser.add_argument("--host", default="127.0.0.1", help="Адрес прослушивания (по умолчанию только localhost).")
    parser.add_argument("--port", type=int, default=8765, help="Порт веб-панели.")
    parser.add_argument("--demo", action="store_true", help="Безопасный демонстрационный режим без запуска системных команд.")
    args = parser.parse_args()
    if sys.version_info < (3, 9):
        parser.error("требуется Python 3.9 или новее")
    if not 1 <= args.port <= 65535:
        parser.error("порт должен быть в диапазоне 1–65535")
    if not args.demo and not _is_loopback_bind(args.host):
        parser.error("рабочая панель может слушать только localhost; внешний bind разрешён только с --demo")

    controller = Controller(demo=args.demo)
    try:
        server = LocalHTTPServer((args.host, args.port), make_handler(controller, args.demo))
    except OSError as exc:
        print(f"Не удалось запустить локальную панель: {exc}", file=sys.stderr)
        return 1

    url_host = "[::1]" if ":" in args.host and args.host != "0.0.0.0" else ("127.0.0.1" if args.host == "0.0.0.0" else args.host)
    print(f"Zapret2 UI: http://{url_host}:{args.port}")
    print("Сервер доступен только локально. Для остановки закройте это окно или нажмите Ctrl+C.")
    if args.demo:
        print("ДЕМО-РЕЖИМ: запросы не запускают zapret2, не меняют firewall и не собирают бинарные файлы.")

    def stop_server(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGTERM, stop_server)
        if hasattr(signal, "SIGBREAK"):
            signal.signal(signal.SIGBREAK, stop_server)
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        controller.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
