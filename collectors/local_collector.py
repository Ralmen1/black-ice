from __future__ import annotations

import ctypes
import logging
import os
import platform
import shutil
import subprocess
import time
from typing import Any

from config import Settings

logger = logging.getLogger("black_ice.collector")


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_ulong),
        ("dwHighDateTime", ctypes.c_ulong),
    ]


def _filetime_to_int(ft: _FILETIME) -> int:
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def _get_windows_system_times() -> tuple[int, int, int] | None:
    try:
        idle, kernel, user = _FILETIME(), _FILETIME(), _FILETIME()
        if ctypes.windll.kernel32.GetSystemTimes(  # type: ignore[attr-defined]
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        ):
            return _filetime_to_int(idle), _filetime_to_int(kernel), _filetime_to_int(user)
    except Exception:
        pass
    return None


class LocalCollector:
    """Lightweight cross-platform local host health & service collector (Linux + Windows)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        sys_name = platform.system().lower()
        self.is_linux = sys_name == "linux"
        self.is_windows = sys_name == "windows"
        self.last_journal_cursor: str | None = None
        self._prev_win_times: tuple[int, int, int] | None = None

    def _collect_windows_metrics(self, metrics: dict[str, Any]) -> None:
        try:
            mem = _MEMORYSTATUSEX()
            mem.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):  # type: ignore[attr-defined]
                total = max(mem.ullTotalPhys, 1)
                used = total - mem.ullAvailPhys
                metrics["mem_pct"] = round((used / total) * 100, 1)
                metrics["mem_total_mb"] = int(total // (1024 * 1024))
        except Exception:
            pass
        try:
            ms = ctypes.windll.kernel32.GetTickCount64()  # type: ignore[attr-defined]
            metrics["uptime_sec"] = int(ms // 1000)
        except Exception:
            pass
        try:
            t1 = self._prev_win_times
            if t1 is None:
                t1 = _get_windows_system_times()
                if t1 is not None:
                    time.sleep(0.1)
            t2 = _get_windows_system_times()
            if t1 is not None and t2 is not None:
                self._prev_win_times = t2
                d_idle = t2[0] - t1[0]
                d_kernel = t2[1] - t1[1]
                d_user = t2[2] - t1[2]
                total = d_kernel + d_user
                if total > 0:
                    busy = max(0, total - d_idle)
                    metrics["cpu_pct"] = round((busy / total) * 100, 1)
        except Exception:
            pass

    def collect_metrics(self) -> dict[str, Any]:
        metrics: dict[str, Any] = {}
        cpus = os.cpu_count()
        if cpus:
            metrics["cpu_count"] = cpus
        try:
            if hasattr(os, "getloadavg"):
                metrics["load1"] = round(os.getloadavg()[0], 2)
        except Exception:
            pass
        try:
            disk_root = (os.environ.get("SystemDrive", "C:") + "\\") if self.is_windows else "/"
            du = shutil.disk_usage(disk_root)
            metrics["disk_pct"] = round((du.used / max(du.total, 1)) * 100, 1)
        except Exception:
            pass
        if self.is_linux:
            try:
                meminfo = {}
                with open("/proc/meminfo", encoding="utf-8") as fh:
                    for line in fh:
                        k, v = line.split(":", 1)
                        meminfo[k.strip()] = int(v.strip().split()[0])
                total = meminfo.get("MemTotal", 1)
                avail = meminfo.get("MemAvailable", total)
                metrics["mem_pct"] = round(((total - avail) / max(total, 1)) * 100, 1)
            except Exception:
                pass
            try:
                with open("/proc/uptime", encoding="utf-8") as fh:
                    metrics["uptime_sec"] = int(float(fh.read().split()[0]))
            except Exception:
                pass
        elif self.is_windows:
            self._collect_windows_metrics(metrics)
        return metrics

    def collect_services(self, service_names: list[str]) -> dict[str, str]:
        result: dict[str, str] = {}
        if not service_names:
            return result
        if self.is_linux:
            for svc in service_names:
                try:
                    proc = subprocess.run(
                        ["systemctl", "is-active", svc],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    result[svc] = (proc.stdout or proc.stderr or "unknown").strip() or "unknown"
                except Exception:
                    result[svc] = "unknown"
        elif self.is_windows:
            for svc in service_names:
                try:
                    proc = subprocess.run(
                        ["sc", "query", svc],
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=5,
                    )
                    out = (proc.stdout or "").upper()
                    if "RUNNING" in out:
                        result[svc] = "active"
                    elif "STOPPED" in out:
                        result[svc] = "inactive"
                    else:
                        result[svc] = "unknown"
                except Exception:
                    result[svc] = "unknown"
        return result

    def collect_once(self) -> tuple[dict[str, Any], dict[str, str], list[dict[str, Any]]]:
        local_node = next((n for n in self.settings.load_nodes() if n.get("transport") == "local"), None)
        services_list = list((local_node or {}).get("services") or [])
        metrics = self.collect_metrics()
        services = self.collect_services(services_list)
        logs: list[dict[str, Any]] = []

        for svc, st in services.items():
            if st not in {"active", "unknown"}:
                logs.append({"service": svc, "level": "ERROR", "line": f"Service {svc} status is {st}"})

        return metrics, services, logs
