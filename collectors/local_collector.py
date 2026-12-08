from __future__ import annotations

import logging
import os
import platform
import shutil
import subprocess
from typing import Any

from config import Settings

logger = logging.getLogger("black_ice.collector")


class LocalCollector:
    """Lightweight cross-platform local host health & systemd service collector."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.is_linux = platform.system().lower() == "linux"
        self.last_journal_cursor: str | None = None

    def collect_metrics(self) -> dict[str, Any]:
        metrics: dict[str, Any] = {}
        try:
            if hasattr(os, "getloadavg"):
                metrics["load1"] = round(os.getloadavg()[0], 2)
        except Exception:
            pass
        try:
            du = shutil.disk_usage("/")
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
        return metrics

    def collect_services(self, service_names: list[str]) -> dict[str, str]:
        result: dict[str, str] = {}
        if not self.is_linux or not service_names:
            return result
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
