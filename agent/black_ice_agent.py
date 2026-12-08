#!/usr/bin/env python3
"""
Black ICE Universal Log & Health Agent (zero third-party dependencies).
Streams log files, systemd unit health, and host metrics to Black ICE /api/v1/ingest.

Usage:
  python3 black_ice_agent.py --config /etc/black-ice-agent/config.json
  python3 black_ice_agent.py --server http://YOUR_BLACK_ICE:8787 --token YOUR_TOKEN --node web-01 --log nginx:/var/log/nginx/error.log --service nginx
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] black-ice-agent: %(message)s")
logger = logging.getLogger("black_ice_agent")


class FileTailer:
    def __init__(self, service: str, path: str) -> None:
        self.service = service
        self.path = Path(path)
        self.offset = 0
        self.inode = None
        if self.path.exists():
            st = self.path.stat()
            self.inode = st.st_ino
            self.offset = st.st_size  # Start from EOF to avoid flooding old history

    def read_new_lines(self, max_lines: int = 80) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            st = self.path.stat()
            if self.inode != st.st_ino or st.st_size < self.offset:
                self.inode = st.st_ino
                self.offset = 0
            if st.st_size == self.offset:
                return []
            with self.path.open("r", encoding="utf-8", errors="ignore") as fh:
                fh.seek(self.offset)
                lines = []
                for _ in range(max_lines):
                    line = fh.readline()
                    if not line:
                        break
                    s = line.strip()
                    if s:
                        lines.append({"service": self.service, "level": self._guess_level(s), "line": s[:2000]})
                self.offset = fh.tell()
                return lines
        except Exception as exc:
            logger.warning("Tail error on %s: %s", self.path, exc)
            return []

    @staticmethod
    def _guess_level(line: str) -> str:
        up = line.upper()
        if any(k in up for k in ("CRITICAL", "FATAL", "TRACEBACK", "OOM", "PANIC")):
            return "CRITICAL"
        if any(k in up for k in ("ERROR", "ERR ", " 500 ", " 502 ", " 503 ", " 504 ", "FAILED")):
            return "ERROR"
        if any(k in up for k in ("WARN", "BAN ", "DENIED", "TIMEOUT")):
            return "WARN"
        return "INFO"


def collect_metrics() -> dict[str, Any]:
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
    if platform.system().lower() == "linux":
        try:
            mem = {}
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for ln in fh:
                    k, v = ln.split(":", 1)
                    mem[k.strip()] = int(v.strip().split()[0])
            total = mem.get("MemTotal", 1)
            avail = mem.get("MemAvailable", total)
            metrics["mem_pct"] = round(((total - avail) / max(total, 1)) * 100, 1)
        except Exception:
            pass
    return metrics


def collect_services(names: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    if platform.system().lower() != "linux":
        return out
    for svc in names:
        try:
            proc = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, timeout=5)
            out[svc] = (proc.stdout or proc.stderr or "unknown").strip() or "unknown"
        except Exception:
            out[svc] = "unknown"
    return out


def push_batch(server_url: str, token: str, payload: dict[str, Any]) -> bool:
    url = server_url.rstrip("/") + "/api/v1/ingest"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Ingest-Token": token,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 300
    except urllib.error.HTTPError as exc:
        logger.error("Ingest HTTP %s: %s", exc.code, exc.read().decode("utf-8", errors="ignore")[:200])
        return False
    except Exception as exc:
        logger.error("Ingest connection error: %s", exc)
        return False


def load_config(args: argparse.Namespace) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "server_url": "",
        "ingest_token": "",
        "node_id": platform.node() or "remote-node",
        "interval_sec": 15,
        "services": [],
        "log_files": {},
    }
    if args.config and Path(args.config).exists():
        cfg.update(json.loads(Path(args.config).read_text(encoding="utf-8")))
    if args.server:
        cfg["server_url"] = args.server
    if args.token:
        cfg["ingest_token"] = args.token
    if args.node:
        cfg["node_id"] = args.node
    if args.interval:
        cfg["interval_sec"] = args.interval
    if args.service:
        cfg["services"] = list(dict.fromkeys([*cfg.get("services", []), *args.service]))
    if args.log:
        lf = dict(cfg.get("log_files") or {})
        for spec in args.log:
            if ":" in spec:
                svc, path = spec.split(":", 1)
                lf[svc.strip()] = path.strip()
        cfg["log_files"] = lf
    return cfg


def main() -> None:
    parser = argparse.ArgumentParser(description="Black ICE Universal Log Agent")
    parser.add_argument("--config", help="Path to JSON config file")
    parser.add_argument("--server", help="Black ICE server URL, e.g. http://1.2.3.4:8787")
    parser.add_argument("--token", help="X-Ingest-Token from Black ICE Settings")
    parser.add_argument("--node", help="Unique node_id, e.g. web-01")
    parser.add_argument("--interval", type=int, help="Push interval in seconds (default 15)")
    parser.add_argument("--service", action="append", help="Systemd service to monitor (repeatable)")
    parser.add_argument("--log", action="append", help="Log file in format service:/path/to/file.log (repeatable)")
    args = parser.parse_args()

    cfg = load_config(args)
    if not cfg["server_url"] or not cfg["ingest_token"]:
        raise SystemExit("Both server_url (--server) and ingest_token (--token) are required.")

    tailers = [FileTailer(svc, path) for svc, path in (cfg.get("log_files") or {}).items()]
    pending: list[dict[str, Any]] = []
    interval = max(5, int(cfg.get("interval_sec", 15)))
    logger.info("Started agent node=%s -> %s (logs=%d, services=%d)", cfg["node_id"], cfg["server_url"], len(tailers), len(cfg["services"]))

    while True:
        for t in tailers:
            pending.extend(t.read_new_lines())
        metrics = collect_metrics()
        services = collect_services(cfg.get("services") or [])
        for svc, st in services.items():
            if st not in {"active", "unknown"}:
                pending.append({"service": svc, "level": "ERROR", "line": f"Service {svc} is {st}"})

        batch = pending[:120]
        payload = {
            "node_id": cfg["node_id"],
            "items": batch,
            "metrics": metrics,
            "services": services,
        }
        if push_batch(cfg["server_url"], cfg["ingest_token"], payload):
            del pending[: len(batch)]
        else:
            if len(pending) > 1000:
                del pending[: len(pending) - 1000]
        time.sleep(interval)


if __name__ == "__main__":
    main()
