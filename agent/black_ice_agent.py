#!/usr/bin/env python3
"""
Black ICE Universal Log & Health Agent (zero third-party dependencies).
Streams log files, service health, and host metrics to Black ICE /api/v1/ingest
with persistent file read offsets and a SQLite disk spool for crash/network recovery.

Usage:
  python3 black_ice_agent.py --config /etc/black-ice-agent/config.json
  python3 black_ice_agent.py --server http://YOUR_BLACK_ICE:8787 --token YOUR_TOKEN --node web-01 --log nginx:/var/log/nginx/error.log --service nginx
"""
from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import platform
import shutil
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] black-ice-agent: %(message)s")
logger = logging.getLogger("black_ice_agent")


class StateStore:
    """Persists per-file read offsets and inodes across agent restarts."""

    def __init__(self, state_file: Path) -> None:
        self.state_file = Path(state_file)
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self._data: dict[str, dict[str, Any]] = self._load()

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.state_file.exists():
            return {}
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def get(self, key: str) -> dict[str, Any] | None:
        val = self._data.get(key)
        return dict(val) if isinstance(val, dict) else None

    def set(self, key: str, inode: int | None, offset: int) -> None:
        self._data[key] = {"inode": inode, "offset": int(offset), "updated_at": time.time()}

    def save(self) -> None:
        tmp = self.state_file.with_suffix(self.state_file.suffix + ".tmp")
        tmp.write_text(json.dumps(self._data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_file)


class DiskSpool:
    """Persistent FIFO SQLite spool so log batches survive outages and restarts."""

    def __init__(self, db_path: Path, max_items: int = 50_000) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_items = max(100, int(max_items))
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS spool (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def enqueue(self, items: list[dict[str, Any]]) -> int:
        if not items:
            return 0
        now = time.time()
        self._conn.executemany(
            "INSERT INTO spool(item_json, created_at) VALUES (?, ?)",
            [(json.dumps(it, ensure_ascii=False), now) for it in items],
        )
        # Keep disk spool bounded to max_items newest entries
        count = self.count()
        if count > self.max_items:
            excess = count - self.max_items
            self._conn.execute(
                "DELETE FROM spool WHERE id IN (SELECT id FROM spool ORDER BY id ASC LIMIT ?)",
                (excess,),
            )
        self._conn.commit()
        return len(items)

    def peek(self, limit: int = 120) -> list[tuple[int, dict[str, Any]]]:
        rows = self._conn.execute(
            "SELECT id, item_json FROM spool ORDER BY id ASC LIMIT ?",
            (limit,),
        ).fetchall()
        out: list[tuple[int, dict[str, Any]]] = []
        for row_id, raw in rows:
            try:
                out.append((int(row_id), json.loads(raw)))
            except Exception:
                continue
        return out

    def ack(self, ids: list[int]) -> None:
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        self._conn.execute(f"DELETE FROM spool WHERE id IN ({placeholders})", ids)
        self._conn.commit()

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM spool").fetchone()
        return int(row[0]) if row else 0


class FileTailer:
    def __init__(
        self,
        service: str,
        path: str,
        state: StateStore | None = None,
        from_beginning: bool = False,
    ) -> None:
        self.service = service
        self.path = Path(path)
        self.state = state
        self.state_key = f"{service}:{self.path.resolve()}"
        self.offset = 0
        self.inode: int | None = None

        saved = self.state.get(self.state_key) if self.state else None
        if self.path.exists():
            st = self.path.stat()
            if saved is not None and saved.get("inode") == st.st_ino and int(saved.get("offset", 0)) <= st.st_size:
                self.inode = st.st_ino
                self.offset = int(saved["offset"])
            else:
                self.inode = st.st_ino
                self.offset = 0 if (from_beginning or saved is not None) else st.st_size
                if self.state:
                    self.state.set(self.state_key, self.inode, self.offset)
                    self.state.save()

    def read_new_lines(self, max_lines: int = 200) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            st = self.path.stat()
            if self.inode is None or self.inode != st.st_ino or st.st_size < self.offset:
                self.inode = st.st_ino
                self.offset = 0
            if st.st_size == self.offset:
                return []
            with self.path.open("rb") as fh:
                fh.seek(self.offset)
                lines = []
                for _ in range(max_lines):
                    raw_line = fh.readline()
                    if not raw_line:
                        break
                    s = raw_line.decode("utf-8", errors="ignore").strip()
                    if s:
                        lines.append({"service": self.service, "level": self._guess_level(s), "line": s[:2000]})
                self.offset = fh.tell()
                if self.state:
                    self.state.set(self.state_key, self.inode, self.offset)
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


def collect_metrics() -> dict[str, Any]:
    metrics: dict[str, Any] = {}
    sys_name = platform.system().lower()
    cpus = os.cpu_count()
    if cpus:
        metrics["cpu_count"] = cpus
    try:
        if hasattr(os, "getloadavg"):
            metrics["load1"] = round(os.getloadavg()[0], 2)
    except Exception:
        pass
    try:
        disk_root = (os.environ.get("SystemDrive", "C:") + "\\") if sys_name == "windows" else "/"
        du = shutil.disk_usage(disk_root)
        metrics["disk_pct"] = round((du.used / max(du.total, 1)) * 100, 1)
    except Exception:
        pass
    if sys_name == "linux":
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
    elif sys_name == "windows":
        try:
            m = _MEMORYSTATUSEX()
            m.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):  # type: ignore[attr-defined]
                total = max(m.ullTotalPhys, 1)
                metrics["mem_pct"] = round(((total - m.ullAvailPhys) / total) * 100, 1)
            metrics["uptime_sec"] = int(ctypes.windll.kernel32.GetTickCount64() // 1000)  # type: ignore[attr-defined]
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


class AgentRunner:
    """Testable single-tick and loop runner backed by persistent StateStore + DiskSpool."""

    def __init__(
        self,
        cfg: dict[str, Any],
        state_dir: Path | None = None,
        from_beginning: bool = False,
        push_fn: Any = None,
    ) -> None:
        self.cfg = cfg
        sdir = Path(state_dir or cfg.get("state_dir") or (Path.home() / ".black-ice-agent"))
        sdir.mkdir(parents=True, exist_ok=True)
        self.state = StateStore(sdir / "state.json")
        self.spool = DiskSpool(sdir / "spool.db", max_items=int(cfg.get("spool_max_items", 50_000)))
        self.tailers = [
            FileTailer(svc, path, state=self.state, from_beginning=from_beginning)
            for svc, path in (cfg.get("log_files") or {}).items()
        ]
        self._push_fn = push_fn or push_batch

    def close(self) -> None:
        self.state.save()
        self.spool.close()

    def run_once(self, batch_size: int = 120) -> dict[str, Any]:
        new_items: list[dict[str, Any]] = []
        for t in self.tailers:
            new_items.extend(t.read_new_lines())

        metrics = collect_metrics()
        services = collect_services(self.cfg.get("services") or [])
        for svc, st in services.items():
            if st not in {"active", "unknown"}:
                new_items.append({"service": svc, "level": "ERROR", "line": f"Service {svc} is {st}"})

        if new_items:
            self.spool.enqueue(new_items)
            self.state.save()

        queued = self.spool.peek(limit=batch_size)
        ids = [row_id for row_id, _ in queued]
        items = [item for _, item in queued]
        payload = {
            "node_id": self.cfg["node_id"],
            "items": items,
            "metrics": metrics,
            "services": services,
        }
        delivered = bool(self._push_fn(self.cfg["server_url"], self.cfg["ingest_token"], payload))
        if delivered and ids:
            self.spool.ack(ids)
        return {
            "collected": len(new_items),
            "sent": len(items) if delivered else 0,
            "delivered": delivered,
            "spooled_remaining": self.spool.count(),
        }


def load_config(args: argparse.Namespace) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "server_url": "",
        "ingest_token": "",
        "node_id": platform.node() or "remote-node",
        "interval_sec": 15,
        "services": [],
        "log_files": {},
        "state_dir": "",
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
    if args.state_dir:
        cfg["state_dir"] = args.state_dir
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
    parser.add_argument("--state-dir", help="Directory for persistent offset state.json and spool.db")
    parser.add_argument("--from-beginning", action="store_true", help="Read newly added log files from offset 0")
    parser.add_argument("--service", action="append", help="Systemd service to monitor (repeatable)")
    parser.add_argument("--log", action="append", help="Log file in format service:/path/to/file.log (repeatable)")
    args = parser.parse_args()

    cfg = load_config(args)
    if not cfg["server_url"] or not cfg["ingest_token"]:
        raise SystemExit("Both server_url (--server) and ingest_token (--token) are required.")

    runner = AgentRunner(cfg, from_beginning=bool(args.from_beginning))
    interval = max(5, int(cfg.get("interval_sec", 15)))
    logger.info(
        "Started agent node=%s -> %s (logs=%d, services=%d, spooled=%d)",
        cfg["node_id"],
        cfg["server_url"],
        len(runner.tailers),
        len(cfg["services"]),
        runner.spool.count(),
    )

    try:
        while True:
            runner.run_once()
            time.sleep(interval)
    finally:
        runner.close()


if __name__ == "__main__":
    main()
