from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from config import DEFAULT_AGENTS

TZ_EKB = timezone(timedelta(hours=5))


def now_ekb() -> datetime:
    return datetime.now(TZ_EKB)


def now_iso() -> str:
    return now_ekb().isoformat(timespec="seconds")


def today_ekb() -> str:
    return now_ekb().strftime("%Y-%m-%d")


class BlackIceDB:
    """Thread-safe SQLite WAL storage for Black ICE state, comms, logs, and audit."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()
            self._seed_agents()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS agent_state (
                agent_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                model TEXT NOT NULL,
                context_tokens INTEGER NOT NULL DEFAULT 0,
                context_limit INTEGER NOT NULL,
                compaction_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'idle',
                last_active_at TEXT,
                memory_summary TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS agent_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                tokens INTEGER NOT NULL DEFAULT 0,
                compacted INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_agent_history_active
                ON agent_history(agent_id, compacted, id);

            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                channel TEXT NOT NULL,
                sender TEXT NOT NULL,
                recipient TEXT,
                msg_type TEXT NOT NULL DEFAULT 'chat',
                content TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_channel_time
                ON messages(channel, created_at);

            CREATE TABLE IF NOT EXISTS log_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                service TEXT NOT NULL,
                level TEXT NOT NULL,
                raw_line TEXT NOT NULL,
                redacted_line TEXT NOT NULL,
                is_critical INTEGER NOT NULL DEFAULT 0,
                processed INTEGER NOT NULL DEFAULT 0,
                stage TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at TEXT NOT NULL DEFAULT '',
                last_error TEXT NOT NULL DEFAULT '',
                meta_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_log_events_proc
                ON log_events(processed, is_critical, id);

            CREATE TABLE IF NOT EXISTS proposals (
                id TEXT PRIMARY KEY,
                incident_id TEXT,
                proposed_by TEXT NOT NULL,
                host TEXT NOT NULL,
                reason TEXT NOT NULL,
                commands_json TEXT NOT NULL,
                verify_step TEXT NOT NULL DEFAULT '',
                backup_decision INTEGER NOT NULL DEFAULT 0,
                backup_note TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                overseer_verdict TEXT NOT NULL DEFAULT 'PENDING',
                overseer_comment TEXT NOT NULL DEFAULT '',
                overseer_suggested_fix TEXT NOT NULL DEFAULT '',
                approval_hmac TEXT,
                exec_output TEXT NOT NULL DEFAULT '',
                tg_report TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS budget_usage (
                day TEXT PRIMARY KEY,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL NOT NULL DEFAULT 0.0,
                limit_hit INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS nodes_status (
                node_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                role TEXT NOT NULL,
                transport TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'unknown',
                metrics_json TEXT NOT NULL DEFAULT '{}',
                services_json TEXT NOT NULL DEFAULT '{}',
                last_seen_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tg_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                source_agent TEXT NOT NULL,
                text TEXT NOT NULL,
                delivered INTEGER NOT NULL DEFAULT 0,
                error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings_kv (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agent_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                node_id TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                commands_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'ok',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_agent_activity_agent
                ON agent_activity(agent_id, id);
            """
        )
        self._conn.commit()
        self._migrate_log_events()

    def _migrate_log_events(self) -> None:
        cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(log_events)").fetchall()
        }
        migrations = [
            ("stage", "ALTER TABLE log_events ADD COLUMN stage TEXT NOT NULL DEFAULT 'pending'"),
            ("attempts", "ALTER TABLE log_events ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"),
            ("next_retry_at", "ALTER TABLE log_events ADD COLUMN next_retry_at TEXT NOT NULL DEFAULT ''"),
            ("last_error", "ALTER TABLE log_events ADD COLUMN last_error TEXT NOT NULL DEFAULT ''"),
        ]
        changed = False
        for col, ddl in migrations:
            if col not in cols:
                self._conn.execute(ddl)
                changed = True
        if changed:
            self._conn.commit()

    def _seed_agents(self) -> None:
        now = now_iso()
        for aid, spec in DEFAULT_AGENTS.items():
            row = self._conn.execute(
                "SELECT agent_id FROM agent_state WHERE agent_id = ?", (aid,)
            ).fetchone()
            if not row:
                self._conn.execute(
                    """
                    INSERT INTO agent_state(
                        agent_id, title, model, context_tokens, context_limit,
                        compaction_count, status, last_active_at, memory_summary
                    ) VALUES (?, ?, ?, 0, ?, 0, 'idle', ?, '')
                    """,
                    (aid, spec.title, spec.model, spec.context_limit, now),
                )
        self._conn.execute("UPDATE agent_state SET status = 'idle' WHERE status = 'thinking'")
        self._conn.commit()

    # ---------- Settings KV ----------
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT v FROM settings_kv WHERE k = ?", (key,)).fetchone()
            return row["v"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO settings_kv(k, v, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at
                """,
                (key, value, now_iso()),
            )
            self._conn.commit()

    def delete_setting(self, key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM settings_kv WHERE k = ?", (key,))
            self._conn.commit()

    def get_settings_by_prefix(self, prefix: str) -> dict[str, str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT k, v FROM settings_kv WHERE k LIKE ?",
                (f"{prefix}%",),
            ).fetchall()
            return {str(r["k"]): str(r["v"]) for r in rows}

    # ---------- Agents & Context ----------
    def get_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agent_state").fetchall()
            order = {"L1": 0, "L2": 1, "L3": 2, "overseer": 3}
            result = [dict(r) for r in rows]
            result.sort(key=lambda x: order.get(x["agent_id"], 99))
            return result

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agent_state WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_agent(self, agent_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["last_active_at"] = now_iso()
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [agent_id]
        with self._lock:
            self._conn.execute(f"UPDATE agent_state SET {cols} WHERE agent_id = ?", vals)
            self._conn.commit()

    def append_history(self, agent_id: str, role: str, content: str, tokens: int) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agent_history(agent_id, role, content, tokens, compacted, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (agent_id, role, content, tokens, now_iso()),
            )
            self._conn.execute(
                """
                UPDATE agent_state
                SET context_tokens = context_tokens + ?, last_active_at = ?
                WHERE agent_id = ?
                """,
                (tokens, now_iso(), agent_id),
            )
            self._conn.commit()

    def get_active_history(self, agent_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM agent_history
                WHERE agent_id = ? AND compacted = 0
                ORDER BY id ASC
                """,
                (agent_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def compact_agent_history(self, agent_id: str, summary_text: str, summary_tokens: int) -> tuple[int, int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT context_tokens, compaction_count FROM agent_state WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            before = int(row["context_tokens"]) if row else 0
            count = int(row["compaction_count"]) if row else 0

            self._conn.execute(
                "UPDATE agent_history SET compacted = 1 WHERE agent_id = ? AND compacted = 0",
                (agent_id,),
            )
            self._conn.execute(
                """
                INSERT INTO agent_history(agent_id, role, content, tokens, compacted, created_at)
                VALUES (?, 'system', ?, ?, 0, ?)
                """,
                (agent_id, f"[COMPACTION MEMORY SNAPSHOT]\n{summary_text}", summary_tokens, now_iso()),
            )
            self._conn.execute(
                """
                UPDATE agent_state
                SET context_tokens = ?, compaction_count = ?, memory_summary = ?, last_active_at = ?
                WHERE agent_id = ?
                """,
                (summary_tokens, count + 1, summary_text, now_iso(), agent_id),
            )
            self._conn.commit()
            return before, summary_tokens

    # ---------- Chat Messages ----------
    def add_message(
        self,
        channel: str,
        sender: str,
        content: str,
        recipient: str | None = None,
        msg_type: str = "chat",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        msg_id = str(uuid.uuid4())
        created = now_iso()
        meta_str = json.dumps(metadata or {}, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO messages(id, channel, sender, recipient, msg_type, content, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (msg_id, channel, sender, recipient, msg_type, content, meta_str, created),
            )
            self._conn.commit()
        return {
            "id": msg_id,
            "channel": channel,
            "sender": sender,
            "recipient": recipient,
            "msg_type": msg_type,
            "content": content,
            "metadata": metadata or {},
            "created_at": created,
        }

    def get_messages(self, channel: str | None = None, limit: int = 120) -> list[dict[str, Any]]:
        with self._lock:
            if channel and channel != "all":
                rows = self._conn.execute(
                    """
                    SELECT * FROM messages WHERE channel = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (channel, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM messages ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out = []
            for r in reversed(rows):
                item = dict(r)
                try:
                    item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
                except Exception:
                    item["metadata"] = {}
                out.append(item)
            return out

    # ---------- Log Events ----------
    def insert_log_events(self, events: list[dict[str, Any]]) -> list[int]:
        if not events:
            return []
        ids: list[int] = []
        with self._lock:
            cur = self._conn.cursor()
            for ev in events:
                cur.execute(
                    """
                    INSERT INTO log_events(
                        node_id, service, level, raw_line, redacted_line,
                        is_critical, processed, meta_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        ev["node_id"],
                        ev["service"],
                        ev["level"],
                        ev["raw_line"],
                        ev["redacted_line"],
                        1 if ev.get("is_critical") else 0,
                        json.dumps(ev.get("meta") or {}, ensure_ascii=False),
                        ev.get("created_at") or now_iso(),
                    ),
                )
                ids.append(int(cur.lastrowid))
            # Keep DB bounded to latest 15,000 log lines
            self._conn.execute(
                """
                DELETE FROM log_events WHERE id NOT IN (
                    SELECT id FROM log_events ORDER BY id DESC LIMIT 15000
                )
                """
            )
            self._conn.commit()
        return ids

    def fetch_unprocessed_logs(self, limit: int = 200) -> list[dict[str, Any]]:
        now = now_iso()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM log_events
                WHERE processed = 0
                  AND (next_retry_at = '' OR next_retry_at <= ?)
                ORDER BY is_critical DESC, id ASC
                LIMIT ?
                """,
                (now, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_logs_stage(self, ids: list[int], stage: str, processed: int | None = None) -> None:
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with self._lock:
            if processed is None:
                self._conn.execute(
                    f"UPDATE log_events SET stage = ?, last_error = '' WHERE id IN ({placeholders})",
                    [stage, *ids],
                )
            else:
                self._conn.execute(
                    f"UPDATE log_events SET stage = ?, processed = ?, next_retry_at = '', last_error = '' WHERE id IN ({placeholders})",
                    [stage, int(processed), *ids],
                )
            self._conn.commit()

    def mark_logs_retry(
        self,
        ids: list[int],
        stage: str,
        error: str,
        max_attempts: int = 5,
        base_backoff_sec: int = 30,
    ) -> dict[str, int]:
        if not ids:
            return {"retried": 0, "failed": 0}
        retried = 0
        failed = 0
        err_short = (error or "")[:500]
        now_dt = now_ekb()
        with self._lock:
            for log_id in ids:
                row = self._conn.execute(
                    "SELECT attempts FROM log_events WHERE id = ?",
                    (log_id,),
                ).fetchone()
                if not row:
                    continue
                attempts = int(row["attempts"]) + 1
                if attempts >= max_attempts:
                    self._conn.execute(
                        """
                        UPDATE log_events
                        SET stage = 'failed', processed = 1, attempts = ?, next_retry_at = '', last_error = ?
                        WHERE id = ?
                        """,
                        (attempts, err_short, log_id),
                    )
                    failed += 1
                else:
                    delay_sec = base_backoff_sec * (2 ** max(0, attempts - 1)) if base_backoff_sec > 0 else 0
                    retry_at = (now_dt + timedelta(seconds=delay_sec)).isoformat(timespec="seconds") if delay_sec > 0 else ""
                    self._conn.execute(
                        """
                        UPDATE log_events
                        SET stage = ?, processed = 0, attempts = ?, next_retry_at = ?, last_error = ?
                        WHERE id = ?
                        """,
                        (stage, attempts, retry_at, err_short, log_id),
                    )
                    retried += 1
            self._conn.commit()
        return {"retried": retried, "failed": failed}

    def mark_logs_processed(self, ids: list[int], stage: str = "done") -> None:
        if not ids:
            return
        self.update_logs_stage(ids, stage=stage, processed=1)

    def get_recent_logs(
        self,
        node_id: str | None = None,
        service: str | None = None,
        level: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if node_id and node_id != "all":
            clauses.append("node_id = ?")
            params.append(node_id)
        if service and service != "all":
            clauses.append("service = ?")
            params.append(service)
        if level and level != "all":
            clauses.append("level = ?")
            params.append(level.upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM log_events {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    # ---------- Proposals ----------
    def create_proposal(
        self,
        proposed_by: str,
        host: str,
        reason: str,
        commands: list[str],
        verify_step: str = "",
        backup_decision: bool = False,
        backup_note: str = "",
        incident_id: str | None = None,
    ) -> dict[str, Any]:
        pid = f"P-{uuid.uuid4().hex[:8].upper()}"
        now = now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO proposals(
                    id, incident_id, proposed_by, host, reason, commands_json,
                    verify_step, backup_decision, backup_note, status,
                    overseer_verdict, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'PENDING', ?, ?)
                """,
                (
                    pid,
                    incident_id,
                    proposed_by,
                    host,
                    reason,
                    json.dumps(commands, ensure_ascii=False),
                    verify_step,
                    1 if backup_decision else 0,
                    backup_note,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_proposal(pid)  # type: ignore[return-value]

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
            if not row:
                return None
            item = dict(row)
            item["commands"] = json.loads(item.pop("commands_json") or "[]")
            return item

    def update_proposal(self, proposal_id: str, **fields: Any) -> dict[str, Any] | None:
        if "commands" in fields:
            fields["commands_json"] = json.dumps(fields.pop("commands"), ensure_ascii=False)
        fields["updated_at"] = now_iso()
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [proposal_id]
        with self._lock:
            self._conn.execute(f"UPDATE proposals SET {cols} WHERE id = ?", vals)
            self._conn.commit()
        return self.get_proposal(proposal_id)

    def get_proposals(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM proposals ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["commands"] = json.loads(item.pop("commands_json") or "[]")
                out.append(item)
            return out

    # ---------- Budget ----------
    def get_budget(self, day: str | None = None) -> dict[str, Any]:
        d = day or today_ekb()
        with self._lock:
            row = self._conn.execute("SELECT * FROM budget_usage WHERE day = ?", (d,)).fetchone()
            if row:
                return dict(row)
            return {
                "day": d,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cost_usd": 0.0,
                "limit_hit": 0,
                "updated_at": now_iso(),
            }

    def add_budget_usage(self, prompt_tokens: int, completion_tokens: int, cost_usd: float, limit_hit: bool) -> dict[str, Any]:
        d = today_ekb()
        now = now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO budget_usage(day, prompt_tokens, completion_tokens, cost_usd, limit_hit, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(day) DO UPDATE SET
                    prompt_tokens = prompt_tokens + excluded.prompt_tokens,
                    completion_tokens = completion_tokens + excluded.completion_tokens,
                    cost_usd = cost_usd + excluded.cost_usd,
                    limit_hit = CASE WHEN excluded.limit_hit = 1 THEN 1 ELSE limit_hit END,
                    updated_at = excluded.updated_at
                """,
                (d, prompt_tokens, completion_tokens, cost_usd, 1 if limit_hit else 0, now),
            )
            self._conn.commit()
        return self.get_budget(d)

    # ---------- Nodes ----------
    def upsert_node(
        self,
        node_id: str,
        name: str,
        host: str,
        role: str,
        transport: str,
        status: str,
        metrics: dict[str, Any],
        services: dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO nodes_status(
                    node_id, name, host, role, transport, status, metrics_json, services_json, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    name = excluded.name,
                    host = excluded.host,
                    role = excluded.role,
                    transport = excluded.transport,
                    status = excluded.status,
                    metrics_json = excluded.metrics_json,
                    services_json = excluded.services_json,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    node_id,
                    name,
                    host,
                    role,
                    transport,
                    status,
                    json.dumps(metrics, ensure_ascii=False),
                    json.dumps(services, ensure_ascii=False),
                    now_iso(),
                ),
            )
            self._conn.commit()

    def get_nodes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM nodes_status ORDER BY node_id ASC").fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["metrics"] = json.loads(item.pop("metrics_json") or "{}")
                item["services"] = json.loads(item.pop("services_json") or "{}")
                out.append(item)
            return out

    # ---------- Telegram Outbox ----------
    def add_tg_outbox(self, kind: str, source_agent: str, text: str, delivered: bool, error: str = "") -> dict[str, Any]:
        now = now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO tg_outbox(kind, source_agent, text, delivered, error, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (kind, source_agent, text, 1 if delivered else 0, error, now),
            )
            self._conn.commit()
            return {
                "id": cur.lastrowid,
                "kind": kind,
                "source_agent": source_agent,
                "text": text,
                "delivered": delivered,
                "error": error,
                "created_at": now,
            }

    def get_tg_outbox(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tg_outbox ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ---------- Agent Activity Feed ----------
    def add_activity(
        self,
        agent_id: str,
        action_type: str,
        title: str,
        detail: str = "",
        commands: list[str] | None = None,
        node_id: str = "",
        status: str = "ok",
    ) -> dict[str, Any]:
        now = now_iso()
        cmds = [str(c) for c in (commands or []) if str(c).strip()]
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO agent_activity(agent_id, action_type, node_id, title, detail, commands_json, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (agent_id, action_type, node_id, title[:300], detail[:3000], json.dumps(cmds, ensure_ascii=False), status, now),
            )
            self._conn.execute(
                """
                DELETE FROM agent_activity WHERE id NOT IN (
                    SELECT id FROM agent_activity ORDER BY id DESC LIMIT 500
                )
                """
            )
            self._conn.commit()
            return {
                "id": int(cur.lastrowid),
                "agent_id": agent_id,
                "action_type": action_type,
                "node_id": node_id,
                "title": title[:300],
                "detail": detail[:3000],
                "commands": cmds,
                "status": status,
                "created_at": now,
            }

    def get_activity(self, agent_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if agent_id and agent_id != "all":
                rows = self._conn.execute(
                    "SELECT * FROM agent_activity WHERE agent_id = ? ORDER BY id DESC LIMIT ?",
                    (agent_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM agent_activity ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["commands"] = json.loads(item.pop("commands_json") or "[]")
                out.append(item)
            return out
