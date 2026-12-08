from __future__ import annotations

import hashlib
import hmac
import json
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from config import Settings


_MUTATING_CMD_PATTERNS = re.compile(
    r"(?:^|[;&|\n])\s*(?:sudo\s+)?(?:"
    r"rm|mv|cp|chmod|chown|chgrp|ln|mkdir|rmdir|touch|truncate|dd|mkfs|mount|umount|"
    r"kill|pkill|killall|reboot|shutdown|poweroff|halt|init|"
    r"apt|apt-get|dpkg|yum|dnf|pacman|pip|pip3|npm|yarn|pnpm|"
    r"useradd|userdel|usermod|passwd|chpasswd|adduser|deluser|"
    r"iptables|ip6tables|nft|ufw|firewall-cmd|fail2ban-client\s+set|sysctl\s+-w|"
    r"tee|install|patch|git\s+(?:push|reset|checkout|clean|commit|merge|rebase)|"
    r"systemctl\s+(?:start|stop|restart|reload|enable|disable|mask|unmask|daemon-reload)|"
    r"service\s+\S+\s+(?:start|stop|restart|reload)|"
    r"pm2\s+(?:start|stop|restart|reload|delete|save|flush)|"
    r"docker\s+(?:rm|rmi|stop|kill|restart|exec|run|up|down|prune)|"
    r"sed\s+-i|perl\s+-i|python3?\s+-c|node\s+-e|bash\s+-c|sh\s+-c|eval\b"
    r")\b",
    re.IGNORECASE,
)
_SHELL_WRITE_REDIR = re.compile(r"(?:^|[^0-9])(?:>|>>)\s*(?!/dev/null\b)")
_SQL_MUTATE = re.compile(r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE)\b", re.IGNORECASE)


def is_safe_readonly_cmd(cmd: str) -> bool:
    s = (cmd or "").strip()
    if not s:
        return False
    if "`" in s or "$(" in s:
        return False
    if _SHELL_WRITE_REDIR.search(s):
        return False
    if _MUTATING_CMD_PATTERNS.search(s):
        return False
    if _SQL_MUTATE.search(s) and ("psql" in s.lower() or "sqlite3" in s.lower() or "mysql" in s.lower()):
        return False
    return True


class ActionExecutor:
    """Universal node executor configured via nodes.json. Enforces Overseer HMAC approval for mutating plans."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def _find_node(self, node_ref: str) -> dict[str, Any] | None:
        ref = (node_ref or "").strip()
        for n in self.settings.load_nodes():
            if ref in {n.get("id"), n.get("host"), n.get("name")}:
                return n
        return None

    def _is_local_node(self, node_ref: str, node_cfg: dict[str, Any] | None) -> bool:
        if node_ref in {"", "local", "localhost", "127.0.0.1", "local-server"}:
            return True
        if node_cfg and (node_cfg.get("transport") == "local" or node_cfg.get("host") in {"127.0.0.1", "localhost"}):
            return True
        return False

    def _build_ssh_cmd(self, node_cfg: dict[str, Any], remote_cmd: str) -> list[str] | None:
        host = str(node_cfg.get("host") or "").strip()
        ssh_key = str(node_cfg.get("ssh_key") or "").strip()
        ssh_user = str(node_cfg.get("ssh_user") or "root").strip()
        ssh_port = str(node_cfg.get("ssh_port") or "22").strip()
        if not host or not ssh_key:
            return None
        return [
            "ssh",
            "-i", ssh_key,
            "-p", ssh_port,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=8",
            f"{ssh_user}@{host}",
            remote_cmd,
        ]

    def run_read_tool(self, tool: dict[str, Any], db: Any = None) -> str:
        name = str(tool.get("name") or "")
        node = str(tool.get("node") or "local-server")
        target = str(tool.get("target") or "").strip()
        node_cfg = self._find_node(node)
        is_local = self._is_local_node(node, node_cfg)

        def _exec_host(cmd: str) -> str:
            if is_local:
                proc = subprocess.run(["bash", "-lc", cmd], capture_output=True, text=True, errors="replace", timeout=20)
                return f"[{node} exit={proc.returncode}]\n{(proc.stdout + proc.stderr).strip()[:4500]}"
            if node_cfg:
                ssh_args = self._build_ssh_cmd(node_cfg, cmd)
                if ssh_args:
                    proc = subprocess.run(ssh_args, capture_output=True, text=True, errors="replace", timeout=25)
                    return f"[{node} exit={proc.returncode}]\n{(proc.stdout + proc.stderr).strip()[:4500]}"
            return f"Node '{node}' has no SSH key configured in nodes.json. Use query_logs for ingested logs."

        try:
            if name == "query_logs" and db is not None:
                logs = db.get_recent_logs(node_id=node if node not in {"", "all"} else "all", limit=250)
                q = target.lower()
                matched = [
                    f"[{l['created_at']}] {l['node_id']}/{l['service']} [{l['level']}] {l['raw_line']}"
                    for l in logs
                    if not q or q in l["raw_line"].lower() or q in l["service"].lower()
                ][:35]
                return ("\n".join(matched))[:4500] if matched else f"No matching logs for node={node} query='{target}'"

            if name == "read_file":
                if is_local:
                    p = Path(target)
                    if not p.exists() or not p.is_file():
                        return f"File not found: {target}"
                    return p.read_text(encoding="utf-8", errors="ignore")[:4500]
                return _exec_host(f"head -c 4500 {shlex.quote(target)}")

            if name == "service_status":
                if not is_local and (not node_cfg or not node_cfg.get("ssh_key")) and db is not None:
                    ninfo = next((n for n in db.get_nodes() if n["node_id"] == node or n["host"] == node), None)
                    logs = db.get_recent_logs(node_id=(ninfo["node_id"] if ninfo else node), limit=20)
                    head = json.dumps(ninfo, ensure_ascii=False) if ninfo else f"No node record for {node}"
                    tail = "\n".join(f"[{l['created_at']}] {l['service']} [{l['level']}] {l['raw_line']}" for l in logs[:15])
                    return f"{head}\n--- RECENT LOGS ---\n{tail}"
                q = shlex.quote(target)
                return _exec_host(f"systemctl is-active {q} || true; journalctl -u {q} -n 25 --no-pager || true")

            if name == "run_readonly":
                if not is_safe_readonly_cmd(target):
                    return "[BLOCKED_READONLY] Mutating commands are forbidden in run_readonly. Use plan + Overseer APPROVE."
                return _exec_host(target)

            return f"Unknown read_tool: {name}"
        except Exception as exc:
            return f"read_tool error ({name} on {node}): {exc}"

    def run_overseer_read_tool(self, tool: dict[str, Any], db: Any = None) -> str:
        """Strictly sandboxed redacted read-only inspection for Overseer (no shell, no raw secrets)."""
        name = str(tool.get("name") or "")
        node = str(tool.get("node") or "all")
        target = str(tool.get("target") or "").strip()
        try:
            if name == "query_logs" and db is not None:
                logs = db.get_recent_logs(node_id=node if node not in {"", "all"} else "all", limit=250)
                q = target.lower()
                matched = [
                    f"[{l['created_at']}] {l['node_id']}/{l['service']} [{l['level']}] {l['redacted_line']}"
                    for l in logs
                    if not q or q in l["redacted_line"].lower() or q in l["service"].lower()
                ][:30]
                return ("\n".join(matched))[:4000] if matched else f"No matching redacted logs for node={node} query='{target}'"
            if name == "service_status" and db is not None:
                nodes = db.get_nodes()
                if node in {"", "all"}:
                    summary = [
                        {"node_id": n["node_id"], "status": n["status"], "metrics": n.get("metrics"), "services": n.get("services")}
                        for n in nodes
                    ]
                    return json.dumps(summary, ensure_ascii=False)[:4000]
                ninfo = next((n for n in nodes if n["node_id"] == node or n["host"] == node), None)
                return json.dumps(ninfo, ensure_ascii=False)[:4000] if ninfo else f"No node record for {node}"
            return f"Overseer tool not permitted: {name} (allowed: query_logs, service_status)"
        except Exception as exc:
            return f"overseer read_tool error: {exc}"

    def sign_approval(self, proposal_id: str, commands: list[str]) -> str:
        msg = f"{proposal_id}:{json.dumps(commands, sort_keys=True, ensure_ascii=False)}".encode("utf-8")
        key = self.settings.approval_hmac_secret.encode("utf-8")
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    def verify_approval(self, proposal_id: str, commands: list[str], token: str | None) -> bool:
        if not token:
            return False
        expected = self.sign_approval(proposal_id, commands)
        return hmac.compare_digest(expected, token)

    def execute_proposal(self, proposal: dict[str, Any], mode: str, owner_override: bool = False) -> dict[str, Any]:
        pid = proposal["id"]
        commands = proposal.get("commands", [])
        if not owner_override and not self.verify_approval(pid, commands, proposal.get("approval_hmac")):
            return {
                "ok": False,
                "status": "blocked_no_overseer_hmac",
                "output": "Rejected by executor: missing valid Overseer APPROVE HMAC signature.",
            }

        if mode == "shadow":
            lines = [f"[DRY-RUN (SHADOW)] Host: {proposal.get('host')}"]
            for cmd in commands:
                lines.append(f"$ {cmd}")
                lines.append("-> OK (shadow dry-run, no changes applied)")
            return {"ok": True, "status": "executed_dry_run", "output": "\n".join(lines)}

        host = str(proposal.get("host") or "local-server")
        node_cfg = self._find_node(host)
        is_local = self._is_local_node(host, node_cfg)
        ssh_args = None if is_local else (self._build_ssh_cmd(node_cfg, "bash -s") if node_cfg else None)

        if not is_local and not ssh_args:
            return {
                "ok": False,
                "status": "unsupported_remote_exec",
                "output": f"Remote execution on '{host}' is not configured (add ssh_key in nodes.json).",
            }

        script = "set -e\n" + "\n".join(str(c) for c in commands) + "\n"
        cmd_preview = "\n".join(f"$ {c}" for c in commands)

        try:
            proc = subprocess.run(
                ["bash", "-ls"] if is_local else ssh_args,  # type: ignore[arg-type]
                input=script,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=90,
            )
            combined = (proc.stdout + proc.stderr).strip()[:3500]
            out_txt = f"{cmd_preview}\n[exit={proc.returncode}]\n{combined}"
            if proc.returncode != 0:
                return {"ok": False, "status": "exec_failed", "output": out_txt}
            return {"ok": True, "status": "executed", "output": out_txt}
        except Exception as exc:
            return {"ok": False, "status": "exec_failed", "output": f"{cmd_preview}\n[error] {exc}"}
