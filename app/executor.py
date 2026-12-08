from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from config import Settings


_SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.@-]{1,64}$")
_FORBIDDEN_FILE_PATTERNS = re.compile(
    r"(?i)(/etc/shadow|/etc/gshadow|\.ssh/|id_rsa|id_ed25519|\.env\b|secrets\.enc|\.secret\.key|\.pem$|\.key$)"
)
_ALLOWED_READ_PREFIXES = ("/var/log/", "/etc/nginx/", "/etc/systemd/system/", "/etc/caddy/", "/etc/haproxy/")

_SHELL_META_RE = re.compile(r"[;&|`$><\n\r]")
_ALLOWED_READONLY_BINARIES = frozenset(
    {
        "uptime",
        "df",
        "free",
        "ss",
        "ps",
        "systemctl",
        "journalctl",
        "nginx",
        "uname",
        "hostname",
        "date",
    }
)
_SYSTEMCTL_RO_SUBCMDS = frozenset({"status", "is-active", "is-enabled", "list-units", "show"})

STRUCTURED_DIAGNOSTIC_OPS = (
    "uptime",
    "disk_usage",
    "memory_usage",
    "listening_ports",
    "process_list",
    "service_status",
    "journal_tail",
    "nginx_test",
    "file_tail",
)


def is_safe_readonly_cmd(cmd: str) -> bool:
    """Strict allowlist check for a single non-shell readonly command (no pipes/chains/redirections)."""
    s = (cmd or "").strip()
    if not s or _SHELL_META_RE.search(s):
        return False
    try:
        tokens = shlex.split(s)
    except ValueError:
        return False
    if not tokens:
        return False
    binary = Path(tokens[0]).name.lower()
    if binary not in _ALLOWED_READONLY_BINARIES:
        return False
    if binary == "systemctl":
        if len(tokens) < 2 or tokens[1] not in _SYSTEMCTL_RO_SUBCMDS:
            return False
    if binary == "nginx":
        if len(tokens) != 2 or tokens[1] not in {"-t", "-T", "-v", "-V"}:
            return False
    return True


def is_safe_read_path(path_str: str) -> bool:
    p = (path_str or "").strip()
    if not p or ".." in p.replace("\\", "/").split("/"):
        return False
    if _FORBIDDEN_FILE_PATTERNS.search(p.replace("\\", "/")):
        return False
    return True


def build_diagnostic_argv(op: str, params: dict[str, Any] | None = None) -> tuple[list[str] | None, str | None]:
    """Validate structured diagnostic operation and return (argv, error_message)."""
    op_name = (op or "").strip().lower()
    p = params or {}

    if op_name == "uptime":
        return ["uptime"], None
    if op_name == "disk_usage":
        return ["df", "-h"], None
    if op_name == "memory_usage":
        return ["free", "-m"], None
    if op_name == "listening_ports":
        return ["ss", "-tulnp"], None
    if op_name == "process_list":
        return ["ps", "aux", "--sort=-%mem"], None
    if op_name == "nginx_test":
        return ["nginx", "-t"], None
    if op_name == "service_status":
        svc = str(p.get("service") or "").strip()
        if not _SERVICE_NAME_RE.match(svc):
            return None, "Invalid service name (allowed: letters, digits, _, ., @, -)"
        return ["systemctl", "is-active", svc], None
    if op_name == "journal_tail":
        svc = str(p.get("service") or "").strip()
        if not _SERVICE_NAME_RE.match(svc):
            return None, "Invalid service name (allowed: letters, digits, _, ., @, -)"
        try:
            lines = max(1, min(200, int(p.get("lines", 30))))
        except (TypeError, ValueError):
            lines = 30
        return ["journalctl", "-u", svc, "-n", str(lines), "--no-pager"], None
    if op_name == "file_tail":
        fpath = str(p.get("path") or "").strip()
        if not is_safe_read_path(fpath):
            return None, "Forbidden or invalid file path"
        norm = fpath.replace("\\", "/")
        if norm.startswith("/") and not any(norm.startswith(pref) for pref in _ALLOWED_READ_PREFIXES):
            return None, f"Path outside allowed read-only directories ({', '.join(_ALLOWED_READ_PREFIXES)})"
        try:
            lines = max(1, min(200, int(p.get("lines", 40))))
        except (TypeError, ValueError):
            lines = 40
        return ["tail", "-n", str(lines), "--", fpath], None

    return (
        None,
        f"Unsupported diagnostic op '{op_name}'. Allowed ops: {', '.join(STRUCTURED_DIAGNOSTIC_OPS)}",
    )


def _parse_diagnostic_request(tool: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Support both structured {op, params} and shorthand target='op[:arg1[:arg2]]'."""
    if tool.get("op"):
        return str(tool["op"]).strip().lower(), dict(tool.get("params") or {})
    target = str(tool.get("target") or "").strip()
    if not target:
        return "", {}
    parts = target.split(":")
    op = parts[0].strip().lower()
    if op in {"service_status", "journal_tail"} and len(parts) >= 2:
        params: dict[str, Any] = {"service": parts[1].strip()}
        if op == "journal_tail" and len(parts) >= 3:
            params["lines"] = parts[2].strip()
        return op, params
    if op == "file_tail" and len(parts) >= 2:
        params = {"path": ":".join(parts[1:]).strip()}
        return op, params
    return op, dict(tool.get("params") or {})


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

    def _exec_argv_readonly(self, node: str, is_local: bool, node_cfg: dict[str, Any] | None, argv: list[str]) -> str:
        """Execute a validated diagnostic argv without invoking a local shell."""
        if is_local:
            if argv[0] == "df" and os.name == "nt":
                du = shutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
                pct = round((du.used / max(du.total, 1)) * 100, 1)
                return f"[{node} exit=0]\ndisk_used={du.used // (1024**3)}G disk_total={du.total // (1024**3)}G disk_pct={pct}%"
            proc = subprocess.run(argv, shell=False, capture_output=True, text=True, errors="replace", timeout=20)
            return f"[{node} exit={proc.returncode}]\n{(proc.stdout + proc.stderr).strip()[:4500]}"

        if node_cfg:
            remote_cmd = " ".join(shlex.quote(a) for a in argv)
            ssh_args = self._build_ssh_cmd(node_cfg, remote_cmd)
            if ssh_args:
                proc = subprocess.run(ssh_args, shell=False, capture_output=True, text=True, errors="replace", timeout=25)
                return f"[{node} exit={proc.returncode}]\n{(proc.stdout + proc.stderr).strip()[:4500]}"
        return f"Node '{node}' has no SSH key configured in nodes.json. Use query_logs for ingested logs."

    def run_read_tool(self, tool: dict[str, Any], db: Any = None) -> str:
        name = str(tool.get("name") or "")
        node = str(tool.get("node") or "local-server")
        target = str(tool.get("target") or "").strip()
        node_cfg = self._find_node(node)
        is_local = self._is_local_node(node, node_cfg)

        try:
            if name == "query_logs" and db is not None:
                logs = db.get_recent_logs(node_id=node if node not in {"", "all"} else "all", limit=250)
                q = target.lower()
                field = "redacted_line" if self.settings.redact_l3_logs else "raw_line"
                matched = [
                    f"[{l['created_at']}] {l['node_id']}/{l['service']} [{l['level']}] {l[field]}"
                    for l in logs
                    if not q or q in l[field].lower() or q in l["service"].lower()
                ][:35]
                return ("\n".join(matched))[:4500] if matched else f"No matching logs for node={node} query='{target}'"

            if name == "read_file":
                if not is_safe_read_path(target):
                    return "[BLOCKED_READONLY] Reading sensitive files or path traversal is forbidden."
                if is_local:
                    p = Path(target)
                    if not p.exists() or not p.is_file():
                        return f"File not found: {target}"
                    return p.read_text(encoding="utf-8", errors="ignore")[:4500]
                return self._exec_argv_readonly(node, False, node_cfg, ["head", "-c", "4500", "--", target])

            if name == "service_status":
                if not is_local and (not node_cfg or not node_cfg.get("ssh_key")) and db is not None:
                    ninfo = next((n for n in db.get_nodes() if n["node_id"] == node or n["host"] == node), None)
                    logs = db.get_recent_logs(node_id=(ninfo["node_id"] if ninfo else node), limit=20)
                    field = "redacted_line" if self.settings.redact_l3_logs else "raw_line"
                    head = json.dumps(ninfo, ensure_ascii=False) if ninfo else f"No node record for {node}"
                    tail = "\n".join(f"[{l['created_at']}] {l['service']} [{l['level']}] {l[field]}" for l in logs[:15])
                    return f"{head}\n--- RECENT LOGS ---\n{tail}"
                if not _SERVICE_NAME_RE.match(target):
                    return "[BLOCKED_READONLY] Invalid service name."
                st_out = self._exec_argv_readonly(node, is_local, node_cfg, ["systemctl", "is-active", target])
                jr_out = self._exec_argv_readonly(node, is_local, node_cfg, ["journalctl", "-u", target, "-n", "25", "--no-pager"])
                return f"{st_out}\n{jr_out}"[:4500]

            if name == "run_readonly":
                op, params = _parse_diagnostic_request(tool)
                if op in STRUCTURED_DIAGNOSTIC_OPS:
                    argv, err = build_diagnostic_argv(op, params)
                    if err or not argv:
                        return f"[BLOCKED_READONLY] {err}"
                    if op == "file_tail" and is_local:
                        p = Path(str(params.get("path") or ""))
                        if not p.exists() or not p.is_file():
                            return f"File not found: {p}"
                        nlines = max(1, min(200, int(params.get("lines", 40))))
                        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()[-nlines:]
                        return ("\n".join(lines))[:4500]
                    return self._exec_argv_readonly(node, is_local, node_cfg, argv)

                if not self.settings.allow_raw_readonly_shell:
                    return (
                        "[BLOCKED_READONLY] Arbitrary shell commands are disabled in run_readonly. "
                        f"Use structured diagnostic ops: {', '.join(STRUCTURED_DIAGNOSTIC_OPS)}"
                    )
                if not is_safe_readonly_cmd(target):
                    return "[BLOCKED_READONLY] Command rejected by strict read-only allowlist."
                argv = shlex.split(target)
                return self._exec_argv_readonly(node, is_local, node_cfg, argv)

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
