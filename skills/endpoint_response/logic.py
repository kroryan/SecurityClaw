"""Operator-approved containment actions for Linux and Windows hosts.

Every action is a two-step operation: the first call returns a one-time
authorization token bound to a digest of the *validated* arguments; only a
second call that carries the token, echoed by the operator, executes it.

The validated arguments deliberately include the identity of the target, not
just its handle, so that the authorization cannot be redirected:

* processes are bound to PID + process name + creation time (PID reuse during
  the approval window makes the digest mismatch and the action is refused);
* files are bound to path + SHA-256 + size (a swapped or modified file is
  refused);

and the identity is checked again immediately before execution.

PowerShell scripts never interpolate operator or LLM supplied values: values
travel through environment variables of the child process.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from core.action_authorization import consume_authorization, request_authorization
from skills.endpoint_telemetry.logic import platform_name

ROOT = Path(__file__).resolve().parents[2]
QUARANTINE_DIR = ROOT / "data" / "quarantine"
QUARANTINE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
RULE_PREFIX = "SecurityClaw-Block"

ACTIONS = (
    "terminate_process",
    "block_ip",
    "unblock_ip",
    "delete_neighbor_entry",
    "quarantine_file",
    "restore_file",
)

# Terminating these takes the host down (bugcheck / kernel panic) or locks the
# operator out, which is never an acceptable containment side effect.
PROTECTED_PROCESS_NAMES = frozenset({
    # Windows
    "system", "registry", "smss", "csrss", "wininit", "winlogon", "services",
    "lsass", "lsaiso", "memory compression", "secure system", "fontdrvhost", "dwm",
    # Linux
    "systemd", "init", "kthreadd", "systemd-journald", "systemd-logind", "dbus-daemon",
})

_WINDOWS_PROTECTED_DIRS = ("Windows\\System32", "Windows\\SysWOW64", "Windows\\WinSxS", "Windows\\Boot")
_POSIX_PROTECTED_DIRS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/boot", "/proc", "/sys", "/dev")
_POSIX_PROTECTED_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/fstab", "/etc/hosts")


# ── helpers ────────────────────────────────────────────────────────────────


def _powershell(script: str, env: dict[str, str], timeout: int = 60) -> str:
    """Run a fixed PowerShell script; dynamic values arrive only via env vars."""
    child_env = {**os.environ, **env}
    completed = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive",
         "-Command", "$ErrorActionPreference = 'Stop'; " + script],
        capture_output=True, text=True, timeout=timeout, env=child_env, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "PowerShell command failed").strip()[:500])
    return completed.stdout


def _run(command: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or f"{command[0]} failed").strip()[:500])
    return completed


def _protected_networks() -> list[ipaddress._BaseNetwork]:
    networks = []
    for item in os.getenv("SECURITYCLAW_PROTECTED_IPS", "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return networks


def _validated_block_target(raw: object) -> str:
    ip = ipaddress.ip_address(str(raw or "").strip())
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise ValueError(f"Refusing to block {ip}: loopback, unspecified, multicast and reserved addresses cannot be blocked")
    if any(ip in network for network in _protected_networks()):
        raise ValueError(f"Refusing to block {ip}: it is listed in SECURITYCLAW_PROTECTED_IPS")
    return str(ip)


def _rule_base(ip: str) -> str:
    return f"{RULE_PREFIX}-{ip.replace(':', '-')}"


# ── process identity ───────────────────────────────────────────────────────


def _process_identity(pid: int) -> dict | None:
    """Return {name, start} for a live PID, or None when it does not exist."""
    if platform_name() == "windows":
        output = _powershell(
            "$p = Get-CimInstance Win32_Process -Filter (\"ProcessId = \" + [int]$env:SC_PID);"
            " if ($p) { [pscustomobject]@{ name = $p.Name; start = $p.CreationDate.ToUniversalTime().ToString('o');"
            " path = $p.ExecutablePath } | ConvertTo-Json -Compress }",
            {"SC_PID": str(pid)},
        ).strip()
        if not output:
            return None
        data = json.loads(output)
        name = re.sub(r"\.exe$", "", str(data.get("name") or ""), flags=re.IGNORECASE)
        return {"name": name, "start": str(data.get("start") or ""), "path": data.get("path")}

    proc = Path("/proc") / str(pid)
    try:
        raw_stat = (proc / "stat").read_text(encoding="utf-8", errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    # comm may contain spaces/parentheses: fields after the last ')' are fixed.
    name = raw_stat[raw_stat.index("(") + 1: raw_stat.rindex(")")]
    fields = raw_stat[raw_stat.rindex(")") + 2:].split()
    ppid, start_ticks = int(fields[1]), fields[19]
    try:
        path = os.readlink(proc / "exe")
    except OSError:
        path = None
    if ppid == 2 or pid == 2:
        raise ValueError(f"PID {pid} is a kernel thread and cannot be terminated")
    return {"name": name, "start": start_ticks, "path": path}


def _process_arguments(parameters: dict) -> dict:
    try:
        pid = int(parameters.get("pid", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("A numeric process ID is required") from exc
    if pid <= 4 or pid in {os.getpid(), os.getppid()}:
        raise ValueError("A valid non-critical process ID is required")
    identity = _process_identity(pid)
    if identity is None:
        raise ValueError(f"No running process with PID {pid}")
    if identity["name"].strip().lower() in PROTECTED_PROCESS_NAMES:
        raise ValueError(f"Refusing to terminate protected system process {identity['name']!r} (PID {pid})")
    # The digest covers name + start time, so a reused PID never matches.
    return {"pid": pid, "process_name": identity["name"], "process_start": identity["start"]}


def _same_process(arguments: dict) -> bool:
    identity = _process_identity(arguments["pid"])
    return bool(
        identity
        and identity["name"] == arguments["process_name"]
        and identity["start"] == arguments["process_start"]
    )


# ── file identity ──────────────────────────────────────────────────────────


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_protected_path(path: Path) -> bool:
    if path.is_relative_to(QUARANTINE_DIR.resolve()):
        return True
    if platform_name() == "windows":
        normalized = str(path).lower()
        system_root = os.environ.get("SystemDrive", "C:").lower() + "\\"
        return any(normalized.startswith(system_root + d.lower() + "\\") for d in _WINDOWS_PROTECTED_DIRS)
    text = str(path)
    if text in _POSIX_PROTECTED_FILES:
        return True
    return any(text == d or text.startswith(d + "/") for d in _POSIX_PROTECTED_DIRS)


def _file_arguments(parameters: dict) -> dict:
    raw = str(parameters.get("path", "") or "").strip()
    if not raw:
        raise ValueError("An existing file path is required")
    original = Path(raw).expanduser()
    if original.is_symlink():
        raise ValueError("Refusing to quarantine a symbolic link; pass the real file path")
    path = original.resolve()
    if not path.is_file():
        raise ValueError("An existing file path is required")
    if _is_protected_path(path):
        raise ValueError(f"Refusing to quarantine {path}: it is inside a protected system or quarantine directory")
    return {"path": str(path), "sha256": _sha256(path), "size": path.stat().st_size}


def _restore_arguments(parameters: dict) -> dict:
    quarantine_id = str(parameters.get("quarantine_id", "") or "").strip().lower()
    if not QUARANTINE_ID_RE.fullmatch(quarantine_id):
        raise ValueError("A valid quarantine_id is required")
    record_path = QUARANTINE_DIR / f"{quarantine_id}.json"
    if not record_path.is_file():
        raise ValueError(f"No quarantine record {quarantine_id}")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    return {"quarantine_id": quarantine_id, "path": record["original_path"], "sha256": record["sha256"]}


# ── argument validation ────────────────────────────────────────────────────


def _arguments(action: str, parameters: dict) -> dict:
    if action == "terminate_process":
        return _process_arguments(parameters)
    if action in {"block_ip", "unblock_ip"}:
        if action == "unblock_ip":
            return {"ip": str(ipaddress.ip_address(str(parameters.get("ip", "")).strip()))}
        return {"ip": _validated_block_target(parameters.get("ip"))}
    if action == "delete_neighbor_entry":
        ip = str(ipaddress.ip_address(str(parameters.get("ip", "")).strip()))
        interface = str(parameters.get("interface") or "").strip()
        if interface and not re.fullmatch(r"[A-Za-z0-9 _.:()-]{1,64}", interface):
            raise ValueError("Invalid network interface name")
        if platform_name() != "windows" and not interface:
            raise ValueError("A valid network interface is required on this platform")
        return {"ip": ip, "interface": interface}
    if action == "quarantine_file":
        return _file_arguments(parameters)
    if action == "restore_file":
        return _restore_arguments(parameters)
    raise ValueError("Unsupported endpoint response action")


# ── execution ──────────────────────────────────────────────────────────────


def _terminate(arguments: dict) -> dict:
    pid = arguments["pid"]
    if not _same_process(arguments):
        raise RuntimeError(f"PID {pid} no longer refers to the approved process; nothing was terminated")
    if platform_name() == "windows":
        # /F: malware does not honour polite close requests. /T: children too.
        _run(["taskkill", "/PID", str(pid), "/T", "/F"])
    else:
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and _same_process(arguments):
            time.sleep(0.2)
        if _same_process(arguments):
            os.kill(pid, signal.SIGKILL)
            time.sleep(0.2)
    terminated = not _same_process(arguments)
    if not terminated:
        raise RuntimeError(f"PID {pid} is still running after the termination attempt")
    return {"status": "ok", "action": "terminate_process", "pid": pid,
            "process_name": arguments["process_name"], "terminated": True}


def _block(ip: str) -> dict:
    base = _rule_base(ip)
    if platform_name() == "windows":
        # Inbound *and* outbound: containing C2 or exfiltration needs egress blocking.
        _powershell(
            "foreach ($dir in 'Inbound','Outbound') {"
            " $name = \"$env:SC_RULE-$dir\";"
            " if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {"
            "  New-NetFirewallRule -Name $name -DisplayName $name -Direction $dir -Action Block"
            "  -RemoteAddress $env:SC_TARGET_IP -Description 'Created by SecurityClaw after operator approval' | Out-Null } }",
            {"SC_RULE": base, "SC_TARGET_IP": ip},
        )
        return {"status": "ok", "action": "block_ip", "ip": ip,
                "rule_names": [f"{base}-Inbound", f"{base}-Outbound"], "directions": ["inbound", "outbound"]}
    if shutil.which("ufw"):
        for rule in (["deny", "from", ip], ["deny", "out", "to", ip]):
            # Insert at the top so the deny wins over existing allow rules;
            # ufw rejects position 1 on an empty (or other-family) ruleset.
            try:
                _run(["ufw", "insert", "1", *rule])
            except RuntimeError:
                _run(["ufw", *rule])
        return {"status": "ok", "action": "block_ip", "ip": ip, "rule_name": base,
                "directions": ["inbound", "outbound"]}
    raise RuntimeError("No supported firewall manager was found; install UFW or configure a platform adapter")


def _unblock(ip: str) -> dict:
    base = _rule_base(ip)
    if platform_name() == "windows":
        _powershell(
            "$names = @(\"$env:SC_RULE-Inbound\", \"$env:SC_RULE-Outbound\");"
            " foreach ($name in $names) { Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue };"
            # Rules created by earlier SecurityClaw versions used DisplayName only.
            " Remove-NetFirewallRule -DisplayName $env:SC_LEGACY_RULE -ErrorAction SilentlyContinue",
            {"SC_RULE": base, "SC_LEGACY_RULE": f"SecurityClaw-{ip.replace(':', '-')}"},
        )
        return {"status": "ok", "action": "unblock_ip", "ip": ip}
    if shutil.which("ufw"):
        removed = []
        for rule in (["deny", "from", ip], ["deny", "out", "to", ip]):
            try:
                _run(["ufw", "delete", *rule])
                removed.append(" ".join(rule))
            except RuntimeError:
                continue
        return {"status": "ok", "action": "unblock_ip", "ip": ip, "removed_rules": removed}
    raise RuntimeError("No supported firewall manager was found; install UFW or configure a platform adapter")


def _delete_neighbor(arguments: dict) -> dict:
    ip, interface = arguments["ip"], arguments["interface"]
    if platform_name() == "windows":
        _powershell(
            "$entries = Get-NetNeighbor -IPAddress $env:SC_TARGET_IP -ErrorAction Stop;"
            " if ($env:SC_INTERFACE) { $entries = $entries | Where-Object InterfaceAlias -eq $env:SC_INTERFACE };"
            " if (-not $entries) { throw 'No matching neighbor entry' };"
            " $entries | Remove-NetNeighbor -Confirm:$false",
            {"SC_TARGET_IP": ip, "SC_INTERFACE": interface},
        )
    else:
        _run(["ip", "neigh", "del", ip, "dev", interface])
    return {"status": "ok", "action": "delete_neighbor_entry", "ip": ip, "interface": interface}


def _quarantine(arguments: dict) -> dict:
    source = Path(arguments["path"])
    if source.is_symlink() or not source.is_file():
        raise RuntimeError("The approved file no longer exists or was replaced by a link; nothing was moved")
    if _sha256(source) != arguments["sha256"]:
        raise RuntimeError("The file changed after approval (SHA-256 mismatch); nothing was moved")
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(QUARANTINE_DIR, 0o700)
    except OSError:
        pass
    quarantine_id = uuid.uuid4().hex
    # A neutral extension prevents double-click / file-association execution.
    destination = QUARANTINE_DIR / f"{quarantine_id}.bin"
    original_stat = source.stat()
    shutil.move(str(source), destination)
    os.chmod(destination, stat.S_IRUSR)  # read-only; on Windows sets the read-only attribute
    record = {
        "quarantine_id": quarantine_id,
        "original_path": str(source),
        "original_name": source.name,
        "sha256": arguments["sha256"],
        "size": arguments["size"],
        "original_mode": oct(original_stat.st_mode & 0o7777),
        "original_mtime": datetime.fromtimestamp(original_stat.st_mtime, timezone.utc).isoformat(),
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "stored_as": str(destination),
    }
    (QUARANTINE_DIR / f"{quarantine_id}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    return {"status": "ok", "action": "quarantine_file", "source": str(source),
            "quarantine_path": str(destination), "quarantine_id": quarantine_id, "sha256": arguments["sha256"]}


def _restore(arguments: dict) -> dict:
    quarantine_id = arguments["quarantine_id"]
    stored = QUARANTINE_DIR / f"{quarantine_id}.bin"
    target = Path(arguments["path"])
    if not stored.is_file():
        raise RuntimeError(f"Quarantined content for {quarantine_id} is missing")
    if target.exists():
        raise RuntimeError(f"Refusing to overwrite existing file {target}")
    if _sha256(stored) != arguments["sha256"]:
        raise RuntimeError("Quarantined content does not match its recorded SHA-256")
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(stored, stat.S_IRUSR | stat.S_IWUSR)
    shutil.move(str(stored), target)
    record_path = QUARANTINE_DIR / f"{quarantine_id}.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    try:
        os.chmod(target, int(record.get("original_mode", "0o600"), 8))
    except (OSError, ValueError):
        pass
    record_path.rename(QUARANTINE_DIR / f"{quarantine_id}.restored.json")
    return {"status": "ok", "action": "restore_file", "path": str(target), "quarantine_id": quarantine_id}


def _execute(action: str, arguments: dict) -> dict:
    if action == "terminate_process":
        return _terminate(arguments)
    if action == "block_ip":
        return _block(arguments["ip"])
    if action == "unblock_ip":
        return _unblock(arguments["ip"])
    if action == "delete_neighbor_entry":
        return _delete_neighbor(arguments)
    if action == "quarantine_file":
        return _quarantine(arguments)
    if action == "restore_file":
        return _restore(arguments)
    raise ValueError("Unsupported endpoint response action")


def run(context: dict) -> dict:
    parameters = context.get("parameters") or {}
    action = str(parameters.get("action") or "").strip()
    arguments = _arguments(action, parameters)
    token = str(parameters.get("authorization_token") or "")
    operator_message = str(context.get("operator_message") or "")

    if not consume_authorization(token, action, arguments, operator_message):
        token = request_authorization(action, arguments)
        return {
            "status": "approval_required",
            "action": action,
            "arguments": arguments,
            "authorization_token": token,
            "expires_in_seconds": 600,
            "confirmation": f"AUTHORIZE {token}",
            "message": "This action is pending explicit approval in the operator interface; it has not executed.",
        }

    try:
        return _execute(action, arguments)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{action} timed out after {exc.timeout} seconds") from exc
    except OSError as exc:
        raise RuntimeError(f"{action} failed: {exc}") from exc
