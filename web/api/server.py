from __future__ import annotations

import asyncio
import json
import logging
import os
import queue as sync_queue
import re
import threading
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import uvicorn
import yaml
from dotenv import dotenv_values, load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from core.config import Config
from core.alert_store import alert_store
from core.action_authorization import revoke_authorization
from core.graph_enrichment import enrich_graph_nodes
from core.skill_manifest import manifest_supports_current_platform
from core.skill_onboarding import discover_skill_requirements, get_missing_skill_variables
from core.chat_router.logic import (
    add_assistant_message_to_history,
    add_user_message_to_history,
    get_context_summary,
    list_conversations,
    load_conversation_history,
    run_graph,
)
from web.api.service import SecurityClawService
from web.api import auth as api_auth

ROOT = Path(__file__).resolve().parents[2]
WEB_ROOT = ROOT / "web"
DIST_DIR = WEB_ROOT / "dist"
CONFIG_PATH = ROOT / "config.yaml"
ENV_PATH = ROOT / ".env"
SKILLS_DIR = ROOT / "skills"

load_dotenv(ENV_PATH)
logger = logging.getLogger(__name__)

SECRET_NAME_RE = re.compile(r"(password|secret|token|api[_-]?key|client[_-]?secret|license[_-]?key)", re.IGNORECASE)
# config.yaml contains non-secret keys such as llm.max_tokens, so its matcher
# only treats a key as secret when the sensitive word is the key's last part.
CONFIG_SECRET_KEY_RE = re.compile(
    r"(^|[_-])(password|passwd|secret|api[_-]?key|token|auth[_-]?token|access[_-]?token|license[_-]?key|private[_-]?key)$",
    re.IGNORECASE,
)
MASK = "••••••••"
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
# Variables that change how the interpreter or child processes load code must
# never be writable from the web UI.
FORBIDDEN_ENV_KEYS = frozenset({
    "PATH", "PATHEXT", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "LD_PRELOAD",
    "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "COMSPEC",
    "NODE_OPTIONS", "SECURITYCLAW_API_TOKEN", "SECURITYCLAW_API_AUTH",
    "SECURITYCLAW_ALLOWED_HOSTS", "SECURITYCLAW_ALLOWED_ORIGINS",
})
_YAML_SCALAR_LINE_RE = re.compile(r"^(?P<indent>\s*)(?P<key>[A-Za-z0-9_.-]+)\s*:(?P<sep>\s+)(?P<value>[^#\s][^#]*?)(?P<tail>\s+#.*)?$")

CONFIG_FIELD_DEFINITIONS = [
    {"path": "agent.log_level", "section": "Agent", "label": "Log level", "type": "select", "options": ["DEBUG", "INFO", "WARNING", "ERROR"], "default": "INFO", "description": "Runtime logging detail."},
    {"path": "scheduler.heartbeat_interval_seconds", "section": "Agent", "label": "Heartbeat interval", "type": "number", "min": 10, "default": 60, "description": "Seconds between scheduler heartbeat checks."},
    {"path": "db.provider", "section": "Data source", "label": "Search provider", "type": "select", "options": ["opensearch", "elasticsearch"], "default": "opensearch"},
    {"path": "db.host", "section": "Data source", "label": "Host", "type": "text", "default": "localhost"},
    {"path": "db.port", "section": "Data source", "label": "Port", "type": "number", "min": 1, "max": 65535, "default": 9200},
    {"path": "db.logs_index", "section": "Data source", "label": "Logs index", "type": "text", "default": "logstash-*"},
    {"path": "db.use_ssl", "section": "Data source", "label": "Use TLS", "type": "boolean", "default": False},
    {"path": "db.verify_certs", "section": "Data source", "label": "Verify certificates", "type": "boolean", "default": True},
    {"path": "llm.provider", "section": "Language model", "label": "Provider", "type": "select", "options": ["ollama", "openai", "chatgpt", "openai_compatible", "anthropic", "claude_api", "codex_cli", "claude_cli"], "default": "ollama", "description": "Credentials and remote endpoints remain in .env."},
    {"path": "llm.ollama_base_url", "section": "Language model", "label": "Ollama URL", "type": "text", "providers": ["ollama"], "default": "http://localhost:11434"},
    {"path": "llm.ollama_model", "section": "Language model", "label": "Ollama chat model", "type": "text", "providers": ["ollama"], "default": "llama3"},
    {"path": "llm.ollama_embed_model", "section": "Language model", "label": "Embedding model", "type": "text", "default": "nomic-embed-text:latest", "description": "Local embedding model used for RAG."},
    {"path": "llm.temperature", "section": "Language model", "label": "Temperature", "type": "number", "min": 0, "max": 2, "step": 0.1, "default": 0.2},
    {"path": "llm.think", "section": "Language model", "label": "Model thinking mode", "type": "boolean", "providers": ["ollama"], "default": False},
    {"path": "llm.max_tokens", "section": "Language model", "label": "Maximum response tokens", "type": "number", "min": 128, "default": 4096},
    {"path": "llm.context_window", "section": "Language model", "label": "Context window", "type": "number", "min": 1024, "default": 16384},
    {"path": "llm.request_timeout_seconds", "section": "Language model", "label": "Response timeout", "type": "number", "min": 30, "default": 600, "description": "Maximum generation time in seconds."},
    {"path": "llm.embedding_timeout_seconds", "section": "Language model", "label": "Embedding timeout", "type": "number", "min": 10, "default": 120},
    {"path": "chat.supervisor_max_steps", "section": "Agent orchestration", "label": "Maximum investigation steps", "type": "number", "min": 1, "max": 8, "default": 6, "description": "Upper bound for think, tool, observation, and refinement cycles in one operator turn."},
    {"path": "rag.top_k", "section": "Retrieval", "label": "Retrieved context items", "type": "number", "min": 1, "max": 50, "default": 5},
    {"path": "rag.similarity_threshold", "section": "Retrieval", "label": "Similarity threshold", "type": "number", "min": 0, "max": 1, "step": 0.05, "default": 0.65},
    {"path": "anomaly.poll_interval_seconds", "section": "Passive detection", "label": "Anomaly polling interval", "type": "number", "min": 10, "default": 60},
    {"path": "anomaly.severity_threshold", "section": "Passive detection", "label": "Minimum anomaly severity", "type": "number", "min": 0, "max": 1, "step": 0.05, "default": 0.7},
    {"path": "anomaly.max_findings_per_poll", "section": "Passive detection", "label": "Findings per cycle", "type": "number", "min": 1, "max": 1000, "default": 50},
    {"path": "endpoint.owned_service_ports", "section": "Passive detection", "label": "SecurityClaw-owned ports", "type": "ports", "default": [7799], "description": "Comma-separated local ports excluded from endpoint connection alerts. Configured database and local LLM ports are added automatically."},
    {"path": "geoip.enabled", "section": "GeoIP", "label": "Enable GeoIP", "type": "boolean", "default": True},
    {"path": "geoip.provider", "section": "GeoIP", "label": "Provider", "type": "select", "options": ["auto", "maxmind", "ipinfo"], "default": "auto"},
    {"path": "graph_enrichment.enabled", "section": "Graph enrichment", "label": "Generate node analysis", "type": "boolean", "default": True, "description": "Create concise descriptions from collected evidence and configured security intelligence."},
    {"path": "graph_enrichment.duckduckgo_fallback", "section": "Graph enrichment", "label": "Allow web fallback", "type": "boolean", "default": True, "description": "Use DuckDuckGo Instant Answers only when specialist security sources have no useful context."},
    {"path": "graph_enrichment.external_timeout_seconds", "section": "Graph enrichment", "label": "External lookup timeout", "type": "number", "min": 2, "max": 30, "default": 6},
]


# ──────────────────────────────────────────────────────────────────────────────
# Response Highlighting
# ──────────────────────────────────────────────────────────────────────────────

def _extract_highlights(response: str) -> dict[str, list[dict[str, Any]]]:
    """Extract IPs, ports, and timestamps from response text.
    
    Returns dict with 'ips', 'ports', 'timestamps' keys, each containing
    list of dicts with 'value', 'start', 'end' positions.
    """
    highlights = {
        "ips": [],
        "ports": [],
        "timestamps": [],
    }
    
    # Pattern for IPv4 addresses
    ip_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    for match in re.finditer(ip_pattern, response):
        highlights["ips"].append({
            "value": match.group(0),
            "start": match.start(),
            "end": match.end(),
        })
    
    # Pattern for ISO timestamps (match first so we handle them before ports)
    timestamp_pattern = r'\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b'
    for match in re.finditer(timestamp_pattern, response):
        highlights["timestamps"].append({
            "value": match.group(0),
            "start": match.start(),
            "end": match.end(),
        })
    
    # Pattern for ports - match "port XXX" or "ports XXX" patterns
    port_pattern = r'\bports?\s+([0-9]{1,5})'
    for match in re.finditer(port_pattern, response):
        # Get just the port number (group 1)
        port_num = match.group(1)
        # Find the position of the port number in the match
        port_start = match.start() + match.group(0).rfind(port_num)
        port_end = port_start + len(port_num)
        highlights["ports"].append({
            "value": port_num,
            "start": port_start,
            "end": port_end,
        })
    
    return highlights


# ──────────────────────────────────────────────────────────────────────────────
# Input Validation
# ──────────────────────────────────────────────────────────────────────────────

def _validate_conversation_id(conversation_id: str) -> None:
    """Validate conversation_id contains only safe characters; raise HTTPException if invalid."""
    if (
        not conversation_id
        or len(conversation_id) > 128
        or not all(c.isascii() and (c.isalnum() or c in '-_') for c in conversation_id)
    ):
        raise HTTPException(status_code=400, detail="Invalid conversation ID format")


def _validate_skill_name(skill_name: str) -> None:
    """Validate skill_name contains only safe characters; raise HTTPException if invalid."""
    if not skill_name or len(skill_name) > 128 or not all(c.isascii() and (c.isalnum() or c == '_') for c in skill_name):
        raise HTTPException(status_code=400, detail="Invalid skill name format")


def _mask_value(name: str, value: str | None) -> str:
    if not value:
        return ""
    if SECRET_NAME_RE.search(name):
        return MASK
    return value


def _yaml_secret_lines(text: str):
    """Yield (line_index, dotted_path, match) for secret-looking scalar YAML lines."""
    stack: list[tuple[int, str]] = []
    for index, line in enumerate(text.splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        key_match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*:", line)
        if not key_match:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        key = key_match.group(1)
        path = ".".join([item[1] for item in stack] + [key])
        scalar = _YAML_SCALAR_LINE_RE.match(line)
        if scalar is None:
            stack.append((indent, key))
            continue
        value = scalar.group("value").strip()
        if CONFIG_SECRET_KEY_RE.search(key) and value not in {"''", '""', "null", "~"}:
            yield index, path, scalar


def _mask_config_text(text: str) -> str:
    lines = text.splitlines()
    for index, _path, match in list(_yaml_secret_lines(text)):
        lines[index] = f"{match.group('indent')}{match.group('key')}:{match.group('sep')}{MASK}{match.group('tail') or ''}"
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _unmask_config_text(new_text: str, current_text: str) -> str:
    """Restore secrets the UI only saw masked, keyed by their YAML path."""
    if MASK not in new_text:
        return new_text
    current = {path: match.group("value").strip() for _i, path, match in _yaml_secret_lines(current_text)}
    lines = new_text.splitlines()
    for index, path, match in list(_yaml_secret_lines(new_text)):
        if match.group("value").strip() != MASK:
            continue
        if path not in current:
            raise HTTPException(status_code=400, detail=f"Cannot restore masked secret for {path}; provide its value")
        lines[index] = f"{match.group('indent')}{match.group('key')}:{match.group('sep')}{current[path]}{match.group('tail') or ''}"
    restored = "\n".join(lines) + ("\n" if new_text.endswith("\n") else "")
    if MASK in restored:
        raise HTTPException(status_code=400, detail="Masked secret placeholders cannot be saved")
    return restored


def _quote_env_value(value: str) -> str:
    if value == "" or re.fullmatch(r"[A-Za-z0-9_./:@+,=-]+", value):
        return value
    if "'" not in value:
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _read_text(path: Path, default: str = "") -> str:
    return path.read_text(encoding="utf-8") if path.exists() else default


def _nested_value(data: dict[str, Any], path: str, default: Any = None) -> Any:
    value: Any = data
    for key in path.split("."):
        if not isinstance(value, dict):
            return default
        value = value.get(key, default)
    return value


def _set_nested_value(data: dict[str, Any], path: str, value: Any) -> None:
    keys = path.split(".")
    target = data
    for key in keys[:-1]:
        target = target.setdefault(key, {})
    target[keys[-1]] = value


def _config_fields_payload() -> list[dict[str, Any]]:
    current = yaml.safe_load(_read_text(CONFIG_PATH, "{}")) or {}
    return [{**field, "value": _nested_value(current, field["path"], field.get("default", ""))} for field in CONFIG_FIELD_DEFINITIONS]


def _normalize_config_value(definition: dict[str, Any], value: Any) -> Any:
    field_type = definition["type"]
    if field_type == "ports":
        candidates = value if isinstance(value, list) else re.split(r"[\s,]+", str(value).strip())
        ports = sorted({int(item) for item in candidates if str(item).strip()})
        if any(port < 1 or port > 65535 for port in ports):
            raise ValueError("invalid port")
        return ports
    if field_type == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in {"true", "1", "yes", "on"}:
            return True
        if isinstance(value, str) and value.strip().lower() in {"false", "0", "no", "off"}:
            return False
        raise ValueError("invalid boolean")
    if field_type == "number":
        normalized = float(value) if isinstance(value, str) and "." in value else int(value)
        if "min" in definition and normalized < definition["min"]:
            raise ValueError("below minimum")
        if "max" in definition and normalized > definition["max"]:
            raise ValueError("above maximum")
        return normalized
    if field_type == "select":
        normalized = str(value)
        if normalized not in definition.get("options", []):
            raise ValueError("invalid option")
        return normalized
    return str(value).strip()


def _short_json(payload: dict, limit: int = 1200) -> str:
    rendered = json.dumps(payload, indent=2, default=str)
    if len(rendered) <= limit:
        return rendered
    return rendered[:limit].rstrip() + " ..."


def _disabled_skill_names() -> set[str]:
    disabled = Config().get("agent", "disabled_skills", default=[])
    if not isinstance(disabled, list):
        return set()
    return {str(skill_name).strip() for skill_name in disabled if str(skill_name).strip()}


def _is_skill_enabled(skill_name: str) -> bool:
    return skill_name not in _disabled_skill_names()


def _update_skill_enabled_state(skill_name: str, enabled: bool) -> None:
    current = yaml.safe_load(_read_text(CONFIG_PATH, "")) or {}
    if not isinstance(current, dict):
        current = {}

    agent_cfg = current.setdefault("agent", {})
    disabled = agent_cfg.get("disabled_skills", [])
    if not isinstance(disabled, list):
        disabled = []

    normalized = [str(name).strip() for name in disabled if str(name).strip()]
    if enabled:
        normalized = [name for name in normalized if name != skill_name]
    elif skill_name not in normalized:
        normalized.append(skill_name)

    agent_cfg["disabled_skills"] = sorted(dict.fromkeys(normalized))
    CONFIG_PATH.write_text(yaml.safe_dump(current, sort_keys=False), encoding="utf-8")
    Config.reset()


class ChatRequest(BaseModel):
    message: str
    conversation_id: str | None = None


class GuidanceRequest(BaseModel):
    conversation_id: str
    message: str


class AlertStatusRequest(BaseModel):
    status: str


class SaveTextRequest(BaseModel):
    content: str


class SaveConfigRequest(BaseModel):
    content: str


class SaveConfigSettingsRequest(BaseModel):
    values: dict[str, Any]


class SaveEnvRequest(BaseModel):
    values: dict[str, str]


class GraphEnrichmentRequest(BaseModel):
    nodes: list[dict[str, Any]]


class ActionApprovalRequest(BaseModel):
    conversation_id: str
    skill: str
    action: str
    arguments: dict[str, Any]
    authorization_token: str


class ActionDenialRequest(BaseModel):
    conversation_id: str
    authorization_token: str


class LoginRequest(BaseModel):
    token: str


class RestartRequest(BaseModel):
    reason: str | None = None


class SkillToggleRequest(BaseModel):
    enabled: bool


class ChatStreamParser:
    @staticmethod
    def to_step_payload(event: str, data: dict[str, Any] | None, step: int, max_steps: int) -> dict[str, Any]:
        data = data or {}
        if event == "deciding":
            return {
                "kind": "thinking",
                "label": f"Thinking · step {step}/{max_steps}",
                "detail": data.get("thought") or data.get("reasoning", "Planning next move"),
                "reasoning": data.get("reasoning", ""),
                "action": data.get("action") or (
                    "answer" if data.get("response_mode") == "direct" else
                    "ask_user" if data.get("response_mode") == "clarify" else
                    "use_tools"
                ),
                "skills": data.get("skills", []),
                "debug": {
                    "parameters": data.get("parameters", {}),
                    "question_grounding": data.get("question_grounding", {}),
                },
                "step": step,
                "max_steps": max_steps,
            }
        if event == "running":
            skills = data.get("skills", [])
            label = "Fetching" if skills else "Processing"
            return {
                "kind": "fetching",
                "label": label,
                "detail": ", ".join(skills) if skills else "Running selected skills",
                "skills": skills,
                "step": step,
                "max_steps": max_steps,
            }
        if event == "observed":
            skills = data.get("skills", [])
            return {
                "kind": "tool",
                "label": f"Tool output · step {step}/{max_steps}",
                "detail": ", ".join(skills) if skills else "Observation received",
                "skills": skills,
                "debug": data.get("results", {}),
                "step": step,
                "max_steps": max_steps,
            }
        if event == "evaluated":
            satisfied = bool(data.get("satisfied", False))
            return {
                "kind": "evaluating",
                "label": "Evaluating",
                "detail": data.get("reasoning", "Checking if the answer is sufficient"),
                "satisfied": satisfied,
                "confidence": float(data.get("confidence", 0.0) or 0.0),
                "step": step,
                "max_steps": max_steps,
            }
        return {
            "kind": "processing",
            "label": event.title(),
            "detail": "Working",
            "step": step,
            "max_steps": max_steps,
        }


def _skill_dirs() -> list[Path]:
    if not SKILLS_DIR.exists():
        return []
    return sorted([
        p for p in SKILLS_DIR.iterdir()
        if p.is_dir() and (p / "logic.py").exists()
    ])


def _parse_instruction_frontmatter(content: str) -> tuple[dict[str, Any], str]:
    if not content.startswith("---\n"):
        return {}, content
    try:
        _, rest = content.split("---\n", 1)
        frontmatter, body = rest.split("\n---\n", 1)
        return yaml.safe_load(frontmatter) or {}, body
    except ValueError:
        return {}, content


def _get_skill_description(skill_name: str) -> str:
    manifest_path = SKILLS_DIR / skill_name / "manifest.yaml"
    if manifest_path.exists():
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
        return manifest.get("description", "Security analysis skill")
    return "Security analysis skill"


def _build_available_skills() -> list[dict[str, Any]]:
    skills = []
    for skill_dir in _skill_dirs():
        if skill_dir.name == "chat_router":
            continue
        if not _is_skill_enabled(skill_dir.name):
            continue
        manifest_path = skill_dir / "manifest.yaml"
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
        if not manifest_supports_current_platform(manifest or {}):
            continue
        skills.append({
            "name": skill_dir.name,
            "description": _get_skill_description(skill_dir.name),
        })
    return skills


def _skill_payload(skill_dir: Path) -> dict[str, Any]:
    manifest_path = skill_dir / "manifest.yaml"
    instruction_path = skill_dir / "instruction.md"
    manifest_raw = _read_text(manifest_path)
    instruction_raw = _read_text(instruction_path)
    manifest = yaml.safe_load(manifest_raw) if manifest_raw else {}
    manifest = manifest or {}
    platform_supported = manifest_supports_current_platform(manifest)
    frontmatter, _ = _parse_instruction_frontmatter(instruction_raw)
    return {
        "name": skill_dir.name,
        "enabled": _is_skill_enabled(skill_dir.name) and platform_supported,
        "platform_supported": platform_supported,
        "manifest": manifest,
        "manifest_raw": manifest_raw,
        "instruction_raw": instruction_raw,
        "description": manifest.get("description", "Security analysis skill"),
        "schedule_interval_seconds": frontmatter.get("schedule_interval_seconds"),
        "schedule_cron_expr": frontmatter.get("schedule_cron_expr"),
        "required_env_vars": manifest.get("required_env_vars", []),
    }


def _all_skills_payload() -> list[dict[str, Any]]:
    return [_skill_payload(skill_dir) for skill_dir in _skill_dirs()]


def _env_payload() -> dict[str, Any]:
    raw = dotenv_values(ENV_PATH)
    for key in [
        "DB_USERNAME",
        "DB_PASSWORD",
        "OLLAMA_BASE_URL",
        "LLM_PROVIDER",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_MODEL",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_MODEL",
        "CODEX_CLI_PATH",
        "CLAUDE_CLI_PATH",
        "ABUSEIPDB_API_KEY",
        "ALIENVAULT_API_KEY",
        "VIRUSTOTAL_API_KEY",
        "TALOS_CLIENT_ID",
        "TALOS_CLIENT_SECRET",
        "MAXMIND_LICENSE_KEY",
        "IPINFO_TOKEN",
    ]:
        raw.setdefault(key, "")

    skill_requirements = discover_skill_requirements()
    for vars_for_skill in skill_requirements.values():
        for spec in vars_for_skill.values():
            env_key = spec.get("env_key") or spec.get("name")
            if env_key:
                raw.setdefault(env_key, "")

    payload = {}
    for key, value in raw.items():
        payload[key] = {
            "value": _mask_value(key, value),
            "is_secret": bool(SECRET_NAME_RE.search(key)),
            "set": bool(value),
        }
    return payload


def _write_env(values: dict[str, str]) -> None:
    current = dict(dotenv_values(ENV_PATH, interpolate=False))
    for key, value in values.items():
        if not isinstance(key, str) or not ENV_KEY_RE.fullmatch(key):
            raise HTTPException(status_code=400, detail=f"Invalid environment variable name: {key!r}")
        if key.upper() in FORBIDDEN_ENV_KEYS:
            raise HTTPException(status_code=400, detail=f"{key} cannot be changed from the web interface")
        if value == MASK:
            continue
        value = "" if value is None else str(value)
        if any(ch in value for ch in "\r\n\x00"):
            raise HTTPException(status_code=400, detail=f"Value for {key} must be a single line")
        current[key] = value
    lines = [f"{key}={_quote_env_value(value)}" for key, value in current.items() if value is not None]
    ENV_PATH.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    load_dotenv(ENV_PATH, override=True)
    Config.reset()


def _chat_history_for_router(conversation_id: str) -> list[dict[str, Any]]:
    history = load_conversation_history(conversation_id)
    if not history:
        return []
    # The current user message is persisted before orchestration starts and is
    # already passed separately as user_question. Do not duplicate it in the
    # conversation context sent to the supervisor.
    if history[-1].get("role") == "user":
        history = history[:-1]
    return history[-10:]


def create_app(*, enable_scheduler: bool = True) -> FastAPI:
    service = SecurityClawService(enable_scheduler=enable_scheduler)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        service.start()
        app.state.service = service

        # Persistent SQLite checkpointer shared across all chat requests
        import sqlite3 as _sqlite3
        _conversations_db = ROOT / "data" / "conversations.db"
        _conversations_db.parent.mkdir(parents=True, exist_ok=True)
        _conn = _sqlite3.connect(str(_conversations_db), check_same_thread=False)
        try:
            from langgraph.checkpoint.sqlite import SqliteSaver as _SqliteSaver
            app.state.checkpointer = _SqliteSaver(_conn)
        except ImportError:
            from langgraph.checkpoint.memory import MemorySaver as _MemorySaver
            app.state.checkpointer = _MemorySaver()
            _conn.close()
            _conn = None

        yield

        service.stop()
        if _conn is not None:
            _conn.close()

    app = FastAPI(title="SecurityClaw Service", lifespan=lifespan)
    app.state.guidance_queues = {}
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:3000",
            "http://localhost:5173",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
        ],
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["content-type", "authorization"],
        allow_credentials=False,
    )
    # Added after CORS so it is the outermost layer: Host validation, CSRF
    # origin checks and authentication run before any route or CORS handling.
    app.middleware("http")(api_auth.security_middleware)
    if api_auth.auth_disabled():
        logger.warning("SecurityClaw API authentication is DISABLED (SECURITYCLAW_API_AUTH=disabled)")

    @app.get("/api/auth/status")
    async def auth_status(request: Request) -> dict[str, Any]:
        return {
            "auth_required": not api_auth.auth_disabled(),
            "authenticated": api_auth.is_authenticated(request),
        }

    @app.post("/api/auth/login")
    async def auth_login(request: Request, body: LoginRequest):
        if not api_auth.token_matches(body.token.strip()):
            await asyncio.sleep(0.5)
            raise HTTPException(status_code=401, detail="Invalid access token")
        response = JSONResponse({"status": "ok"})
        api_auth.set_session_cookie(response, request)
        return response

    @app.post("/api/auth/logout")
    async def auth_logout():
        response = JSONResponse({"status": "ok"})
        response.delete_cookie(api_auth.COOKIE_NAME, path="/")
        return response

    @app.get("/api/status")
    async def status() -> dict[str, Any]:
        ctx = app.state.service.context
        return {
            "agent_name": ctx.cfg.get("agent", "name", default="SecurityClaw"),
            "version": ctx.cfg.get("agent", "version", default="1.0.0"),
            "scheduler_running": ctx.runner.is_running,
            "skill_count": len(ctx.runner._skills),
            "skills_loaded": sorted(ctx.runner._skills.keys()),
            "missing_skill_vars": get_missing_skill_variables(),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    @app.get("/api/conversations")
    async def conversations() -> dict[str, Any]:
        return {"items": list_conversations()}

    @app.get("/api/conversations/{conversation_id}")
    async def conversation(conversation_id: str) -> dict[str, Any]:
        # Security: Validate conversation_id contains only safe characters
        _validate_conversation_id(conversation_id)
        
        return {
            "id": conversation_id,
            "messages": load_conversation_history(conversation_id),
            "summary": get_context_summary(conversation_id),
        }

    @app.delete("/api/conversations/{conversation_id}")
    async def delete_conversation(conversation_id: str) -> dict[str, str]:
        # Security: Validate conversation_id contains only safe characters
        _validate_conversation_id(conversation_id)
        
        conv_path = (ROOT / "conversations" / f"{conversation_id}.json").resolve()
        safe_dir = (ROOT / "conversations").resolve()
        
        # Security: Ensure resolved path is within conversations directory (prevent path traversal)
        if not str(conv_path).startswith(str(safe_dir)):
            raise HTTPException(status_code=403, detail="Access denied")
        
        if conv_path.exists():
            conv_path.unlink()
        return {"status": "ok"}

    @app.get("/api/skills")
    async def skills() -> dict[str, Any]:
        return {"items": _all_skills_payload()}

    @app.get("/api/skills/{skill_name}")
    async def skill_detail(skill_name: str) -> dict[str, Any]:
        _validate_skill_name(skill_name)
        skill_dir = SKILLS_DIR / skill_name
        if not skill_dir.exists():
            raise HTTPException(status_code=404, detail="Skill not found")
        return _skill_payload(skill_dir)

    @app.put("/api/skills/{skill_name}/enabled")
    async def set_skill_enabled(skill_name: str, body: SkillToggleRequest) -> dict[str, Any]:
        _validate_skill_name(skill_name)
        skill_dir = SKILLS_DIR / skill_name
        if not skill_dir.exists():
            raise HTTPException(status_code=404, detail="Skill not found")

        _update_skill_enabled_state(skill_name, body.enabled)
        app.state.service.restart()
        return {"status": "ok", "skill": skill_name, "enabled": body.enabled}

    @app.put("/api/skills/{skill_name}/manifest")
    async def save_skill_manifest(skill_name: str, body: SaveTextRequest) -> dict[str, str]:
        # Security: Validate skill_name contains only safe characters
        _validate_skill_name(skill_name)
        
        skill_dir = SKILLS_DIR / skill_name
        safe_dir = SKILLS_DIR.resolve()
        
        # Security: Ensure resolved path is within skills directory (prevent path traversal)
        if not skill_dir.resolve().parent == safe_dir:
            raise HTTPException(status_code=403, detail="Access denied")
        
        if not skill_dir.exists():
            raise HTTPException(status_code=404, detail="Skill not found")
        
        yaml.safe_load(body.content or "{}")
        (skill_dir / "manifest.yaml").write_text(body.content, encoding="utf-8")
        return {"status": "ok"}

    @app.put("/api/skills/{skill_name}/instruction")
    async def save_skill_instruction(skill_name: str, body: SaveTextRequest) -> dict[str, str]:
        # Security: Validate skill_name contains only safe characters
        _validate_skill_name(skill_name)
        
        skill_dir = SKILLS_DIR / skill_name
        safe_dir = SKILLS_DIR.resolve()
        
        # Security: Ensure resolved path is within skills directory (prevent path traversal)
        if not skill_dir.resolve().parent == safe_dir:
            raise HTTPException(status_code=403, detail="Access denied")
        
        if not skill_dir.exists():
            raise HTTPException(status_code=404, detail="Skill not found")
        
        (skill_dir / "instruction.md").write_text(body.content, encoding="utf-8")
        return {"status": "ok"}

    @app.get("/api/config")
    async def config() -> dict[str, Any]:
        return {
            "config_raw": _mask_config_text(_read_text(CONFIG_PATH, "")),
            "config_fields": _config_fields_payload(),
            "env": _env_payload(),
            "required_env_vars": discover_skill_requirements(),
            "missing_skill_vars": get_missing_skill_variables(),
            "disabled_skills": sorted(_disabled_skill_names()),
        }

    @app.put("/api/config")
    async def save_config(body: SaveConfigRequest) -> dict[str, str]:
        content = _unmask_config_text(body.content or "", _read_text(CONFIG_PATH, ""))
        try:
            parsed = yaml.safe_load(content or "{}")
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=400, detail="config.yaml is not valid YAML") from exc
        if parsed is not None and not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail="config.yaml must contain a mapping")
        CONFIG_PATH.write_text(content, encoding="utf-8")
        Config.reset()
        app.state.service.restart()
        return {"status": "ok"}

    @app.put("/api/config/settings")
    async def save_config_settings(body: SaveConfigSettingsRequest) -> dict[str, str]:
        definitions = {field["path"]: field for field in CONFIG_FIELD_DEFINITIONS}
        unknown = sorted(set(body.values) - set(definitions))
        if unknown:
            raise HTTPException(status_code=400, detail=f"Unsupported configuration fields: {', '.join(unknown)}")
        current = yaml.safe_load(_read_text(CONFIG_PATH, "{}")) or {}
        if not isinstance(current, dict):
            raise HTTPException(status_code=400, detail="config.yaml must contain a mapping")
        for path, value in body.values.items():
            definition = definitions[path]
            try:
                normalized = _normalize_config_value(definition, value)
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=f"Invalid value for {path}") from exc
            _set_nested_value(current, path, normalized)
        CONFIG_PATH.write_text(yaml.safe_dump(current, sort_keys=False), encoding="utf-8")
        Config.reset()
        app.state.service.restart()
        return {"status": "ok"}

    @app.put("/api/env")
    async def save_env(body: SaveEnvRequest) -> dict[str, str]:
        _write_env(body.values)
        app.state.service.restart()
        return {"status": "ok"}

    @app.post("/api/graph/enrich")
    async def enrich_graph(body: GraphEnrichmentRequest) -> dict[str, Any]:
        if len(body.nodes) > 20:
            raise HTTPException(status_code=400, detail="A maximum of 20 graph nodes can be enriched per request")
        context = app.state.service.context
        enrichments = await asyncio.to_thread(
            enrich_graph_nodes,
            body.nodes,
            llm=context.llm,
            cfg=context.cfg,
        )
        return {"items": enrichments}

    @app.post("/api/actions/approve")
    async def approve_action(body: ActionApprovalRequest) -> dict[str, Any]:
        """Execute one token-bound endpoint action after an explicit UI approval."""
        _validate_conversation_id(body.conversation_id)
        _validate_skill_name(body.skill)
        context = app.state.service.context
        skill = context.runner._skills.get(body.skill)
        manifest = skill.metadata.get("manifest", {}) if skill else {}
        if not skill or manifest.get("risk_level") != "privileged_approval_required":
            raise HTTPException(status_code=400, detail="The selected skill is not an approval-gated action capability")
        runner_context = context.runner._build_context()
        runner_context.update({
            "parameters": {
                "action": body.action,
                **body.arguments,
                "authorization_token": body.authorization_token,
            },
            "operator_message": f"AUTHORIZE {body.authorization_token}",
        })
        try:
            # Approval-gated actions are deliberately executed in the request
            # lifecycle so completion is unambiguous and no detached worker can
            # outlive or replay a single-use authorization token.
            result = context.runner.dispatch(body.skill, runner_context)
        except (KeyError, RuntimeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not isinstance(result, dict) or result.get("status") != "ok":
            raise HTTPException(status_code=409, detail="Authorization is invalid, expired, or does not match this action")

        add_user_message_to_history(body.conversation_id, f"Approved defensive action: {body.action}")
        add_assistant_message_to_history(
            body.conversation_id,
            f"The approved defensive action `{body.action}` completed successfully.",
            {"skills": [body.skill], "reasoning": "Explicit operator approval received through the action gate."},
            {body.skill: result},
        )
        return {"status": "ok", "result": result}

    @app.post("/api/actions/deny")
    async def deny_action(body: ActionDenialRequest) -> dict[str, Any]:
        _validate_conversation_id(body.conversation_id)
        revoked = revoke_authorization(body.authorization_token)
        add_user_message_to_history(body.conversation_id, "Denied pending defensive action")
        add_assistant_message_to_history(
            body.conversation_id,
            "The pending defensive action was denied and its authorization was invalidated.",
        )
        return {"status": "ok", "revoked": revoked}

    @app.get("/api/crons")
    async def crons() -> dict[str, Any]:
        items = []
        runtime_jobs = app.state.service.context.runner.scheduler.job_status
        for skill in _all_skills_payload():
            schedule_type = "manual"
            if skill.get("schedule_cron_expr"):
                schedule_type = "cron"
            elif skill.get("schedule_interval_seconds") is not None:
                schedule_type = "interval"
            items.append({
                "name": skill["name"],
                "description": skill["description"],
                "enabled": skill.get("enabled", True),
                "type": schedule_type,
                "interval_seconds": skill.get("schedule_interval_seconds"),
                "cron_expr": skill.get("schedule_cron_expr"),
                "last_run": (runtime_jobs.get(skill["name"]) or {}).get("last_run"),
                "last_result": (runtime_jobs.get(skill["name"]) or {}).get("last_result"),
                "last_error": (runtime_jobs.get(skill["name"]) or {}).get("last_error"),
            })
        return {"items": items}

    @app.get("/api/alerts")
    async def alerts() -> dict[str, Any]:
        items = alert_store.list()
        return {"items": items, "unread": sum(item.get("status") == "unread" for item in items)}

    @app.put("/api/alerts/{alert_id}/status")
    async def update_alert_status(alert_id: str, body: AlertStatusRequest) -> dict[str, Any]:
        if body.status not in {"unread", "read", "investigating", "resolved"}:
            raise HTTPException(status_code=400, detail="Invalid alert status")
        alert = alert_store.update_status(alert_id, body.status)
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return {"status": "ok", "alert": alert}

    @app.post("/api/crons/{skill_name}/run")
    async def run_scheduled_skill(skill_name: str) -> dict[str, Any]:
        _validate_skill_name(skill_name)
        runner = app.state.service.context.runner
        if skill_name not in runner.scheduler.job_names:
            raise HTTPException(status_code=404, detail="Enabled scheduled skill not found")
        result = await asyncio.to_thread(runner.scheduler.dispatch, skill_name)
        return {"status": "ok", "skill": skill_name, "result": result}

    @app.post("/api/restart")
    async def restart(_: RestartRequest | None = None) -> dict[str, str]:
        app.state.service.restart()
        return {"status": "ok", "message": "SecurityClaw service restarted"}

    @app.post("/api/chat/stream")
    async def chat_stream(body: ChatRequest):
        conversation_id = body.conversation_id or str(uuid.uuid4())[:8]
        _validate_conversation_id(conversation_id)
        add_user_message_to_history(conversation_id, body.message)
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue()
        done = asyncio.Event()
        result_box: dict[str, Any] = {}
        error_box: dict[str, str] = {}
        timeline_events: list[dict[str, Any]] = []
        guidance_queue = app.state.guidance_queues.setdefault(
            conversation_id,
            sync_queue.Queue(),
        )

        def guidance_provider() -> str:
            guidance = []
            while True:
                try:
                    guidance.append(guidance_queue.get_nowait())
                except sync_queue.Empty:
                    break
            return "\n".join(guidance)

        def callback(event: str, data: dict[str, Any], step: int, max_steps: int) -> None:
            if event == "token":
                loop.call_soon_threadsafe(
                    queue.put_nowait,
                    (
                        "token",
                        {
                            "phase": data.get("phase", ""),
                            "token": data.get("token", ""),
                            "step": step,
                            "max_steps": max_steps,
                        },
                    ),
                )
                return

            payload = ChatStreamParser.to_step_payload(event, data, step, max_steps)
            timeline_events.append(payload)
            loop.call_soon_threadsafe(queue.put_nowait, ("step", payload))

        def worker() -> None:
            try:
                ctx = app.state.service.context
                instruction = _read_text(ROOT / "core" / "chat_router" / "instruction.md")
                orchestration = run_graph(
                    user_question=body.message,
                    available_skills=_build_available_skills(),
                    runner=ctx.runner,
                    llm=ctx.llm,
                    instruction=instruction,
                    cfg=ctx.cfg,
                    conversation_history=_chat_history_for_router(conversation_id),
                    step_callback=callback,
                    checkpointer=app.state.checkpointer,
                    thread_id=f"{conversation_id}-{uuid.uuid4().hex[:8]}",
                    guidance_provider=guidance_provider,
                )
                result_box.update(orchestration)
                add_assistant_message_to_history(
                    conversation_id,
                    orchestration.get("response", ""),
                    orchestration.get("routing", {}),
                    orchestration.get("skill_results", {}),
                    trace=orchestration.get("trace", []),
                    agent_timeline=timeline_events,
                )
            except Exception as exc:
                error_box["message"] = str(exc)
                add_assistant_message_to_history(
                    conversation_id,
                    f"The request could not be completed: {exc}",
                    error=True,
                )
            finally:
                loop.call_soon_threadsafe(done.set)

        threading.Thread(
            target=worker,
            name=f"securityclaw-chat-{conversation_id}",
            daemon=True,
        ).start()

        async def event_stream():
            yield _sse("meta", {"conversation_id": conversation_id})
            while not done.is_set() or not queue.empty():
                try:
                    event, payload = await asyncio.wait_for(queue.get(), timeout=0.25)
                    yield _sse(event, payload)
                except asyncio.TimeoutError:
                    continue
            if error_box:
                yield _sse("error", {"message": error_box["message"]})
            else:
                response_text = result_box.get("response", "")
                yield _sse("response", {
                    "conversation_id": conversation_id,
                    "response": response_text,
                    "highlights": _extract_highlights(response_text),
                    "routing": result_box.get("routing", {}),
                    "trace": result_box.get("trace", []),
                    "skill_results": result_box.get("skill_results", {}),
                    "agent_timeline": timeline_events,
                })
            yield _sse("done", {"conversation_id": conversation_id})

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/chat/guidance")
    async def chat_guidance(body: GuidanceRequest) -> dict[str, str]:
        _validate_conversation_id(body.conversation_id)
        message = body.message.strip()
        if not message:
            raise HTTPException(status_code=400, detail="Guidance message is required")
        guidance_queue = app.state.guidance_queues.setdefault(
            body.conversation_id,
            sync_queue.Queue(),
        )
        guidance_queue.put(message)
        return {"status": "queued", "conversation_id": body.conversation_id}

    if DIST_DIR.exists():
        assets_dir = DIST_DIR / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/favicon.ico", include_in_schema=False)
        async def favicon() -> Response:
            favicon_path = DIST_DIR / "favicon.ico"
            if favicon_path.is_file():
                return FileResponse(favicon_path)
            return Response(status_code=204)

        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa_fallback(full_path: str):
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not Found")

            requested_path = (DIST_DIR / full_path).resolve()
            if requested_path.is_relative_to(DIST_DIR.resolve()) and requested_path.is_file():
                return FileResponse(requested_path)
            return FileResponse(DIST_DIR / "index.html")
    else:
        @app.get("/")
        async def root() -> dict[str, str]:
            return {
                "message": "SecurityClaw web frontend is not built yet.",
                "hint": "Run `python main.py web-build` and then `python main.py service`."
            }

    return app


def _sse(event: str, payload: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, default=str)}\n\n"


app = create_app(enable_scheduler=os.getenv("SECURITYCLAW_API_ONLY") != "1")


def run_service(host: str = "127.0.0.1", port: int = 7799, enable_scheduler: bool = True) -> None:
    if api_auth.auth_disabled() and not api_auth.is_loopback_host(host):
        raise SystemExit(
            "Refusing to start: SECURITYCLAW_API_AUTH=disabled is only allowed on a loopback bind (127.0.0.1)."
        )
    extra_hosts = api_auth.discover_bind_hosts(host)
    if extra_hosts:
        configured = [item for item in os.getenv("SECURITYCLAW_ALLOWED_HOSTS", "").split(",") if item.strip()]
        os.environ["SECURITYCLAW_ALLOWED_HOSTS"] = ",".join(dict.fromkeys(configured + extra_hosts))
    os.environ["SECURITYCLAW_API_ONLY"] = "0" if enable_scheduler else "1"
    os.environ["SECURITYCLAW_API_PORT"] = str(port)
    if not api_auth.auth_disabled():
        token = api_auth.get_api_token()
        display_host = "127.0.0.1" if host in {"0.0.0.0", "::", ""} else host
        source = "SECURITYCLAW_API_TOKEN" if os.getenv("SECURITYCLAW_API_TOKEN") else str(api_auth.TOKEN_PATH)
        print(f"SecurityClaw API token: stored in {source}")
        # The token travels in the URL fragment, which browsers never send to
        # the server, so it does not end up in access logs.
        print(f"Open the UI with: http://{display_host}:{port}/#token={token}")
    uvicorn.run(
        create_app(enable_scheduler=enable_scheduler),
        host=host,
        port=port,
        reload=False,
    )
