"""Regression tests for the security hardening of the API and response actions."""

from __future__ import annotations

import asyncio
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest

TOKEN = "unit-test-token-0123456789abcdef"


async def _request(app, method, path, base_url="http://localhost", **kwargs):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=base_url) as client:
        return await client.request(method, path, **kwargs)


def _call(app, method, path, **kwargs):
    return asyncio.run(_request(app, method, path, **kwargs))


@pytest.fixture
def secured_app(monkeypatch):
    """App with authentication enabled and a fake service."""
    from web.api import server

    monkeypatch.delenv("SECURITYCLAW_API_AUTH", raising=False)
    monkeypatch.delenv("SECURITYCLAW_ALLOWED_HOSTS", raising=False)
    monkeypatch.setenv("SECURITYCLAW_API_TOKEN", TOKEN)

    class _Runner:
        _skills = {}
        is_running = False

    context = SimpleNamespace(runner=_Runner(), llm=SimpleNamespace(), cfg=SimpleNamespace(get=lambda *a, **k: k.get("default")))
    service = SimpleNamespace(context=context, start=lambda: None, stop=lambda: None, restart=lambda: None)
    with patch.object(server, "SecurityClawService", lambda **kwargs: service):
        app = server.create_app(enable_scheduler=False)
    app.state.service = service
    return app


# ── authentication ─────────────────────────────────────────────────────────


def test_api_rejects_unauthenticated_requests(secured_app):
    for method, path in [("GET", "/api/config"), ("PUT", "/api/env"), ("POST", "/api/actions/approve"),
                         ("GET", "/api/conversations"), ("POST", "/api/chat/stream")]:
        response = _call(secured_app, method, path, json={})
        assert response.status_code == 401, (method, path)


def test_api_accepts_bearer_token(secured_app):
    with patch("web.api.server.list_conversations", return_value=[]):
        response = _call(secured_app, "GET", "/api/conversations", headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"


def test_wrong_token_is_rejected(secured_app):
    response = _call(secured_app, "GET", "/api/conversations", headers={"Authorization": "Bearer nope"})
    assert response.status_code == 401
    assert _call(secured_app, "POST", "/api/auth/login", json={"token": "nope"}).status_code == 401


def test_login_sets_strict_httponly_cookie_that_authenticates(secured_app):
    async def flow():
        transport = httpx.ASGITransport(app=secured_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
            login = await client.post("/api/auth/login", json={"token": TOKEN})
            status = await client.get("/api/auth/status")
            return login, status

    login, status = asyncio.run(flow())
    assert login.status_code == 200
    cookie = login.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert status.json() == {"auth_required": True, "authenticated": True}


def test_dns_rebinding_host_header_is_rejected(secured_app):
    response = _call(secured_app, "GET", "/api/auth/status", base_url="http://attacker.example")
    assert response.status_code == 400


def test_cross_origin_state_change_is_rejected(secured_app):
    response = _call(
        secured_app, "POST", "/api/restart",
        headers={"Authorization": f"Bearer {TOKEN}", "Origin": "https://evil.example"},
        json={},
    )
    assert response.status_code == 403


def test_disabled_auth_cannot_be_exposed_on_the_network(monkeypatch):
    from web.api import server

    monkeypatch.setenv("SECURITYCLAW_API_AUTH", "disabled")
    with pytest.raises(SystemExit):
        server.run_service(host="0.0.0.0", port=7799)


# ── path traversal ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("conversation_id", ["../../skills/x/manifest", "..\\..\\evil", "a/b", "x" * 200])
def test_chat_endpoints_reject_traversal_conversation_ids(secured_app, conversation_id):
    headers = {"Authorization": f"Bearer {TOKEN}"}
    with patch("web.api.server.add_user_message_to_history") as add:
        stream = _call(secured_app, "POST", "/api/chat/stream", headers=headers,
                       json={"message": "hi", "conversation_id": conversation_id})
        guidance = _call(secured_app, "POST", "/api/chat/guidance", headers=headers,
                         json={"message": "hi", "conversation_id": conversation_id})
    assert stream.status_code == 400
    assert guidance.status_code == 400
    add.assert_not_called()


def test_conversation_store_refuses_paths_outside_its_directory(tmp_path, monkeypatch):
    from core.chat_router import logic

    monkeypatch.setattr(logic, "CONVERSATIONS_DIR", tmp_path / "conversations")
    with pytest.raises(ValueError):
        logic.save_conversation_history("../escape", [])
    assert logic.load_conversation_history("../escape") == []
    assert not (tmp_path / "escape.json").exists()
    logic.save_conversation_history("ok-id_1", [{"role": "user", "content": "ñ"}])
    assert logic.load_conversation_history("ok-id_1")[0]["content"] == "ñ"


# ── .env and config.yaml handling ──────────────────────────────────────────


def test_env_writer_rejects_line_injection_and_dangerous_keys(tmp_path, monkeypatch):
    from fastapi import HTTPException
    from web.api import server

    monkeypatch.setattr(server, "ENV_PATH", tmp_path / ".env")
    for values in ({"OPENAI_API_KEY": "abc\nLD_PRELOAD=/tmp/x.so"}, {"PATH": "/tmp"},
                   {"BAD KEY": "x"}, {"SECURITYCLAW_API_AUTH": "disabled"}):
        with pytest.raises(HTTPException):
            server._write_env(values)
    assert not (tmp_path / ".env").exists()


def test_env_writer_round_trips_special_characters(tmp_path, monkeypatch):
    from dotenv import dotenv_values
    from web.api import server

    monkeypatch.setattr(server, "ENV_PATH", tmp_path / ".env")
    monkeypatch.setattr(server.Config, "reset", lambda: None)
    values = {"DB_PASSWORD": "p@ss word#1 $HOME", "OTHER": "it's \"quoted\" \\ back", "PLAIN": "abc"}
    server._write_env(values)
    assert dotenv_values(tmp_path / ".env", interpolate=False) == values


def test_config_secrets_are_masked_and_restored_on_save():
    from web.api import server

    original = (
        "db:\n  host: localhost\n  password: s3cr3t  # keep\n"
        "llm:\n  max_tokens: 4096\n  openai_api_key: sk-123\n"
    )
    masked = server._mask_config_text(original)
    assert "s3cr3t" not in masked and "sk-123" not in masked
    assert "max_tokens: 4096" in masked
    assert "# keep" in masked

    edited = masked.replace("host: localhost", "host: opensearch")
    restored = server._unmask_config_text(edited, original)
    assert "password: s3cr3t  # keep" in restored
    assert "openai_api_key: sk-123" in restored
    assert "host: opensearch" in restored


# ── threat intel privacy ───────────────────────────────────────────────────


@pytest.mark.parametrize("ip", ["10.0.0.5", "192.168.1.10", "127.0.0.1", "fe80::1", "100.64.0.1"])
def test_reputation_lookup_never_sends_internal_ips(monkeypatch, ip):
    from skills.threat_analyst import reputation_intel

    monkeypatch.setattr(reputation_intel, "_runtime_key", lambda *a: "key")
    monkeypatch.setattr(reputation_intel.requests, "get",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("external call")))
    monkeypatch.setattr(reputation_intel.requests, "post",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("external call")))
    result = reputation_intel.get_ip_reputation(ip)
    assert result["skipped_reason"] == "non_public_ip"


def test_reputation_accepts_public_ipv6():
    from skills.threat_analyst import reputation_intel

    assert reputation_intel._is_valid_ip("2001:4860:4860::8888")
    assert not reputation_intel._is_valid_ip("999.1.1.1")


# ── CLI LLM provider ───────────────────────────────────────────────────────


@pytest.mark.parametrize("command", ["codex", "claude"])
def test_cli_provider_sends_prompt_on_stdin_without_tools(monkeypatch, command):
    from core import llm_provider

    captured = {}

    def fake_run(args, **kwargs):
        captured.update(args=args, kwargs=kwargs)
        return subprocess.CompletedProcess(args, 0, "answer", "")

    monkeypatch.setattr(llm_provider.subprocess, "run", fake_run)
    provider = llm_provider.CLIProvider(command)
    secret_prompt = "x" * 40000  # longer than the Windows command line limit
    assert provider.chat([{"role": "user", "content": secret_prompt}]) == "answer"
    assert all(secret_prompt not in str(arg) for arg in captured["args"])
    assert secret_prompt in captured["kwargs"]["input"]
    if command == "codex":
        assert captured["args"][captured["args"].index("--sandbox") + 1] == "read-only"
    else:
        assert captured["args"][captured["args"].index("--tools") + 1] == ""


# ── endpoint response safety ───────────────────────────────────────────────


def test_pid_reuse_after_approval_request_is_refused(monkeypatch):
    from skills.endpoint_response import logic as er

    identity = {"name": "malware", "start": "t1", "path": None}
    monkeypatch.setattr(er, "_process_identity", lambda pid: dict(identity))
    monkeypatch.setattr(er, "_execute", lambda *a: (_ for _ in ()).throw(AssertionError("must not run")))
    request = er.run({"parameters": {"action": "terminate_process", "pid": 5555}, "operator_message": ""})

    identity.update(name="explorer", start="t2")  # PID recycled by another process
    retry = er.run({
        "parameters": {"action": "terminate_process", "pid": 5555, "authorization_token": request["authorization_token"]},
        "operator_message": request["confirmation"],
    })
    assert retry["status"] == "approval_required"


def test_protected_processes_cannot_be_targeted(monkeypatch):
    from skills.endpoint_response import logic as er

    monkeypatch.setattr(er, "_process_identity", lambda pid: {"name": "lsass", "start": "t", "path": None})
    with pytest.raises(ValueError, match="protected"):
        er._arguments("terminate_process", {"pid": 700})


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "10.0.0.1"])
def test_block_ip_refuses_unsafe_targets(monkeypatch, ip):
    from skills.endpoint_response import logic as er

    monkeypatch.setenv("SECURITYCLAW_PROTECTED_IPS", "10.0.0.0/24")
    with pytest.raises(ValueError):
        er._arguments("block_ip", {"ip": ip})


def test_block_ip_covers_inbound_and_outbound_with_ufw(monkeypatch):
    from skills.endpoint_response import logic as er

    commands = []
    monkeypatch.setattr(er, "platform_name", lambda: "linux")
    monkeypatch.setattr(er.shutil, "which", lambda name: "/usr/sbin/ufw")
    monkeypatch.setattr(er, "_run", lambda cmd, timeout=60: commands.append(cmd))
    result = er._execute("block_ip", {"ip": "203.0.113.7"})
    assert result["directions"] == ["inbound", "outbound"]
    assert ["ufw", "insert", "1", "deny", "from", "203.0.113.7"] in commands
    assert ["ufw", "insert", "1", "deny", "out", "to", "203.0.113.7"] in commands


def test_quarantine_is_bound_to_file_hash_and_reversible(tmp_path, monkeypatch):
    from skills.endpoint_response import logic as er

    monkeypatch.setattr(er, "QUARANTINE_DIR", tmp_path / "quarantine")
    sample = tmp_path / "dropper.exe"
    sample.write_bytes(b"payload-v1")
    approved = er._arguments("quarantine_file", {"path": str(sample)})

    sample.write_bytes(b"payload-v2")
    with pytest.raises(RuntimeError, match="SHA-256"):
        er._execute("quarantine_file", approved)
    assert sample.exists()

    approved = er._arguments("quarantine_file", {"path": str(sample)})
    result = er._execute("quarantine_file", approved)
    assert not sample.exists()
    assert result["quarantine_path"].endswith(".bin")
    assert (tmp_path / "quarantine" / f"{result['quarantine_id']}.json").is_file()

    restored = er._execute("restore_file", er._arguments("restore_file", {"quarantine_id": result["quarantine_id"]}))
    assert restored["status"] == "ok"
    assert sample.read_bytes() == b"payload-v2"


def test_quarantine_refuses_quarantine_directory_itself(tmp_path, monkeypatch):
    from skills.endpoint_response import logic as er

    monkeypatch.setattr(er, "QUARANTINE_DIR", tmp_path / "quarantine")
    (tmp_path / "quarantine").mkdir()
    inside = tmp_path / "quarantine" / "x.bin"
    inside.write_bytes(b"x")
    with pytest.raises(ValueError, match="protected"):
        er._arguments("quarantine_file", {"path": str(inside)})
