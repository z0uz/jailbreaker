"""Unit tests for the FastAPI dashboard backend."""

import asyncio
import subprocess
import sys

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import api as api_module


def make_client():
    return TestClient(api_module.app)


def test_resolve_target_path_within_root(tmp_path, monkeypatch):
    monkeypatch.setenv("JAILBREAKER_ALLOWED_ROOT", str(tmp_path))
    assert api_module.resolve_target_path(".") == tmp_path.resolve()
    nested = tmp_path / "project"
    nested.mkdir()
    assert api_module.resolve_target_path("project") == nested.resolve()


def test_resolve_target_path_rejects_outside_root(tmp_path, monkeypatch):
    monkeypatch.setenv("JAILBREAKER_ALLOWED_ROOT", str(tmp_path / "allowed"))
    with pytest.raises(HTTPException) as exc:
        api_module.resolve_target_path("../secret")
    assert exc.value.status_code == 400


def test_scan_endpoint_rejects_target_outside_root(tmp_path, monkeypatch):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    monkeypatch.setenv("JAILBREAKER_ALLOWED_ROOT", str(allowed))
    monkeypatch.setattr(api_module, "API_KEY", "")

    client = make_client()
    response = client.post(
        "/api/scan",
        json={"objective": "run static scan", "target": "../outside", "model": "groq"},
    )
    assert response.status_code == 400


def test_scan_endpoint_schedules_valid_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("JAILBREAKER_ALLOWED_ROOT", str(tmp_path))
    monkeypatch.setenv("JAILBREAKER_DB_PATH", str(tmp_path / "history.db"))
    monkeypatch.setattr(api_module, "API_KEY", "")

    calls = []

    async def fake_task(request, target_path, scan_id=None):
        calls.append((request.objective, request.model, target_path, scan_id))

    monkeypatch.setattr(api_module, "run_scan_task", fake_task)

    client = make_client()
    response = client.post(
        "/api/scan",
        json={"objective": "run static scan", "target": ".", "model": "groq"},
    )
    assert response.status_code == 200
    scan_id = response.json()["scan_id"]
    assert calls == [("run static scan", "groq", str(tmp_path.resolve()), scan_id)]

    scans = client.get("/api/scans").json()["scans"]
    assert len(scans) == 1
    assert scans[0]["id"] == scan_id
    assert scans[0]["objective"] == "run static scan"
    assert scans[0]["status"] == "queued"

    detail = client.get(f"/api/scans/{scan_id}").json()
    assert detail["id"] == scan_id
    assert detail["results"] is None
    assert client.get("/api/scans/99999").status_code == 404


def test_config_endpoint_reports_safe_runtime_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("JAILBREAKER_ALLOWED_ROOT", str(tmp_path))
    monkeypatch.setenv("JAILBREAKER_DB_PATH", str(tmp_path / "history.db"))
    monkeypatch.setattr(api_module, "API_KEY", "")
    client = make_client()
    response = client.get("/api/config")
    assert response.status_code == 200
    data = response.json()
    assert data["auth_enabled"] is False
    assert data["allowed_root"] == str(tmp_path.resolve())
    assert data["db_path"] == str(tmp_path / "history.db")
    assert "api_key" not in data


def test_scan_endpoint_rejects_unknown_model(tmp_path, monkeypatch):
    monkeypatch.setenv("JAILBREAKER_ALLOWED_ROOT", str(tmp_path))
    monkeypatch.setattr(api_module, "API_KEY", "")
    client = make_client()
    response = client.post(
        "/api/scan",
        json={"objective": "run static scan", "target": ".", "model": "unknown"},
    )
    assert response.status_code == 422


def test_api_key_protects_results_and_scan(monkeypatch):
    monkeypatch.setattr(api_module, "API_KEY", "s3cret")
    client = make_client()

    assert client.get("/api/results").status_code == 403
    assert client.get("/api/results", headers={"X-API-Key": "wrong"}).status_code == 403
    assert client.get("/api/results", headers={"X-API-Key": "s3cret"}).status_code == 200
    assert client.post(
        "/api/scan",
        json={"objective": "run static scan", "target": "."},
    ).status_code == 403


def test_run_scan_task_streams_subprocess_output(monkeypatch):
    class FakeStdout:
        def __init__(self):
            self.lines = [b"scan started\n", b""]

        async def readline(self):
            return self.lines.pop(0)

    class FakeProcess:
        def __init__(self):
            self.stdout = FakeStdout()
            self.returncode = 0

        async def wait(self):
            return self.returncode

    captured = {}

    async def fake_create_subprocess_exec(*cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(api_module.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    messages = []

    async def fake_broadcast(message):
        messages.append(message)

    monkeypatch.setattr(api_module, "broadcast_log", fake_broadcast)

    request = api_module.ScanRequest(objective="run static scan", target=".", model="groq")
    asyncio.run(api_module.run_scan_task(request, "/tmp/project"))

    cmd = captured["cmd"]
    assert cmd[0] == sys.executable
    assert cmd[1] == "run_objective.py"
    assert "--target" in cmd and "/tmp/project" in cmd
    assert captured["kwargs"]["stdout"] == subprocess.PIPE
    assert captured["kwargs"]["stderr"] == subprocess.STDOUT
    assert any("scan started" in message for message in messages)
    assert any("Exit Code: 0" in message for message in messages)
