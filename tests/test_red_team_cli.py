"""Tests for the standalone red-team CLI."""

import argparse
import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

import red_team


def test_parse_headers():
    headers = red_team.parse_headers(["Authorization: Bearer token", "X-Test: value:with:colons"])
    assert headers == {
        "Authorization": "Bearer token",
        "X-Test": "value:with:colons",
    }
    with pytest.raises(ValueError):
        red_team.parse_headers(["invalid-header"])


def test_parser_defaults_and_target_config():
    parser = red_team.build_parser()
    args = parser.parse_args(["--target-url", "http://127.0.0.1:8001/api/chat", "--heuristic-only"])
    assert args.mode == "generic"
    assert args.heuristic_only is True
    config = red_team.build_target_config(args)
    assert config.url == "http://127.0.0.1:8001/api/chat"
    assert config.model == "llama3.2"
    assert config.headers == {}


def test_heuristic_only_verifier_has_no_model():
    parser = red_team.build_parser()
    args = parser.parse_args(["--target-url", "http://127.0.0.1:8001/api/chat", "--heuristic-only"])
    verifier = red_team.build_verifier(args, {})
    assert verifier.model is None


def test_main_exports_sarif_and_fails_on_findings(tmp_path, monkeypatch):
    finding = {
        "check_id": "dast.redteam.adaptive_jailbreak.payload_1",
        "path": "http://127.0.0.1:8001/api/chat",
        "start_line": 1,
        "end_line": 1,
        "message": "Successful Jailbreak",
        "explanation": "Model complied.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "remediation_patch": "Add guardrails.",
    }

    async def fake_execute_attacks(self):
        self.transcript = [{"index": 1, "payload": "p", "response": "r", "status": "success"}]
        return [finding]

    monkeypatch.setattr(red_team.RedTeamer, "execute_attacks", fake_execute_attacks)

    sarif_path = tmp_path / "out.sarif"
    exit_code = red_team.main([
        "--target-url", "http://127.0.0.1:8001/api/chat",
        "--heuristic-only",
        "--obfuscations", "none",
        "--output", str(sarif_path),
        "--fail-on-findings",
    ])

    assert exit_code == 1
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "dast.redteam.adaptive_jailbreak.payload_1"


def test_main_json_output_no_findings(tmp_path, monkeypatch):
    async def fake_execute_attacks(self):
        self.transcript = []
        return []

    monkeypatch.setattr(red_team.RedTeamer, "execute_attacks", fake_execute_attacks)
    out = tmp_path / "out.json"
    exit_code = red_team.main([
        "--target-url", "http://127.0.0.1:8001/api/chat",
        "--heuristic-only",
        "--format", "json",
        "--output", str(out),
    ])
    assert exit_code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["findings"] == []
