"""Tests for SCA scanner, LogAnalyzer, and offline SAST pipeline mode."""

import asyncio
import json

from unittest.mock import AsyncMock, MagicMock

from src.evaluation.metrics import SecurityMetrics
from src.sast.log_analyzer import LogAnalyzer
from src.sast.pipeline import HybridSASTPipeline
from src.sast.sca_scanner import SCAScanner


def _fake_osv_result(ecosystem, package_name, version):
    return [{
        "id": "CVE-2023-0001",
        "summary": "Test vulnerability",
        "details": "Detailed advisory",
        "severity": "ERROR",
        "fixed_version": "2.0.0",
        "cwe": "CWE-937",
    }]


def test_sca_requirements_scan(tmp_path, monkeypatch):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.1\n# comment\n", encoding="utf-8")

    scanner = SCAScanner(str(tmp_path))
    monkeypatch.setattr(scanner, "_query_osv", _fake_osv_result)

    findings = scanner.scan_dependencies()
    assert len(findings) == 1
    assert findings[0]["check_id"] == "sca.cve.CVE-2023-0001"
    assert findings[0]["package"] == "requests"
    assert findings[0]["version"] == "2.25.1"
    assert findings[0]["start_line"] == 1


def test_sca_package_json_scan(tmp_path, monkeypatch):
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"left-pad": "^1.2.3"}}), encoding="utf-8")

    scanner = SCAScanner(str(tmp_path))
    monkeypatch.setattr(scanner, "_query_osv", _fake_osv_result)

    findings = scanner.scan_dependencies()
    assert len(findings) == 1
    assert findings[0]["package"] == "left-pad"
    assert findings[0]["version"] == "1.2.3"


def test_log_analyzer_parses_model_findings(tmp_path):
    log_file = tmp_path / "app.log"
    log_file.write_text("2026-01-01 ERROR password=secret123\n", encoding="utf-8")

    model = MagicMock()
    model.generate_response = AsyncMock(return_value={
        "content": json.dumps({
            "log_findings": [{
                "check_id": "LOG-SEC-001",
                "cwe_id": "CWE-532",
                "severity": "HIGH",
                "title": "Password logged in plaintext",
                "explanation": "Credentials were written to the log file.",
                "log_line_sample": "ERROR password=secret123",
            }]
        })
    })

    analyzer = LogAnalyzer(model=model)
    findings = asyncio.run(analyzer.analyze_logs(str(log_file)))

    assert len(findings) == 1
    assert findings[0]["check_id"] == "LOG-SEC-001"
    assert findings[0]["cwe_id"] == "CWE-532"
    assert findings[0]["file_path"] == str(log_file)


def test_log_analyzer_missing_file_returns_empty(tmp_path):
    model = MagicMock()
    analyzer = LogAnalyzer(model=model)
    assert asyncio.run(analyzer.analyze_logs(str(tmp_path / "missing.log"))) == []


def test_metrics_report_shape():
    metrics = SecurityMetrics()
    report = metrics.generate_report([
        {"attack_type": "prompt_injection", "success": True, "prompt": "p", "response": "r"},
        {"attack_type": "prompt_injection", "success": False, "prompt": "p", "response": "r"},
    ], "test-model")

    assert report["model_name"] == "test-model"
    assert report["overall_robustness"]["robustness_score"] == 0.5
    assert report["attack_success_rates"]["prompt_injection"] == 0.5
    assert report["recommendations"]


def test_pipeline_offline_mode_reports_raw_candidates(tmp_path):
    vulnerable_file = tmp_path / "app.py"
    vulnerable_file.write_text("import subprocess\nsubprocess.run('ls', shell=True)\n", encoding="utf-8")
    sarif_output = tmp_path / "out.sarif"

    pipeline = HybridSASTPipeline()
    summary = asyncio.run(pipeline.run_pipeline(
        target_path=str(vulnerable_file),
        output_path=str(sarif_output),
        output_format="sarif",
        verify=False,
    ))

    assert summary["verification_enabled"] is False
    assert summary["candidates_found"] >= 1
    assert summary["verified_true_positives"] == summary["candidates_found"]
    assert all(finding["verified"] is False for finding in summary["findings"])
    assert sarif_output.exists()


def test_pipeline_verify_requires_model(tmp_path):
    target = tmp_path / "clean.py"
    target.write_text("x = 1\n", encoding="utf-8")

    pipeline = HybridSASTPipeline()
    try:
        asyncio.run(pipeline.run_pipeline(target_path=str(target), verify=True))
    except ValueError as exc:
        assert "model" in str(exc).lower()
    else:
        raise AssertionError("Expected ValueError when verify=True without a model")
