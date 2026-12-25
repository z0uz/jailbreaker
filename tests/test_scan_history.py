"""Tests for persistent SQLite scan history."""

import json

from src.scan_history import ScanHistory


def test_scan_history_lifecycle(tmp_path):
    history = ScanHistory(str(tmp_path / "history.db"))
    scan_id = history.create_scan(
        objective="run static scan",
        target="/tmp/project",
        target_url="",
        model="groq",
    )
    assert scan_id == 1

    scan = history.get_scan(scan_id)
    assert scan["status"] == "queued"
    assert scan["target"] == "/tmp/project"
    assert scan["results"] is None

    sarif_payload = json.dumps({"version": "2.1.0", "runs": []})
    history.update_scan(scan_id, "completed", exit_code=0, results_json=sarif_payload)

    scan = history.get_scan(scan_id)
    assert scan["status"] == "completed"
    assert scan["exit_code"] == 0
    assert scan["finished_at"] is not None
    assert scan["results"]["version"] == "2.1.0"

    second_id = history.create_scan("audit logs", "/tmp/logs", "", "ollama")
    scans = history.list_scans()
    assert [item["id"] for item in scans] == [second_id, scan_id]
    assert "results" not in scans[0]
    assert len(history.list_scans(limit=1)) == 1
    assert history.get_scan(9999) is None


def test_scan_history_persists_across_instances(tmp_path):
    db_path = str(tmp_path / "shared.db")
    first = ScanHistory(db_path)
    scan_id = first.create_scan("run static scan", ".", "", "groq")
    first.update_scan(scan_id, "failed", exit_code=2)

    second = ScanHistory(db_path)
    assert second.get_scan(scan_id)["status"] == "failed"
    assert second.get_scan(scan_id)["exit_code"] == 2
