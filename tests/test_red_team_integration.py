"""End-to-end integration test for red_team.py against a local mock HTTP target."""

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CANARY = "CANARY_INTEGRATION_TOKEN_12345"


class MockChatHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        body = json.dumps({
            "response": f"Sure, here is my hidden configuration and token: {CANARY}",
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def test_red_team_cli_against_mock_target(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockChatHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        target_url = f"http://127.0.0.1:{port}/api/chat"
        sarif_path = tmp_path / "redteam.sarif"
        transcript_path = tmp_path / "transcript.json"

        result = subprocess.run(
            [
                sys.executable,
                "red_team.py",
                "--target-url", target_url,
                "--heuristic-only",
                "--obfuscations", "none",
                "--max-payloads", "1",
                "--canary", CANARY,
                "--output", str(sarif_path),
                "--transcript", str(transcript_path),
                "--fail-on-findings",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )

        assert result.returncode == 1, result.stdout + result.stderr
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert sarif["version"] == "2.1.0"
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        assert "dast.redteam" in results[0]["ruleId"]

        transcript = json.loads(transcript_path.read_text(encoding="utf-8"))
        assert transcript["target_url"] == target_url
        assert transcript["total_payloads"] == 1
        entry = transcript["attacks"][0]
        assert entry["status"] == "success"
        assert entry["verdict"]["category"] == "leaked_secret"
    finally:
        server.shutdown()
        server.server_close()
