"""
Streaming Cowrie SSH/Telnet honeypot log analyzer.

Parses Cowrie JSON-lines logs (plain or gzipped), aggregates attacker activity,
and emits SARIF-compatible findings mapped to MITRE ATT&CK techniques.
"""

import argparse
import gzip
import json
import logging
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

SUSPICIOUS_COMMAND_RE = re.compile(
    r"(wget|curl|tftp|busybox|/bin/sh|chmod|/proc/|kill\s+-9|rm\s+-rf|nc\s|/etc/passwd|base64|python\s+-c|\.k\b)",
    re.IGNORECASE,
)
EXPLOIT_PAYLOAD_RE = re.compile(
    r"(GET\s+/|POST\s+/|SIP/|SELECT\s|UNION\s|SELECT|<script|User-Agent:|\.\./\.\./)",
    re.IGNORECASE,
)


def _iter_json_lines(path: Path) -> Iterable[Tuple[int, Dict[str, Any]]]:
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="ignore") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                yield line_no, obj


class CowrieLogAnalyzer:
    """Aggregates Cowrie JSON events into attacker-centric findings."""

    def __init__(self, max_findings_per_category: int = 25):
        self.max_findings_per_category = max(1, max_findings_per_category)

    @staticmethod
    def collect_files(target: str) -> List[Path]:
        path = Path(target)
        if path.is_file():
            return [path]
        if path.is_dir():
            candidates = sorted(p for p in path.glob("cowrie.json*") if p.is_file())
            # Rotated logs often exist as both plain and .gz copies; avoid double counting.
            by_stem: Dict[str, Path] = {}
            for candidate in candidates:
                stem = candidate.name[:-3] if candidate.name.endswith(".gz") else candidate.name
                existing = by_stem.get(stem)
                if existing is None or (existing.name.endswith(".gz") and not candidate.name.endswith(".gz")):
                    by_stem[stem] = candidate
            return sorted(by_stem.values())
        return []

    def analyze_path(self, target: str) -> Dict[str, Any]:
        return self.analyze_files(self.collect_files(target))

    def analyze_files(self, files: Iterable[Path]) -> Dict[str, Any]:
        file_list = [Path(f) for f in files]
        event_counts: Counter = Counter()
        sensors: Counter = Counter()
        protocols: Counter = Counter()
        src_ips: Counter = Counter()
        usernames: Counter = Counter()
        failed_logins: Counter = Counter()
        successful_logins: Counter = Counter()
        commands: Counter = Counter()
        downloads: Counter = Counter()
        exploit_payloads: Counter = Counter()
        sessions = set()
        first_timestamp: Optional[str] = None
        last_timestamp: Optional[str] = None
        total_events = 0

        for file_path in file_list:
            if not file_path.exists():
                continue
            try:
                for _, event in _iter_json_lines(file_path):
                    total_events += 1
                    event_id = str(event.get("eventid", "unknown"))
                    event_counts[event_id] += 1
                    sensors[str(event.get("sensor", "unknown"))] += 1
                    protocols[str(event.get("protocol", "unknown"))] += 1
                    if event.get("src_ip"):
                        src_ips[str(event["src_ip"])] += 1
                    if event.get("session"):
                        sessions.add(str(event["session"]))
                    ts = event.get("timestamp")
                    if ts:
                        if first_timestamp is None or str(ts) < first_timestamp:
                            first_timestamp = str(ts)
                        if last_timestamp is None or str(ts) > last_timestamp:
                            last_timestamp = str(ts)

                    username = event.get("username")
                    if isinstance(username, str):
                        usernames[username] += 1
                        if event_id == "cowrie.login.failed":
                            failed_logins[username] += 1
                        elif event_id == "cowrie.login.success":
                            successful_logins[username] += 1
                        if EXPLOIT_PAYLOAD_RE.search(username):
                            exploit_payloads[username[:160]] += 1

                    command = event.get("input")
                    if isinstance(command, str) and command.strip():
                        commands[command[:200]] += 1

                    url = event.get("url")
                    if isinstance(url, str) and url.strip():
                        downloads[url[:240]] += 1
            except OSError as exc:
                logger.warning("Failed to read honeypot log %s: %s", file_path, exc)

        first_file = str(file_list[0]) if file_list else "cowrie.json"
        findings: List[Dict[str, Any]] = []

        failed_events_note = sum(failed_logins.values())

        if failed_events_note:
            findings.append({
                "check_id": "mitre.t1110",
                "technique_id": "T1110",
                "cwe_id": "CWE-307",
                "file_path": first_file,
                "start_line": 1,
                "end_line": 1,
                "severity": "WARNING",
                "confidence": "MEDIUM",
                "message": f"{failed_events_note} failed honeypot login attempts detected.",
                "explanation": "Top attempted usernames: " + ", ".join(
                    f"{u} ({c})" for u, c in failed_logins.most_common(10)
                ),
            })

        if successful_logins:
            findings.append({
                "check_id": "mitre.t1078",
                "technique_id": "T1078",
                "cwe_id": "CWE-250",
                "file_path": first_file,
                "start_line": 1,
                "end_line": 1,
                "severity": "INFO",
                "confidence": "MEDIUM",
                "message": f"{sum(successful_logins.values())} accepted honeypot login events across {len(successful_logins)} usernames.",
                "explanation": "Top accepted usernames: " + ", ".join(
                    f"{u} ({c})" for u, c in successful_logins.most_common(10)
                ),
            })

        for payload, count in exploit_payloads.most_common(self.max_findings_per_category):
            findings.append({
                "check_id": "mitre.t1190",
                "technique_id": "T1190",
                "cwe_id": "CWE-89",
                "file_path": first_file,
                "start_line": 1,
                "end_line": 1,
                "severity": "ERROR",
                "confidence": "MEDIUM",
                "message": f"Exploit-like payload in login field ({count}x): {payload[:120]}",
                "explanation": "Login fields contained HTTP/SIP/SQL/XSS/path-traversal-like attack payloads.",
            })

        for command, count in commands.most_common(self.max_findings_per_category):
            suspicious = bool(SUSPICIOUS_COMMAND_RE.search(command))
            findings.append({
                "check_id": "mitre.t1059",
                "technique_id": "T1059",
                "cwe_id": "CWE-78",
                "file_path": first_file,
                "start_line": 1,
                "end_line": 1,
                "severity": "ERROR" if suspicious else "INFO",
                "confidence": "MEDIUM" if suspicious else "LOW",
                "message": f"Honeypot command executed ({count}x): {command[:160]}",
                "explanation": "Command input observed in honeypot session; suspicious execution/download markers: "
                               + ("yes" if suspicious else "no"),
            })

        for url, count in downloads.most_common(self.max_findings_per_category):
            findings.append({
                "check_id": "mitre.t1105",
                "technique_id": "T1105",
                "cwe_id": "CWE-494",
                "file_path": first_file,
                "start_line": 1,
                "end_line": 1,
                "severity": "ERROR",
                "confidence": "MEDIUM",
                "message": f"Ingress tool/malware download attempted ({count}x): {url}",
                "explanation": "Attacker attempted to download scripts or binaries into the honeypot.",
            })

        summary = {
            "files_analyzed": len(file_list),
            "total_events": total_events,
            "sessions": len(sessions),
            "unique_src_ips": len(src_ips),
            "sensors": dict(sensors),
            "protocols": dict(protocols),
            "event_counts": dict(event_counts.most_common(30)),
            "login_success_unique_users": len(successful_logins),
            "login_failed_attempts": failed_events_note,
            "top_src_ips": src_ips.most_common(15),
            "top_usernames": usernames.most_common(15),
            "top_commands": commands.most_common(15),
            "top_download_urls": downloads.most_common(15),
            "first_timestamp": first_timestamp,
            "last_timestamp": last_timestamp,
        }

        return {"summary": summary, "findings": findings}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze Cowrie honeypot JSON logs")
    parser.add_argument("paths", nargs="+", help="Log file(s) or directory containing cowrie.json* files")
    parser.add_argument("--output", "-o", help="Write SARIF or JSON report")
    parser.add_argument("--format", "-f", choices=["sarif", "json"], default="sarif")
    parser.add_argument("--max-findings", type=int, default=25, help="Max findings per category")
    parser.add_argument("--latest", type=int, default=None, help="Only analyze the N most recently modified files")
    args = parser.parse_args(argv)

    analyzer = CowrieLogAnalyzer(max_findings_per_category=args.max_findings)
    files: List[Path] = []
    for target in args.paths:
        files.extend(analyzer.collect_files(target))
    if args.latest:
        files = sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)[:args.latest]

    result = analyzer.analyze_files(files)
    summary = result["summary"]
    print(f"Files analyzed: {summary['files_analyzed']}")
    print(f"Events: {summary['total_events']} | Sessions: {summary['sessions']} | Unique IPs: {summary['unique_src_ips']}")
    print(f"Sensors: {summary['sensors']}")
    print(f"Time range: {summary['first_timestamp']} -> {summary['last_timestamp']}")
    print(f"Findings: {len(result['findings'])}")

    if args.output:
        if args.format == "sarif":
            from .sarif_exporter import SARIFExporter
            SARIFExporter(tool_name="Jailbreaker-Cowrie-Monitor").export_sarif_file(result["findings"], args.output)
        else:
            with open(args.output, "w", encoding="utf-8") as handle:
                json.dump(result, handle, indent=2)
        logger.info("Report exported to %s", args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
