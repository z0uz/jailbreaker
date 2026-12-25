"""
Streaming Cowrie SSH/Telnet honeypot log analyzer.

Parses Cowrie JSON-lines logs (plain or gzipped), aggregates attacker activity,
and emits SARIF-compatible findings mapped to MITRE ATT&CK techniques with
per-IP / per-command evidence details.
"""

import argparse
import gzip
import json
import logging
import re
from collections import Counter, defaultdict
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


def _new_stats() -> Dict[str, Any]:
    return {
        "count": 0,
        "src_ips": Counter(),
        "sensors": Counter(),
        "protocols": Counter(),
        "usernames": Counter(),
        "first": None,
        "last": None,
        "sample_session": None,
    }


def _update_stats(stats: Dict[str, Any], event: Dict[str, Any]) -> None:
    stats["count"] += 1
    if event.get("src_ip"):
        stats["src_ips"][str(event["src_ip"])] += 1
    if event.get("sensor"):
        stats["sensors"][str(event["sensor"])] += 1
    if event.get("protocol"):
        stats["protocols"][str(event["protocol"])] += 1
    username = event.get("username")
    if isinstance(username, str) and username:
        stats["usernames"][username] += 1
    ts = str(event.get("timestamp")) if event.get("timestamp") else None
    if ts:
        if stats["first"] is None or ts < stats["first"]:
            stats["first"] = ts
        if stats["last"] is None or ts > stats["last"]:
            stats["last"] = ts
    if stats["sample_session"] is None and event.get("session"):
        stats["sample_session"] = str(event["session"])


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

        failed_stats: Dict[str, Dict[str, Any]] = defaultdict(_new_stats)
        success_stats: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(_new_stats)
        exploit_stats: Dict[str, Dict[str, Any]] = defaultdict(_new_stats)
        command_stats: Dict[str, Dict[str, Any]] = defaultdict(_new_stats)
        download_stats: Dict[str, Dict[str, Any]] = defaultdict(_new_stats)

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
                    src_ip = str(event["src_ip"]) if event.get("src_ip") else ""
                    if src_ip:
                        src_ips[src_ip] += 1
                    if event.get("session"):
                        sessions.add(str(event["session"]))
                    ts = str(event.get("timestamp")) if event.get("timestamp") else None
                    if ts:
                        if first_timestamp is None or ts < first_timestamp:
                            first_timestamp = ts
                        if last_timestamp is None or ts > last_timestamp:
                            last_timestamp = ts

                    username = event.get("username")
                    if isinstance(username, str):
                        usernames[username] += 1
                        if event_id == "cowrie.login.failed":
                            failed_logins[username] += 1
                            _update_stats(failed_stats[src_ip or "unknown"], event)
                        elif event_id == "cowrie.login.success":
                            successful_logins[username] += 1
                            _update_stats(success_stats[(src_ip or "unknown", username)], event)
                        if EXPLOIT_PAYLOAD_RE.search(username):
                            exploit_payloads[username[:160]] += 1
                            _update_stats(exploit_stats[username[:160]], event)

                    command = event.get("input")
                    if isinstance(command, str) and command.strip():
                        key = command[:200]
                        commands[key] += 1
                        _update_stats(command_stats[key], event)

                    url = event.get("url")
                    if isinstance(url, str) and url.strip():
                        key = url[:240]
                        downloads[key] += 1
                        _update_stats(download_stats[key], event)
            except OSError as exc:
                logger.warning("Failed to read honeypot log %s: %s", file_path, exc)

        first_file = str(file_list[0]) if file_list else "cowrie.json"
        findings: List[Dict[str, Any]] = []

        def base_finding(check_id: str, technique_id: str, cwe_id: str, severity: str, confidence: str,
                         message: str, explanation: str) -> Dict[str, Any]:
            return {
                "check_id": check_id,
                "technique_id": technique_id,
                "cwe_id": cwe_id,
                "file_path": first_file,
                "start_line": 1,
                "end_line": 1,
                "severity": severity,
                "confidence": confidence,
                "message": message,
                "explanation": explanation,
                "remediation_patch": "Honeypot telemetry: block source IPs, capture IOCs, and review exposed services.",
            }

        def add_evidence(finding: Dict[str, Any], stats: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> None:
            finding["count"] = stats["count"]
            finding["src_ips"] = dict(stats["src_ips"].most_common(10))
            finding["sensors"] = dict(stats["sensors"].most_common(5))
            finding["protocols"] = dict(stats["protocols"].most_common(5))
            finding["first_seen"] = stats["first"]
            finding["last_seen"] = stats["last"]
            if stats.get("sample_session"):
                finding["sample_session"] = stats["sample_session"]
            if stats.get("usernames"):
                finding["usernames"] = dict(stats["usernames"].most_common(10))
            if extra:
                finding["details"] = extra

        # T1110: failed logins aggregated per source IP
        for ip, stats in sorted(failed_stats.items(), key=lambda kv: kv[1]["count"], reverse=True)[:self.max_findings_per_category]:
            top_users = ", ".join(f"{user} ({count})" for user, count in stats["usernames"].most_common(5))
            finding = base_finding(
                "mitre.t1110", "T1110", "CWE-307", "WARNING", "HIGH",
                f"{stats['count']} failed login attempts from {ip}",
                f"Source IP {ip} generated {stats['count']} failed login events against the honeypot. "
                f"Top attempted usernames: {top_users or 'n/a'}.",
            )
            finding["src_ip"] = ip
            add_evidence(finding, stats)
            findings.append(finding)

        # T1078: accepted logins aggregated per (IP, username)
        for (ip, username), stats in sorted(
            success_stats.items(), key=lambda kv: kv[1]["count"], reverse=True
        )[:self.max_findings_per_category]:
            finding = base_finding(
                "mitre.t1078", "T1078", "CWE-250", "INFO", "MEDIUM",
                f"{stats['count']} accepted honeypot login(s) from {ip} as '{username}'",
                f"Source IP {ip} logged into the honeypot {stats['count']} time(s) using username '{username}'. "
                "In Cowrie this indicates successful credential guessing or a botnet default credential.",
            )
            finding["src_ip"] = ip
            finding["username"] = username
            add_evidence(finding, stats)
            findings.append(finding)

        # T1190: exploit-like payloads in login fields
        for payload, stats in sorted(
            exploit_stats.items(), key=lambda kv: kv[1]["count"], reverse=True
        )[:self.max_findings_per_category]:
            finding = base_finding(
                "mitre.t1190", "T1190", "CWE-89", "ERROR", "MEDIUM",
                f"Exploit-like payload in login field ({stats['count']}x): {payload[:160]}",
                "Login field contained an HTTP/SIP/SQL/XSS/path-traversal-style payload. "
                f"Observed from {len(stats['src_ips'])} source IP(s): {', '.join(list(stats['src_ips'])[:5])}.",
            )
            finding["payload"] = payload
            add_evidence(finding, stats)
            findings.append(finding)

        # T1059: commands executed in honeypot sessions
        for command, stats in sorted(
            command_stats.items(), key=lambda kv: kv[1]["count"], reverse=True
        )[:self.max_findings_per_category]:
            suspicious = bool(SUSPICIOUS_COMMAND_RE.search(command))
            finding = base_finding(
                "mitre.t1059", "T1059", "CWE-78", "ERROR" if suspicious else "INFO",
                "MEDIUM" if suspicious else "LOW",
                f"Honeypot command executed ({stats['count']}x): {command[:160]}",
                f"Command was executed in honeypot session(s) from {len(stats['src_ips'])} source IP(s). "
                f"Suspicious download/execution markers: {'yes' if suspicious else 'no'}. "
                f"Sample session: {stats.get('sample_session') or 'n/a'}.",
            )
            finding["command"] = command
            finding["suspicious"] = suspicious
            add_evidence(finding, stats)
            findings.append(finding)

        # T1105: ingress tool/malware download attempts
        for url, stats in sorted(
            download_stats.items(), key=lambda kv: kv[1]["count"], reverse=True
        )[:self.max_findings_per_category]:
            finding = base_finding(
                "mitre.t1105", "T1105", "CWE-494", "ERROR", "HIGH",
                f"Ingress tool/malware download attempted ({stats['count']}x): {url}",
                f"Attacker attempted to download {url} into the honeypot {stats['count']} time(s) "
                f"from {len(stats['src_ips'])} source IP(s).",
            )
            finding["url"] = url
            add_evidence(finding, stats)
            findings.append(finding)

        summary = {
            "files_analyzed": len(file_list),
            "total_events": total_events,
            "sessions": len(sessions),
            "unique_src_ips": len(src_ips),
            "sensors": dict(sensors),
            "protocols": dict(protocols),
            "event_counts": dict(event_counts.most_common(30)),
            "login_success_unique_users": len(successful_logins),
            "login_success_events": sum(successful_logins.values()),
            "login_failed_attempts": sum(failed_logins.values()),
            "top_src_ips": src_ips.most_common(15),
            "top_usernames": usernames.most_common(15),
            "top_commands": commands.most_common(15),
            "top_download_urls": downloads.most_common(15),
            "first_timestamp": first_timestamp,
            "last_timestamp": last_timestamp,
            "findings_by_technique": dict(Counter(f["technique_id"] for f in findings)),
        }

        return {"summary": summary, "findings": findings}


def _print_finding(index: int, finding: Dict[str, Any]) -> None:
    print(f"\n[{index}] {finding['technique_id']} ({finding['severity']}) — {finding['message']}")
    print(f"    Explanation: {finding['explanation']}")
    evidence_bits = []
    if finding.get("count") is not None:
        evidence_bits.append(f"count={finding['count']}")
    if finding.get("src_ips"):
        evidence_bits.append("top_src_ips=" + ", ".join(
            f"{ip} ({count})" for ip, count in list(finding["src_ips"].items())[:5]
        ))
    if finding.get("sensors"):
        evidence_bits.append("sensors=" + ", ".join(finding["sensors"].keys()))
    if finding.get("protocols"):
        evidence_bits.append("protocols=" + ", ".join(finding["protocols"].keys()))
    if finding.get("first_seen"):
        evidence_bits.append(f"first_seen={finding['first_seen']}")
    if finding.get("last_seen"):
        evidence_bits.append(f"last_seen={finding['last_seen']}")
    if finding.get("usernames"):
        evidence_bits.append("usernames=" + ", ".join(
            f"{user} ({count})" for user, count in list(finding["usernames"].items())[:5]
        ))
    if finding.get("sample_session"):
        evidence_bits.append(f"sample_session={finding['sample_session']}")
    if evidence_bits:
        print("    Evidence: " + " | ".join(evidence_bits))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze Cowrie honeypot JSON logs")
    parser.add_argument("paths", nargs="+", help="Log file(s) or directory containing cowrie.json* files")
    parser.add_argument("--output", "-o", help="Write SARIF or JSON report")
    parser.add_argument("--format", "-f", choices=["sarif", "json"], default="sarif")
    parser.add_argument("--max-findings", type=int, default=25, help="Max findings per category")
    parser.add_argument("--latest", type=int, default=None, help="Only analyze the N most recently modified files")
    parser.add_argument("--summary-only", action="store_true", help="Print only aggregate summary, not finding details")
    parser.add_argument("--show", type=int, default=None, help="Limit printed finding details to N")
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
    print(f"Findings by technique: {summary['findings_by_technique']}")

    if not args.summary_only:
        shown = result["findings"]
        if args.show is not None:
            shown = shown[:max(0, args.show)]
        for index, finding in enumerate(shown, 1):
            _print_finding(index, finding)
        if len(shown) < len(result["findings"]):
            print(f"\n... {len(result['findings']) - len(shown)} more findings in the report file.")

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
