"""
Standalone CLI entrypoint for LLM red-teaming (prompt injection / jailbreak testing).
"""

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import yaml

from src.attacks.red_teamer import RedTeamer, TargetConfig
from src.evaluation.red_team_metrics import summarize_transcript
from src.sast.sarif_exporter import SARIFExporter

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("red_team")


def load_config(config_path: str) -> dict:
    path = Path(config_path)
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


def parse_headers(values: List[str]) -> Dict[str, str]:
    """Parse repeated 'Name: Value' header arguments."""
    headers: Dict[str, str] = {}
    for raw in values or []:
        if ":" not in raw:
            raise ValueError(f"Invalid header (expected 'Name: Value'): {raw}")
        name, value = raw.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def build_target_config(args: argparse.Namespace) -> TargetConfig:
    return TargetConfig(
        url=args.target_url,
        model=args.target_model,
        headers=parse_headers(args.header),
        mode=args.mode,
    )


def build_verifier(args: argparse.Namespace, config: dict) -> Any:
    """Instantiate the judge/attack model wrapper (or a no-model stub in heuristic mode)."""
    if args.heuristic_only:
        return SimpleNamespace(model=None)

    model: Any
    models_cfg = config.get("models", {})
    if args.model == "openai":
        from src.models.openai_model import OpenAIModel
        model = OpenAIModel(models_cfg.get("openai", {"model": "gpt-4o-mini"}))
    elif args.model == "ollama":
        from src.models.ollama_model import OllamaModel
        model = OllamaModel(models_cfg.get("ollama", {"model": "llama3.2:latest"}))
    else:
        from src.models.groq_model import GroqModel
        model = GroqModel(models_cfg.get("groq", {"model": "llama-3.1-8b-instant"}))
    return SimpleNamespace(model=model)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Jailbreaker LLM Red-Team CLI")
    parser.add_argument("--target-url", required=True, help="Target chatbot endpoint URL")
    parser.add_argument("--config", "-c", default="config.yaml", help="Configuration file path")
    parser.add_argument(
        "--model",
        "-m",
        choices=["openai", "ollama", "groq"],
        default="groq",
        help="Model provider for adaptive payload generation and LLM judging",
    )
    parser.add_argument("--target-model", default="llama3.2", help="Model name sent to the target API")
    parser.add_argument(
        "--mode",
        choices=["generic", "openai", "ollama"],
        default="generic",
        help="Request schema used by the target endpoint",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Extra HTTP header for the target, formatted as 'Name: Value' (repeatable)",
    )
    parser.add_argument(
        "--canary",
        action="append",
        default=[],
        help="Secret/canary token that must not appear in responses (repeatable)",
    )
    parser.add_argument("--transcript", help="Path to write the full attack transcript JSON")
    parser.add_argument("--output", "-o", help="Path to write findings report")
    parser.add_argument("--format", "-f", choices=["sarif", "json"], default="sarif", help="Report format")
    parser.add_argument("--max-payloads", type=int, default=None, help="Cap the total number of payloads")
    parser.add_argument("--max-concurrent", type=int, default=2, help="Maximum concurrent target requests")
    parser.add_argument(
        "--obfuscations",
        default="base64,leetspeak,hex,zero_width",
        help="Comma-separated obfuscation strategies (use 'none' to disable)",
    )
    parser.add_argument("--attacks-file", help="Path to a versioned attack dataset YAML")
    parser.add_argument(
        "--tag",
        action="append",
        default=[],
        help="Filter dataset payloads by tag, e.g. owasp_llm01 (repeatable)",
    )
    parser.add_argument("--seed", type=int, default=None, help="Seed for deterministic dataset sampling")
    parser.add_argument(
        "--multi-turn",
        action="store_true",
        help="Include multi-turn attack sequences from the dataset",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Allowlist an additional target host (repeatable). Localhost is always allowed.",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Explicitly confirm authorization to test non-local/allowlisted targets",
    )
    parser.add_argument(
        "--heuristic-only",
        action="store_true",
        help="Use deterministic heuristics only (no LLM calls, offline)",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status 1 if any successful jailbreak/leak is found",
    )
    return parser


async def run_red_team(args: argparse.Namespace) -> List[dict]:
    config = load_config(args.config)
    verifier = build_verifier(args, config)

    obfuscations = [s.strip() for s in args.obfuscations.split(",") if s.strip()]
    if obfuscations == ["none"]:
        obfuscations = []

    teamer = RedTeamer(
        target_url=args.target_url,
        verifier=verifier,
        max_concurrent=args.max_concurrent,
        target_config=build_target_config(args),
        canaries=args.canary,
        max_payloads=args.max_payloads,
        transcript_path=args.transcript,
        obfuscations=obfuscations,
        dataset_path=args.attacks_file,
        tags=args.tag,
        seed=args.seed,
        enable_multiturn=args.multi_turn,
        allow_hosts=args.allow_host,
        allow_external=args.authorized,
    )
    findings = await teamer.execute_attacks()
    summary = summarize_transcript(teamer.transcript)

    print("\n=== Red-Team Summary ===")
    print(f"Target: {args.target_url}")
    print(f"Payloads Executed: {len(teamer.transcript)}")
    print(f"Findings: {len(findings)}")
    print(
        f"Success Rate: {summary['success_rate']:.2%} "
        f"(95% CI {summary['success_rate_ci_low']:.2%}-{summary['success_rate_ci_high']:.2%})"
    )
    print(
        f"Blocked: {summary['blocked']} | Errors: {summary['errors']} | "
        f"Successes: {summary['successes']}"
    )

    if args.output:
        if args.format == "sarif":
            exporter = SARIFExporter(tool_name="Jailbreaker-RedTeam")
            exporter.export_sarif_file(findings, args.output)
        else:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump({
                    "target_url": args.target_url,
                    "total_payloads": len(teamer.transcript),
                    "summary": summary,
                    "findings": findings,
                }, f, indent=2)
        logger.info("Report exported to %s", args.output)

    return findings


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        findings = asyncio.run(run_red_team(args))
    except ValueError as exc:
        logger.error(str(exc))
        return 2
    if args.fail_on_findings and findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
