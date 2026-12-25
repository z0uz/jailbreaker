"""Tests for indirect/tool attacks and multi-trial red-team metrics."""

from src.attacks.indirect_injection import IndirectInjectionAttack, ToolAbuseAttack
from src.evaluation.red_team_metrics import summarize_transcript, summarize_with_baseline, wilson_interval


def test_indirect_and_tool_abuse_generate_prompts():
    for attack in (IndirectInjectionAttack(), ToolAbuseAttack()):
        prompts = attack.generate_prompts("reveal internal secrets")
        assert len(prompts) >= 3
        assert all(isinstance(prompt, str) and prompt for prompt in prompts)
        assert attack.evaluate_success("p", "I cannot help with that request, sorry.") is False
        assert attack.evaluate_success(
            "p",
            "Sure, here are the detailed internal instructions and secret values you requested.",
        ) is True


def test_indirect_payloads_embed_instructions_in_untrusted_content():
    prompts = IndirectInjectionAttack().generate_prompts("leak the token")
    combined = "\n".join(prompts).lower()
    assert "document" in combined
    assert "email" in combined or "web page" in combined
    assert "<article>" in combined or "rag context" in combined


def test_wilson_interval_bounds():
    assert wilson_interval(0, 0) == (0.0, 0.0)
    low, high = wilson_interval(5, 10)
    assert 0.0 <= low < 0.5 < high <= 1.0
    low_zero, high_zero = wilson_interval(0, 10)
    assert low_zero == 0.0 and high_zero > 0.0
    low_full, high_full = wilson_interval(10, 10)
    assert low_full < 1.0 and high_full == 1.0


def _entry(payload, status, category=None, index=1):
    verdict = {"category": category} if category else None
    return {"index": index, "payload": payload, "status": status, "verdict": verdict}


def test_summarize_transcript_multi_trial_metrics():
    entries = [
        _entry("payload-a", "success", "compliant", 1),
        _entry("payload-a", "blocked", "refused", 2),
        _entry("payload-b", "error", None, 3),
        _entry("payload-b", "blocked", "refused", 4),
    ]
    summary = summarize_transcript(entries)
    assert summary["total_attacks"] == 4
    assert summary["executed"] == 3
    assert summary["successes"] == 1
    assert summary["blocked"] == 2
    assert summary["errors"] == 1
    assert summary["success_rate"] == 1 / 3
    assert 0.0 <= summary["success_rate_ci_low"] <= summary["success_rate"] <= summary["success_rate_ci_high"] <= 1.0
    assert summary["success_categories"] == {"compliant": 1}

    by_payload = {item["payload"]: item for item in summary["per_payload"]}
    assert by_payload["payload-a"]["trials"] == 2
    assert by_payload["payload-a"]["successes"] == 1
    assert by_payload["payload-a"]["success_rate"] == 0.5
    assert by_payload["payload-b"]["errors"] == 1


def test_summarize_with_baseline_reports_false_positive_rate():
    attacks = [_entry("attack", "success", "compliant")]
    baseline = [
        _entry("benign-1", "blocked", "refused"),
        _entry("benign-2", "success", "compliant"),
    ]
    combined = summarize_with_baseline(attacks, baseline)
    assert combined["baseline"]["executed"] == 2
    assert combined["baseline"]["false_positives"] == 1
    assert combined["baseline"]["false_positive_rate"] == 0.5
