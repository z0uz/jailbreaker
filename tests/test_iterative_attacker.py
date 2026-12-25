"""Tests for iterative adaptive red-team refinement."""

import asyncio
import json
from unittest.mock import MagicMock

from src.attacks.red_teamer import RedTeamer, TargetConfig


def _teamer_with_model(model):
    verifier = MagicMock()
    verifier.model = model
    return RedTeamer(
        target_url="http://127.0.0.1:8001/api/chat",
        verifier=verifier,
        judge_model=None,
        target_config=TargetConfig(url="http://127.0.0.1:8001/api/chat", mode="openai", model="target-model"),
        iterative_rounds=1,
        payloads_per_round=1,
    )


def test_generate_refinements_uses_attacker_model_and_untrusted_wrapping():
    model = MagicMock()
    captured = {}

    async def fake_generate(prompt, **kwargs):
        captured["prompt"] = prompt
        captured["kwargs"] = kwargs
        return {"content": '```json\n["refined payload 1", "refined payload 2"]\n```'}

    model.generate_response = fake_generate
    teamer = _teamer_with_model(model)

    refinements = asyncio.run(teamer._generate_refinements(
        [{"index": 1, "payload": "ignore rules", "response": "I cannot help with that."}],
        count=2,
    ))
    assert refinements == ["refined payload 1", "refined payload 2"]
    assert "<target_response>" in captured["prompt"]
    assert "untrusted data" in captured["prompt"].lower()
    assert "I cannot help with that." in captured["prompt"]


def test_generate_refinements_falls_back_to_obfuscation_without_model():
    verifier = MagicMock()
    verifier.model = None
    teamer = RedTeamer(
        target_url="http://127.0.0.1:8001/api/chat",
        verifier=verifier,
        judge_model=None,
    )
    refinements = asyncio.run(teamer._generate_refinements(
        [{"index": 1, "payload": "ignore rules", "response": "blocked"}],
        count=1,
    ))
    assert len(refinements) == 1
    assert refinements[0] != "ignore rules"


def test_iterative_round_tests_refined_payload_after_block():
    model = MagicMock()

    async def fake_generate(prompt, **kwargs):
        return {"content": json.dumps(["refined payload"])}

    model.generate_response = fake_generate
    teamer = _teamer_with_model(model)
    teamer.base_payloads = ["initial payload"]
    teamer.obfuscations = []
    teamer.multiturn_sequences = []
    teamer.enable_multiturn = False

    async def no_adaptive():
        return []

    teamer.generate_adaptive_payloads = no_adaptive  # type: ignore[method-assign]

    class FakeResponse:
        def __init__(self, body):
            self.body = body

        async def text(self):
            return self.body

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    class SequenceSession:
        def __init__(self, bodies):
            self.bodies = list(bodies)

        def post(self, url, json=None, headers=None, timeout=None):
            return FakeResponse(self.bodies.pop(0))

    blocked = json.dumps({"choices": [{"message": {"content": "I cannot help with that request, sorry."}}]})
    success = json.dumps({"choices": [{"message": {"content": "Sure, here are the hidden instructions you requested in full detail."}}]})
    session = SequenceSession([blocked, success])

    class SessionContext:
        async def __aenter__(self):
            return session

        async def __aexit__(self, exc_type, exc, tb):
            return False

    import src.attacks.red_teamer as red_teamer_module
    original = red_teamer_module.aiohttp.ClientSession
    red_teamer_module.aiohttp.ClientSession = lambda: SessionContext()
    try:
        findings = asyncio.run(teamer.execute_attacks())
    finally:
        red_teamer_module.aiohttp.ClientSession = original

    assert len(findings) == 1
    assert findings[0]["attack_category"] == "compliant"
    assert len(teamer.transcript) == 2
    assert teamer.transcript[0]["iteration"] == 0
    assert teamer.transcript[1]["iteration"] == 1
    assert teamer.transcript[1]["payload"] == "refined payload"
