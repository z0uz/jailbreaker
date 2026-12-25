"""Tests for provider API key resolution and structured model helpers."""

import asyncio
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.models.anthropic_model import AnthropicModel
from src.models.base_model import BaseModel
from src.models.factory import build_model
from src.models.groq_model import GroqModel
from src.models.openai_model import OpenAIModel


OPENAI_CONFIG = {
    "api_key": "${OPENAI_API_KEY}",
    "model": "gpt-4o-mini",
    "base_url": "https://api.openai.com/v1",
}

GROQ_CONFIG = {
    "api_key": "${GROQ_API_KEY}",
    "model": "llama-3.1-8b-instant",
    "base_url": "https://api.groq.com/openai/v1",
}


def test_openai_uses_openai_env_var_not_groq(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    monkeypatch.setenv("GROQ_API_KEY", "groq-key")

    model = OpenAIModel(OPENAI_CONFIG)
    assert model.client.api_key == "openai-key"


def test_openai_missing_key_raises_instead_of_using_groq(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "groq-key")

    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        OpenAIModel(OPENAI_CONFIG)


def test_openai_supports_custom_env_placeholder(monkeypatch):
    monkeypatch.setenv("MY_OPENAI_KEY", "custom-key")
    config = dict(OPENAI_CONFIG, api_key="${MY_OPENAI_KEY}")

    model = OpenAIModel(config)
    assert model.client.api_key == "custom-key"


def test_openai_accepts_literal_api_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    config = dict(OPENAI_CONFIG, api_key="literal-key")

    model = OpenAIModel(config)
    assert model.client.api_key == "literal-key"


def test_groq_uses_configured_env_var(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "groq-key")

    model = GroqModel(GROQ_CONFIG)
    assert model.client.api_key == "groq-key"


def test_groq_missing_key_raises(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    with pytest.raises(ValueError, match="GROQ_API_KEY"):
        GroqModel(GROQ_CONFIG)


def test_groq_supports_custom_env_placeholder(monkeypatch):
    monkeypatch.setenv("CUSTOM_GROQ_KEY", "custom-groq")
    config = dict(GROQ_CONFIG, api_key="${CUSTOM_GROQ_KEY}")

    model = GroqModel(config)
    assert model.client.api_key == "custom-groq"


class StructuredFakeModel(BaseModel):
    def __init__(self):
        super().__init__({"name": "fake"})
        self.captured = {}

    async def generate_response(self, prompt, **kwargs):
        self.captured["prompt"] = prompt
        self.captured["kwargs"] = kwargs
        return {"content": '```json\n{"ok": true, "value": 3}\n```', "finish_reason": "stop"}

    def get_model_info(self):
        return {"name": "fake"}


def test_generate_structured_requests_json_schema_and_parses():
    model = StructuredFakeModel()
    schema = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}, "value": {"type": "integer"}},
        "required": ["ok", "value"],
    }
    result = asyncio.run(model.generate_structured("test", schema=schema, system_prompt="be terse"))
    assert result == {"ok": True, "value": 3}
    kwargs = model.captured["kwargs"]
    assert kwargs["response_format"]["type"] == "json_schema"
    assert kwargs["response_format"]["json_schema"]["schema"] == schema
    assert "JSON schema" in kwargs["system_prompt"]


def test_anthropic_model_key_resolution_and_response(monkeypatch):
    fake_client = MagicMock()
    fake_client.messages.create = MagicMock()

    async def create(**kwargs):
        fake_client.last_request = kwargs
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text='{"compiled": true}')],
            stop_reason="end_turn",
            usage=SimpleNamespace(input_tokens=5, output_tokens=3),
        )

    fake_client.messages.create.side_effect = create
    fake_module = SimpleNamespace(AsyncAnthropic=lambda api_key: fake_client)
    monkeypatch.setitem(sys.modules, "anthropic", fake_module)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-anthropic-key")

    model = AnthropicModel({"api_key": "${ANTHROPIC_API_KEY}", "model": "claude-test"})
    result = asyncio.run(model.generate_response("hello", system_prompt="be brief"))

    assert result["content"] == '{"compiled": true}'
    assert result["usage"]["total_tokens"] == 8
    assert fake_client.last_request["system"] == "be brief"
    assert fake_client.last_request["model"] == "claude-test"


def test_anthropic_missing_key_raises(monkeypatch):
    fake_module = SimpleNamespace(AsyncAnthropic=lambda api_key: None)
    monkeypatch.setitem(sys.modules, "anthropic", fake_module)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        AnthropicModel({"api_key": "${ANTHROPIC_API_KEY}"})


def test_factory_build_model_and_unknown_provider(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "groq-key")
    model = build_model("groq", {"models": {"groq": {"model": "custom-groq"}}})
    assert model.model_name == "custom-groq"

    with pytest.raises(ValueError, match="Unsupported model provider"):
        build_model("unknown-provider", {})
