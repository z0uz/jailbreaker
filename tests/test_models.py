"""Tests for provider API key resolution."""

import pytest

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
