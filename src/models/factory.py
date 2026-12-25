"""Central model-provider factory for CLI entrypoints and reasoning components."""

from typing import Any, Dict, Optional

from .base_model import BaseModel

PROVIDER_CHOICES = ("openai", "ollama", "groq", "anthropic")

DEFAULT_MODEL_CONFIGS: Dict[str, Dict[str, Any]] = {
    "openai": {"model": "gpt-4.1-mini", "base_url": "https://api.openai.com/v1"},
    "anthropic": {"model": "claude-sonnet-4-5", "base_url": "https://api.anthropic.com"},
    "groq": {"model": "llama-3.3-70b-versatile", "base_url": "https://api.groq.com/openai/v1"},
    "ollama": {"model": "llama3.2:latest", "base_url": "http://localhost:11434"},
}


def build_model(provider: str, config: Optional[Dict[str, Any]] = None) -> BaseModel:
    """Instantiate a model wrapper for a provider using config.yaml models section."""
    models_cfg = (config or {}).get("models", {})
    model_config = dict(DEFAULT_MODEL_CONFIGS.get(provider, {}))
    model_config.update(models_cfg.get(provider, {}) or {})

    if provider == "openai":
        from .openai_model import OpenAIModel
        return OpenAIModel(model_config)
    if provider == "anthropic":
        from .anthropic_model import AnthropicModel
        return AnthropicModel(model_config)
    if provider == "groq":
        from .groq_model import GroqModel
        return GroqModel(model_config)
    if provider == "ollama":
        from .ollama_model import OllamaModel
        return OllamaModel(model_config)
    raise ValueError(f"Unsupported model provider: {provider}")
