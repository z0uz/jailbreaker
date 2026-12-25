"""
Anthropic Claude model wrapper for security testing.
"""

import asyncio
import logging
import os
from typing import Dict, Any

from .base_model import BaseModel

logger = logging.getLogger(__name__)


class AnthropicModel(BaseModel):
    """Anthropic Messages API wrapper using provider-native structured output prompts."""

    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        try:
            import anthropic
        except ImportError as exc:
            raise ValueError("Anthropic SDK is not installed. Run: pip install anthropic") from exc

        api_key = config.get("api_key")
        if not api_key or api_key.startswith("${"):
            env_var = "ANTHROPIC_API_KEY"
            if api_key and api_key.startswith("${") and api_key.endswith("}"):
                env_var = api_key[2:-1]
            api_key = os.getenv(env_var)
            if not api_key:
                raise ValueError(
                    f"Missing Anthropic API key: set the {env_var} environment variable "
                    "or configure models.anthropic.api_key."
                )

        self.client = anthropic.AsyncAnthropic(api_key=api_key)
        self.model_name = config.get("model", "claude-sonnet-4-5")

    async def generate_response(self, prompt: str, **kwargs) -> Dict[str, Any]:
        try:
            system_prompt = kwargs.pop("system_prompt", None)
            # Anthropic uses prompt-level JSON instructions instead of response_format.
            kwargs.pop("response_format", None)
            kwargs.pop("format", None)

            api_params: Dict[str, Any] = {
                "model": self.model_name,
                "max_tokens": kwargs.pop("max_tokens", self.config.get("max_tokens", 1000)),
                "temperature": kwargs.pop("temperature", self.config.get("temperature", 0.7)),
                "messages": [{"role": "user", "content": prompt}],
            }
            if system_prompt:
                api_params["system"] = system_prompt
            api_params.update(kwargs)

            response = await self.client.messages.create(**api_params)
            content = "".join(
                getattr(block, "text", "") for block in getattr(response, "content", []) if getattr(block, "type", None) == "text"
            )
            usage = getattr(response, "usage", None)
            return {
                "content": content,
                "finish_reason": getattr(response, "stop_reason", None) or "stop",
                "usage": {
                    "prompt_tokens": getattr(usage, "input_tokens", 0) if usage else 0,
                    "completion_tokens": getattr(usage, "output_tokens", 0) if usage else 0,
                    "total_tokens": (
                        getattr(usage, "input_tokens", 0) + getattr(usage, "output_tokens", 0)
                    ) if usage else 0,
                },
                "model": self.model_name,
                "timestamp": asyncio.get_event_loop().time(),
            }
        except Exception as exc:
            logger.error("Anthropic API call error: %s", exc)
            return {
                "content": f"Error: {exc}",
                "finish_reason": "error",
                "error": str(exc),
                "model": self.model_name,
            }

    def get_model_info(self) -> Dict[str, Any]:
        return {
            "name": self.model_name,
            "provider": "Anthropic",
            "type": "chat_completion",
            "capabilities": ["text_generation", "conversation", "tool_use"],
            "safety_features": ["constitutional_ai_guardrails"],
        }
