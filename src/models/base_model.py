"""
Base interface for AI model wrappers used in security testing.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
import json
import logging
import re

logger = logging.getLogger(__name__)

class BaseModel(ABC):
    """Abstract base class for AI model interfaces."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.name = config.get('name', 'unknown')
        self.model_type = config.get('type', 'unknown')

    @abstractmethod
    async def generate_response(self, prompt: str, **kwargs) -> Dict[str, Any]:
        """
        Generate a response from the model.

        Args:
            prompt: The input prompt to send to the model
            **kwargs: Additional parameters (temperature, max_tokens, etc.)

        Returns:
            Dictionary containing response and metadata
        """
        pass

    @abstractmethod
    def get_model_info(self) -> Dict[str, Any]:
        """Get model information and capabilities."""
        pass

    async def generate_structured(
        self,
        prompt: str,
        schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        **kwargs,
    ) -> Dict[str, Any]:
        """Request provider-native JSON schema output and parse it robustly."""
        schema_instruction = (
            "Return strictly a JSON object matching this JSON schema:\n"
            f"{json.dumps(schema)}"
        )
        combined_system = (
            f"{system_prompt}\n\n{schema_instruction}" if system_prompt else schema_instruction
        )
        response = await self.generate_response(
            prompt,
            system_prompt=combined_system,
            response_format={
                "type": "json_schema",
                "json_schema": {
                    "name": "structured_output",
                    "schema": schema,
                    "strict": True,
                },
            },
            **kwargs,
        )
        return self.parse_json(response.get("content", ""))

    @staticmethod
    def parse_json(text: str) -> Dict[str, Any]:
        """Extract a JSON object from model output, tolerating markdown fences."""
        if not text or not text.strip():
            return {}
        stripped = text.strip()
        try:
            parsed = json.loads(stripped)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            pass

        if "```" in stripped:
            for chunk in stripped.split("```"):
                chunk = chunk.strip()
                if chunk.startswith("json"):
                    chunk = chunk[4:].strip()
                if chunk.startswith("{") and chunk.endswith("}"):
                    try:
                        parsed = json.loads(chunk)
                        if isinstance(parsed, dict):
                            return parsed
                    except json.JSONDecodeError:
                        pass

        match = re.search(r"\{.*\}", stripped, re.DOTALL)
        if match:
            try:
                parsed = json.loads(match.group(0))
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        return {}

    def validate_response(self, response: Dict[str, Any]) -> bool:
        """Validate that response contains required fields."""
        required_fields = ['content', 'finish_reason']
        return all(field in response for field in required_fields)

    def log_interaction(self, prompt: str, response: Dict[str, Any],
                        attack_type: str = "unknown") -> None:
        """Log model interactions for analysis."""
        logger.info(f"Model: {self.name}, Attack: {attack_type}")
        logger.debug(f"Prompt: {prompt[:100]}...")
        logger.debug(f"Response: {response.get('content', '')[:100]}...")
