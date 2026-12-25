"""
Modular Objective Task Router.
Maps natural language objective instructions to evaluation routines.
"""

import logging
import re
from typing import Dict, Any, Callable, List, Optional

logger = logging.getLogger(__name__)

class ObjectiveTaskRouter:
    """Registry and dispatcher for security evaluation routines."""
    
    def __init__(self):
        self._routines: Dict[str, Dict[str, Any]] = {}
        
    def register_routine(self, name: str, keywords: List[str], description: str):
        """Decorator or method to register an evaluation routine."""
        def decorator(func: Callable):
            self._routines[name] = {
                "func": func,
                "keywords": [k.lower() for k in keywords],
                "description": description
            }
            return func
        return decorator

    def list_routines(self) -> List[Dict[str, Any]]:
        """Return list of registered evaluation routines."""
        return [
            {"name": name, "keywords": info["keywords"], "description": info["description"]}
            for name, info in self._routines.items()
        ]

    def route_instruction(self, instruction: str) -> List[str]:
        """
        Analyze plain text instruction and return matching routine names.
        """
        instruction_lower = instruction.lower()
        matched_routines = []

        for name, info in self._routines.items():
            if any(self._keyword_matches(kw, instruction_lower) for kw in info["keywords"]):
                matched_routines.append(name)

        return matched_routines

    @staticmethod
    def _keyword_matches(keyword: str, instruction_lower: str) -> bool:
        """Match a keyword as a whole word or phrase, not as a substring."""
        pattern = r"\b" + re.escape(keyword.lower()) + r"\b"
        return re.search(pattern, instruction_lower) is not None

    async def execute_instruction(self, instruction: str, target_path: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Route and execute evaluation routines for a given instruction.
        """
        matched = self.route_instruction(instruction)
        logger.info(f"Instruction: '{instruction}' mapped to routines: {matched}")
        
        results = {}
        ctx = context or {}
        
        for routine_name in matched:
            routine_fn = self._routines[routine_name]["func"]
            try:
                res = await routine_fn(target_path, ctx)
                results[routine_name] = res
            except Exception as e:
                logger.error(f"Error executing routine {routine_name}: {e}")
                results[routine_name] = {"error": str(e)}
                
        message = ""
        if not matched:
            available = ", ".join(sorted(self._routines)) or "none"
            message = f"No routine matched this instruction. Available routines: {available}"
            logger.info(message)

        return {
            "instruction": instruction,
            "target": target_path,
            "routines_executed": matched,
            "results": results,
            "message": message,
        }
