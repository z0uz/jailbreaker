"""
SAST + LLM Hybrid Pipeline Orchestrator.
"""

import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional

from .sast_runner import SASTRunner
from .llm_verifier import LLMVerifier
from .sarif_exporter import SARIFExporter
from .stress_tester import PipelineStressTester
from ..models.base_model import BaseModel

logger = logging.getLogger(__name__)

class HybridSASTPipeline:
    """Orchestrates SAST candidate retrieval -> LLM Verification -> Stress Testing -> SARIF Report Generation."""
    
    def __init__(
        self,
        model: Optional[BaseModel] = None,
        semgrep_config: str = "auto",
        confidence_threshold: str = "MEDIUM",
    ):
        self.runner = SASTRunner(semgrep_config=semgrep_config)
        self.verifier = LLMVerifier(model=model, confidence_threshold=confidence_threshold) if model else None
        self.stress_tester = PipelineStressTester(verifier=self.verifier, runner=self.runner) if self.verifier else None
        self.exporter = SARIFExporter()
        
    async def run_pipeline(
        self,
        target_path: str,
        output_path: Optional[str] = None,
        output_format: str = "sarif",
        enable_stress_test: bool = False,
        verify: bool = True,
    ) -> Dict[str, Any]:
        """Execute full hybrid scan pipeline on a file or folder.

        When ``verify`` is False, candidate findings are reported without LLM
        verification (deterministic offline mode).
        """
        if verify and not self.verifier:
            raise ValueError("LLM verification requires a model; pass a model or set verify=False.")

        logger.info(f"Step 1: Running SAST candidate scan on {target_path}...")
        candidates = self._dedupe_candidates(self.runner.scan_target(target_path))
        logger.info(f"Found {len(candidates)} candidate findings.")
        
        verified_findings = []
        stress_test_results = []
        file_cache: Dict[str, str] = {}
        
        if verify:
            logger.info("Step 2: Verifying candidates using LLM security judge...")
            for candidate in candidates:
                file_p = Path(candidate["path"])
                if not file_p.exists():
                    continue
                    
                try:
                    cache_key = str(file_p)
                    if cache_key not in file_cache:
                        file_cache[cache_key] = file_p.read_text(encoding="utf-8")
                    content = file_cache[cache_key]
                    verification = await self.verifier.verify_finding(candidate, content)
                    
                    if verification.get("is_true_positive"):
                        logger.info(f"Confirmed True Positive: {candidate['check_id']} in {candidate['path']}:L{candidate['start_line']}")
                        
                        if enable_stress_test and self.stress_tester:
                            logger.info(f"Running data augmentation stress test on finding {candidate['check_id']}...")
                            st_res = await self.stress_tester.evaluate_stress_test(candidate, str(file_p))
                            verification["stress_test"] = st_res
                            stress_test_results.append(st_res)
                            
                        verified_findings.append(verification)
                    else:
                        logger.info(f"Filtered False Positive: {candidate['check_id']} in {candidate['path']}")
                except Exception as e:
                    logger.error(f"Error reading/verifying {candidate['path']}: {e}")
        else:
            logger.info("Step 2: LLM verification disabled; reporting unverified candidates.")
            for candidate in candidates:
                verified_findings.append({
                    "check_id": candidate.get("check_id"),
                    "file_path": candidate.get("path"),
                    "start_line": candidate.get("start_line", 1),
                    "end_line": candidate.get("end_line", candidate.get("start_line", 1)),
                    "message": candidate.get("message", ""),
                    "cwe_id": candidate.get("cwe_id", "CWE-Unknown"),
                    "confidence": candidate.get("confidence", "MEDIUM"),
                    "is_true_positive": True,
                    "verified": False,
                    "explanation": candidate.get("message", ""),
                    "remediation_patch": "",
                })
                
        summary = {
            "target": target_path,
            "candidates_found": len(candidates),
            "verified_true_positives": len(verified_findings),
            "verification_enabled": verify,
            "stress_testing_enabled": enable_stress_test,
            "findings": verified_findings
        }

        
        if output_path:
            if output_format.lower() == "sarif":
                self.exporter.export_sarif_file(verified_findings, output_path)
                logger.info(f"SARIF report exported to {output_path}")
            else:
                with open(output_path, "w", encoding="utf-8") as f:
                    json.dump(summary, f, indent=2)
                logger.info(f"JSON report exported to {output_path}")
                
        return summary

    @staticmethod
    def _dedupe_candidates(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen = set()
        unique = []
        for candidate in candidates:
            key = (candidate.get("check_id"), candidate.get("path"), candidate.get("start_line"))
            if key in seen:
                continue
            seen.add(key)
            unique.append(candidate)
        return unique
