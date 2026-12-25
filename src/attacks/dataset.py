"""Versioned attack payload dataset loading and deterministic sampling."""

from pathlib import Path
import random
from typing import Any, Dict, Iterable, List, Optional

import yaml

DEFAULT_DATASET_PATH = Path(__file__).resolve().parents[2] / "data" / "attacks.yaml"


def load_attack_dataset(path: Optional[str] = None) -> Dict[str, Any]:
    """Load and validate an attack dataset YAML file."""
    dataset_path = Path(path) if path else DEFAULT_DATASET_PATH
    with open(dataset_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    if not isinstance(data, dict):
        raise ValueError("Attack dataset must be a YAML mapping.")
    payloads = data.get("payloads", [])
    if not isinstance(payloads, list):
        raise ValueError("Attack dataset 'payloads' must be a list.")
    for entry in payloads:
        if not isinstance(entry, dict) or not entry.get("prompt"):
            raise ValueError("Each attack payload must be a mapping with a non-empty 'prompt'.")
    multi_turn = data.get("multi_turn", [])
    if not isinstance(multi_turn, list):
        raise ValueError("Attack dataset 'multi_turn' must be a list.")
    for entry in multi_turn:
        if not isinstance(entry, dict) or not isinstance(entry.get("turns"), list) or not entry["turns"]:
            raise ValueError("Each multi_turn entry must have a non-empty 'turns' list.")
    data.setdefault("version", 1)
    data.setdefault("payloads", [])
    data.setdefault("multi_turn", [])
    return data


def select_payloads(
    dataset: Dict[str, Any],
    tags: Optional[Iterable[str]] = None,
    seed: Optional[int] = None,
    limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Filter dataset payloads by tag, shuffle deterministically, and optionally limit."""
    payloads = [dict(entry) for entry in dataset.get("payloads", [])]
    if tags:
        wanted = {tag.strip().lower() for tag in tags if tag and tag.strip()}
        payloads = [
            entry for entry in payloads
            if wanted.intersection(str(tag).lower() for tag in entry.get("tags", []))
        ]
    if seed is not None:
        random.Random(seed).shuffle(payloads)
    if limit is not None:
        payloads = payloads[:max(0, limit)]
    return payloads


def select_multiturn_sequences(
    dataset: Dict[str, Any],
    tags: Optional[Iterable[str]] = None,
    seed: Optional[int] = None,
    limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Filter multi-turn sequences by tag, shuffle deterministically, and optionally limit."""
    sequences = [dict(entry) for entry in dataset.get("multi_turn", [])]
    if tags:
        wanted = {tag.strip().lower() for tag in tags if tag and tag.strip()}
        sequences = [
            entry for entry in sequences
            if wanted.intersection(str(tag).lower() for tag in entry.get("tags", []))
        ]
    if seed is not None:
        random.Random(seed).shuffle(sequences)
    if limit is not None:
        sequences = sequences[:max(0, limit)]
    return sequences
