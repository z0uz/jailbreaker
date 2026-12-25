"""Shared path filters for scanners."""

from pathlib import Path
from typing import Iterable, List

SKIP_DIR_NAMES = {
    ".git",
    ".hg",
    ".next",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "venv",
}


def is_skipped(path: Path) -> bool:
    """True when any path segment is a dependency, build, or hidden directory."""
    for part in path.parts:
        if part in (".", ".."):
            continue
        if part in SKIP_DIR_NAMES or part.startswith("."):
            return True
    return False


def python_files(root: Path) -> List[Path]:
    """Python files under root, excluding dependency and hidden trees."""
    if root.is_file():
        return [] if is_skipped(root) else [root]
    return [path for path in root.rglob("*.py") if not is_skipped(path)]


def matching_files(root: Path, pattern: str) -> Iterable[Path]:
    """Glob matches under root, excluding dependency and hidden trees."""
    if root.is_file():
        return [] if is_skipped(root) else [root]
    return [path for path in root.glob(pattern) if not is_skipped(path)]
