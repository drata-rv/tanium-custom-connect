import json
import re
from pathlib import Path
from typing import Any

from tanium_drata.errors import ConfigError

Group = tuple[str, tuple[re.Pattern[str], ...]]
Groups = tuple[Group, ...]


def load_groups(path_text: str | None, variable: str) -> Groups | None:
    if not path_text or not path_text.strip():
        return None
    path = Path(path_text.strip())
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{variable}: cannot read JSON at {path}: {exc}") from exc
    return parse_groups(raw, variable)


def parse_groups(raw: Any, variable: str) -> Groups:
    if not isinstance(raw, dict) or not raw:
        raise ConfigError(f"{variable}: expected a JSON object of group name to pattern list")
    return tuple(
        (name, _compile_all(name, patterns, variable)) for name, patterns in sorted(raw.items())
    )


def matching_groups(groups: Groups, texts: list[str]) -> list[dict[str, Any]]:
    results = []
    for name, patterns in groups:
        items = sorted({text for text in texts if any(p.search(text) for p in patterns)})
        results.append({"group": name, "count": len(items), "items": items})
    return results


def _compile_all(name: str, patterns: Any, variable: str) -> tuple[re.Pattern[str], ...]:
    valid = (
        isinstance(patterns, list) and patterns and all(isinstance(p, str) and p for p in patterns)
    )
    if not name or not valid:
        raise ConfigError(f"{variable}: group {name!r} needs a non-empty list of pattern text")
    try:
        return tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)
    except re.error as exc:
        raise ConfigError(f"{variable}: group {name!r} has an invalid pattern: {exc}") from exc
