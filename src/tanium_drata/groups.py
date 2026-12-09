import json
import re
from pathlib import Path
from typing import Any

from tanium_drata.errors import ConfigError
from tanium_drata.models import GroupEntry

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


def match_groups(groups: Groups, examined: list[str], flagged: list[str]) -> list[GroupEntry]:
    entries: list[GroupEntry] = []
    for name, patterns in groups:
        flagged_items = sorted({text for text in flagged if _in_group(patterns, text)})
        evaluated = len({text for text in examined if _in_group(patterns, text)})
        entries.append(
            {
                "group": name,
                "count": len(flagged_items),
                "evaluated": evaluated,
                "items": flagged_items,
            }
        )
    return entries


def _in_group(patterns: tuple[re.Pattern[str], ...], text: str) -> bool:
    return any(pattern.search(text) for pattern in patterns)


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
