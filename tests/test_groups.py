import json
from pathlib import Path
from typing import Any

import pytest

from tanium_drata.errors import ConfigError
from tanium_drata.groups import load_groups, matching_groups, parse_groups


def write(tmp_path: Path, content: Any) -> str:
    path = tmp_path / "groups.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return str(path)


@pytest.mark.parametrize("value", [None, "", "   "])
def test_no_file_means_no_groups(value: str | None) -> None:
    assert load_groups(value, "VAR") is None


def test_groups_load_sorted_by_name(tmp_path: Path) -> None:
    path = write(tmp_path, {"zeta": ["z"], "alpha": ["a", "b"]})
    groups = load_groups(path, "VAR")
    assert groups is not None
    assert [name for name, _ in groups] == ["alpha", "zeta"]


def test_patterns_are_case_insensitive_searches(tmp_path: Path) -> None:
    groups = parse_groups({"bad": ["^torrent", "p2p"]}, "VAR")
    result = matching_groups(groups, ["TorrentClient 1.0", "My P2P tool", "Office"])
    assert result == [{"group": "bad", "count": 2, "items": ["My P2P tool", "TorrentClient 1.0"]}]


def test_groups_without_matches_report_zero() -> None:
    groups = parse_groups({"bad": ["zzz"], "other": ["office"]}, "VAR")
    assert matching_groups(groups, ["Office 365"]) == [
        {"group": "bad", "count": 0, "items": []},
        {"group": "other", "count": 1, "items": ["Office 365"]},
    ]


def test_matching_returns_each_text_once_in_stable_order() -> None:
    groups = parse_groups({"g": ["a", "b"]}, "VAR")
    result = matching_groups(groups, ["ab", "ab", "b", "a"])
    assert result[0]["items"] == ["a", "ab", "b"]
    assert result[0]["count"] == 3


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[]",
        "{}",
        {"g": []},
        {"g": "text"},
        {"g": [""]},
        {"g": [1]},
        {"": ["a"]},
        {"g": ["("]},
    ],
)
def test_bad_group_files_are_config_errors(tmp_path: Path, content: Any) -> None:
    with pytest.raises(ConfigError, match="VAR"):
        load_groups(write(tmp_path, content), "VAR")


def test_missing_file_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read JSON"):
        load_groups(str(tmp_path / "absent.json"), "VAR")
