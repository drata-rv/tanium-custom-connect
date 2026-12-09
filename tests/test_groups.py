import json
from pathlib import Path
from typing import Any

import pytest

from tanium_drata.errors import ConfigError
from tanium_drata.groups import load_groups, match_groups, parse_groups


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


def test_patterns_are_case_insensitive_searches() -> None:
    groups = parse_groups({"bad": ["^torrent", "p2p"]}, "VAR")
    texts = ["TorrentClient 1.0", "My P2P tool", "Office"]
    assert match_groups(groups, texts, texts) == [
        {"group": "bad", "count": 2, "evaluated": 2, "items": ["My P2P tool", "TorrentClient 1.0"]}
    ]


def test_evaluated_counts_examined_items_in_the_group_even_when_not_flagged() -> None:
    groups = parse_groups({"accounts": ["guest", "default"]}, "VAR")
    result = match_groups(groups, examined=["guest_x", "default_y", "other"], flagged=["guest_x"])
    assert result == [{"group": "accounts", "count": 1, "evaluated": 2, "items": ["guest_x"]}]


def test_a_group_nothing_was_examined_for_reports_zero_evaluated() -> None:
    groups = parse_groups({"accounts": ["guest"]}, "VAR")
    result = match_groups(groups, examined=["other"], flagged=[])
    assert result == [{"group": "accounts", "count": 0, "evaluated": 0, "items": []}]


def test_flagged_items_outside_the_group_are_ignored() -> None:
    groups = parse_groups({"accounts": ["guest"]}, "VAR")
    result = match_groups(groups, examined=["guest_x", "other"], flagged=["other"])
    assert result[0]["count"] == 0
    assert result[0]["evaluated"] == 1


def test_matches_are_unique_and_sorted() -> None:
    groups = parse_groups({"g": ["a", "b"]}, "VAR")
    result = match_groups(groups, ["ab", "ab", "b", "a"], ["ab", "ab", "b", "a"])
    assert result[0]["items"] == ["a", "ab", "b"]
    assert (result[0]["count"], result[0]["evaluated"]) == (3, 3)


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
