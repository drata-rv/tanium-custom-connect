import re
from pathlib import Path

import pytest

from tanium_drata.config import (
    load_drata_config,
    load_drata_target,
    load_tanium_config,
)

ROOT = Path(__file__).resolve().parents[1]
VARIABLE = re.compile(r'"((?:TANIUM|DRATA)_[A-Z_]+)"')


def example_values() -> dict[str, str]:
    values = {}
    for line in (ROOT / ".env.example").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            name, _, raw = line.partition("=")
            values[name] = raw.strip().strip('"')
    return values


def variables_read_by_the_code() -> set[str]:
    found: set[str] = set()
    for path in (ROOT / "src" / "tanium_drata").glob("*.py"):
        found |= set(VARIABLE.findall(path.read_text()))
    return found


def test_every_variable_the_code_reads_is_listed_in_the_example() -> None:
    missing = sorted(variables_read_by_the_code() - set(example_values()))
    assert missing == []


def test_the_example_lists_nothing_the_code_ignores() -> None:
    unused = sorted(set(example_values()) - variables_read_by_the_code())
    assert unused == []


@pytest.mark.parametrize("modules", ["", "software,comply,vulnerabilities,patch"])
def test_the_example_loads_once_secrets_are_filled_in(modules: str) -> None:
    env = example_values()
    env.update(
        TANIUM_API_TOKEN="token-test",
        DRATA_API_KEY="key-test",
        DRATA_CONNECTION_ID="42",
        DRATA_RESOURCE_ID="7",
        DRATA_EXPECTED_SCHEMA_HASH="a" * 64,
        TANIUM_MODULES=modules,
    )
    config = load_tanium_config(env)
    assert config.software_page_size == 50
    assert config.comply_page_size == 25
    assert config.findings.fail_state == "fail"
    assert load_drata_config(env).connection_id == "42"
    assert load_drata_target(env).resource_id == "7"
