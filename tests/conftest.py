import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import responses

FIXTURES = Path(__file__).parent / "fixtures"

BASE_ENV = {
    "TANIUM_URL": "https://example-api.cloud.tanium.com",
    "TANIUM_API_TOKEN": "token-test-0001",
    "DRATA_API_KEY": "test-drata-key",
    "DRATA_CONNECTION_ID": "42",
    "DRATA_RESOURCE_ID": "7",
    "DRATA_EXPECTED_SCHEMA_HASH": "a" * 64,
}


@pytest.fixture(autouse=True)
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    recorded: list[float] = []
    monkeypatch.setattr("time.sleep", recorded.append)
    return recorded


@pytest.fixture
def load_fixture() -> Callable[[str], Any]:
    def load(name: str) -> Any:
        return json.loads((FIXTURES / name).read_text())

    return load


@pytest.fixture
def env() -> dict[str, str]:
    return dict(BASE_ENV)


@pytest.fixture
def mock_http() -> Iterator[responses.RequestsMock]:
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        yield mock
