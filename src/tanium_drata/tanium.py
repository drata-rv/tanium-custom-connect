import json
import logging
from typing import Any

import requests

from tanium_drata.config import TaniumConfig
from tanium_drata.errors import TaniumError
from tanium_drata.retry import RetryPolicy, send_with_retry

logger = logging.getLogger(__name__)

GATEWAY_PATH = "/plugin/products/gateway/graphql"
SESSION_HEADER = "session"
REQUEST_TIMEOUT = (10, 120)
BODY_PREVIEW_CHARS = 300

# Cursors expire five minutes after last use, so three tries with a 60s wait stay inside that.
RETRY_POLICY = RetryPolicy(
    retry_statuses=frozenset({408, 500, 502, 503, 504}),
    max_attempts=3,
    fixed_waits={503: 60.0},
)

BASE_FIELDS = """
        id
        computerID
        name
        domainName
        serialNumber
        systemUUID
        manufacturer
        model
        chassisType
        isVirtual
        ipAddress
        macAddresses
        eidFirstSeen
        eidLastSeen
        lastLoggedInUser
        os { name platform generation }
"""

# Availability of these varies by tenant, so each one can be skipped by name.
OPTIONAL_FIELDS = {
    "isEncrypted": "isEncrypted",
    "primaryUser": "primaryUser { name email }",
    "sentinel": (
        "sentinel { windowsDefender { installed antivirusEnabled antiSpywareEnabled healthy "
        "antivirusSignatureUpdateAge clientVersion processEnabled quickScanAge } }"
    ),
}


def build_query(sensor_names: list[str], skip_fields: frozenset[str] = frozenset()) -> str:
    optional = "\n        ".join(
        selection for name, selection in OPTIONAL_FIELDS.items() if name not in skip_fields
    )
    readings = ""
    if sensor_names:
        selectors = ", ".join("{name: " + json.dumps(name) + "}" for name in sensor_names)
        readings = (
            "sensorReadings(sensors: [" + selectors + "]) "
            "{ columns { name values sensor { name } } }"
        )
    return f"""
query endpointInventory($first: Int, $after: Cursor) {{
  endpoints(first: $first, after: $after) {{
    edges {{
      node {{
{BASE_FIELDS}
        {optional}
        {readings}
      }}
    }}
    pageInfo {{ hasNextPage endCursor }}
  }}
}}
"""


class TaniumClient:
    def __init__(self, config: TaniumConfig, session: requests.Session | None = None) -> None:
        self._config = config
        self._session = session or requests.Session()
        self._url = config.url + GATEWAY_PATH
        self._query = build_query(config.sensors.configured(), config.skip_fields)

    def fetch_endpoint_nodes(self) -> list[dict[str, Any]]:
        nodes: dict[str, dict[str, Any]] = {}
        seen_cursors: set[str] = set()
        cursor: str | None = None
        received = 0
        while True:
            page = self._fetch_page(cursor)
            received += len(page["edges"])
            for edge in page["edges"]:
                node = edge["node"]
                nodes.setdefault(str(node["id"]), node)
            info = page["pageInfo"]
            if not info["hasNextPage"]:
                break
            cursor = info.get("endCursor")
            if not cursor or cursor in seen_cursors:
                raise TaniumError(f"pagination did not advance past cursor {cursor!r}")
            seen_cursors.add(cursor)
        if received > len(nodes):
            logger.warning("dropped %d duplicate endpoint rows from Tanium", received - len(nodes))
        logger.info("fetched %d endpoints from Tanium", len(nodes))
        return list(nodes.values())

    def _fetch_page(self, cursor: str | None) -> dict[str, Any]:
        variables = {"first": self._config.page_size, "after": cursor}
        body = self._post({"query": self._query, "variables": variables})
        return _endpoints_page(body)

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {SESSION_HEADER: self._config.api_token, "Content-Type": "application/json"}

        def send() -> requests.Response:
            return self._session.post(
                self._url, json=payload, headers=headers, timeout=REQUEST_TIMEOUT
            )

        response = send_with_retry(send, RETRY_POLICY, "Tanium Gateway")
        return _decode(response)


def _decode(response: requests.Response) -> dict[str, Any]:
    if response.status_code in (401, 403):
        raise TaniumError(
            f"Tanium rejected the API token (HTTP {response.status_code}); "
            "check the token, its expiry and its trusted IP addresses"
        )
    if response.status_code != 200:
        preview = response.text[:BODY_PREVIEW_CHARS]
        hint = " (very large responses can cause this: try a lower TANIUM_PAGE_SIZE)"
        status = response.status_code
        raise TaniumError(
            f"Tanium Gateway returned HTTP {status}{hint if status == 500 else ''}: {preview}"
        )
    try:
        body = response.json()
    except ValueError as exc:
        raise TaniumError("Tanium Gateway returned a body that is not JSON") from exc
    if not isinstance(body, dict):
        raise TaniumError("Tanium Gateway returned JSON that is not an object")
    return body


def _endpoints_page(body: dict[str, Any]) -> dict[str, Any]:
    raw_errors = body.get("errors")
    errors = [error for error in raw_errors if isinstance(error, dict)] if raw_errors else []
    data = body.get("data")
    page = data.get("endpoints") if isinstance(data, dict) else None
    if page is None:
        raise TaniumError(_failure_message(errors))
    for error in errors:
        logger.warning(
            "Tanium partial error: %s (path %s)", error.get("message"), error.get("path")
        )
    _require_page_shape(page)
    endpoints_page: dict[str, Any] = page
    return endpoints_page


def _require_page_shape(page: Any) -> None:
    edges = page.get("edges") if isinstance(page, dict) else None
    info = page.get("pageInfo") if isinstance(page, dict) else None
    if (
        not isinstance(edges, list)
        or not isinstance(info, dict)
        or not isinstance(info.get("hasNextPage"), bool)
    ):
        raise TaniumError("Tanium response lacks endpoints.edges or pageInfo.hasNextPage")
    for edge in edges:
        node = edge.get("node") if isinstance(edge, dict) else None
        if not isinstance(node, dict) or "id" not in node:
            raise TaniumError("Tanium returned an edge without a node id")


def _failure_message(errors: list[dict[str, Any]]) -> str:
    messages = "; ".join(str(error.get("message")) for error in errors) or "no data returned"
    hint = ""
    if "ResourceExhausted" in messages:
        hint = " (response too large: lower TANIUM_PAGE_SIZE)"
    return f"Tanium query failed: {messages}{hint}"
