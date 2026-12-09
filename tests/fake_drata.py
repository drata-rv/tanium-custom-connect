import json
import re
from typing import Any

import responses

BASE = "https://public-api.drata.com/public/v2/custom-connections/42"
RESOURCE = BASE + "/resources/7"
TANIUM_URL = "https://example-api.cloud.tanium.com/plugin/products/gateway/graphql"

REJECTION = {
    "message": 'Schema validation failed for data: [{"/status":"must be string"}]',
    "code": 0,
    "statusCode": 400,
}

Reply = tuple[int, dict[str, str], str]


class FakeDrata:
    """A stand-in for the documented Drata endpoints that records what the client did."""

    def __init__(self, schema: dict[str, Any]) -> None:
        self.schema = schema
        self.existing_total = 0
        self.in_progress: list[str] = []
        self.reject_ids: set[str] = set()
        self.fail_uploads_from: int | None = None
        self.fail_upload_status = 400
        self.fail_complete_with: int | None = None
        self.fail_cancel = False
        self.interrupt_on_upload = False
        self.complete_raw_body: str | None = None
        self.complete_status = "ACTIVE"
        self.broken_list_shape = False
        self.staged_override: int | None = None
        self.uploads: list[list[dict[str, Any]]] = []
        self.staged: dict[str, list[dict[str, Any]]] = {}
        self.actions: list[tuple[str, str]] = []
        self.direct_posts = 0
        self.completed: str | None = None

    def install(self, mock: responses.RequestsMock) -> None:
        json_type = "application/json"
        mock.add_callback("GET", BASE, callback=self._connection, content_type=json_type)
        mock.add_callback(
            "GET", RESOURCE + "/records", callback=self._records, content_type=json_type
        )
        mock.add_callback(
            "GET", RESOURCE + "/sessions", callback=self._sessions, content_type=json_type
        )
        upload_url = re.compile(re.escape(RESOURCE) + r"/sessions/[^/]+$")
        action_url = re.compile(re.escape(RESOURCE) + r"/sessions/[^/]+/actions$")
        mock.add_callback("POST", upload_url, callback=self._upload, content_type=json_type)
        mock.add_callback("POST", action_url, callback=self._action, content_type=json_type)
        mock.add_callback(
            "POST", RESOURCE + "/records", callback=self._direct, content_type=json_type
        )

    @property
    def action_names(self) -> list[str]:
        return [action for _, action in self.actions]

    def _connection(self, request: Any) -> Reply:
        resource = {"id": 7, "name": "Example Devices", "schema": self.schema}
        body = {
            "id": 42,
            "clientAlias": "Example Tanium",
            "providerTypes": ["CUSTOM"],
            "customResources": [resource],
        }
        return 200, {}, json.dumps(body)

    def _records(self, request: Any) -> Reply:
        if self.broken_list_shape:
            return 200, {}, json.dumps({"items": [], "meta": {}})
        session_id = request.params.get("sessionId")
        if session_id is None:
            count = self.existing_total
        elif self.staged_override is not None:
            count = self.staged_override
        else:
            count = len(self.staged.get(session_id, []))
        return 200, {}, json.dumps({"data": [], "totalCount": count})

    def _sessions(self, request: Any) -> Reply:
        sessions = [{"sessionId": name, "status": "IN_PROGRESS"} for name in self.in_progress]
        return 200, {}, json.dumps({"data": sessions})

    def _upload(self, request: Any) -> Reply:
        batch = json.loads(request.body)["data"]
        self.uploads.append(batch)
        if self.interrupt_on_upload:
            raise KeyboardInterrupt
        if self.fail_uploads_from is not None and len(self.uploads) >= self.fail_uploads_from:
            body = {"statusCode": self.fail_upload_status, "message": "Bad batch"}
            return self.fail_upload_status, {}, json.dumps(body)
        session_id = request.url.rsplit("/", 1)[-1]
        return 200, {}, json.dumps([self._store(session_id, record) for record in batch])

    def _store(self, session_id: str, record: dict[str, Any]) -> dict[str, Any]:
        if record["id"] in self.reject_ids:
            return {"data": record, "error": REJECTION}
        self.staged.setdefault(session_id, []).append(record)
        return {
            "id": record["id"],
            "statusCode": 201,
            "createdAt": "2026-12-08T00:00:00Z",
            "updatedAt": "2026-12-08T00:00:00Z",
            "data": record,
        }

    def _action(self, request: Any) -> Reply:
        session_id = request.url.rsplit("/", 2)[-2]
        action = json.loads(request.body)["action"]
        self.actions.append((session_id, action))
        if action == "cancel" and self.fail_cancel:
            return 422, {}, json.dumps({"statusCode": 422, "message": "Only IN_PROGRESS"})
        if action == "complete":
            if self.fail_complete_with:
                return self.fail_complete_with, {}, json.dumps({"message": "completion failed"})
            self.completed = session_id
            if self.complete_raw_body is not None:
                return 200, {}, self.complete_raw_body
        body = {"sessionId": session_id, "action": action, "status": self.complete_status}
        return 200, {}, json.dumps(body)

    def _direct(self, request: Any) -> Reply:
        self.direct_posts += 1
        return 500, {}, "{}"
