from collections.abc import Callable

import pytest
import requests

from tanium_drata.errors import TransportError
from tanium_drata.retry import RetryPolicy, send_with_retry


def response(status: int) -> requests.Response:
    result = requests.Response()
    result.status_code = status
    return result


def scripted(outcomes: list[int | Exception]) -> Callable[[], requests.Response]:
    remaining = list(outcomes)

    def send() -> requests.Response:
        outcome = remaining.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return response(outcome)

    return send


POLICY = RetryPolicy(retry_statuses=frozenset({500, 503}), max_attempts=3, fixed_waits={503: 60.0})


def test_success_returns_without_waiting(waits: list[float]) -> None:
    assert send_with_retry(scripted([200]), POLICY, "x").status_code == 200
    assert waits == []


def test_retries_then_succeeds(waits: list[float]) -> None:
    assert send_with_retry(scripted([500, 200]), POLICY, "x").status_code == 200
    assert len(waits) == 1


def test_fixed_wait_applies_to_its_status(waits: list[float]) -> None:
    send_with_retry(scripted([503, 200]), POLICY, "x")
    assert waits == [60.0]


def test_exhausted_retries_return_last_response(waits: list[float]) -> None:
    assert send_with_retry(scripted([500, 500, 500]), POLICY, "x").status_code == 500
    assert len(waits) == 2


def test_non_retryable_status_is_returned_at_once(waits: list[float]) -> None:
    assert send_with_retry(scripted([400]), POLICY, "x").status_code == 400
    assert waits == []


def test_network_errors_retry_then_raise_transport_error_with_the_cause(waits: list[float]) -> None:
    failures: list[int | Exception] = [requests.ConnectionError("dns down")] * 3
    with pytest.raises(TransportError, match="ConnectionError: dns down after 3 tries"):
        send_with_retry(scripted(failures), POLICY, "x")
    assert len(waits) == 2


def test_timeout_then_success(waits: list[float]) -> None:
    assert send_with_retry(scripted([requests.Timeout(), 200]), POLICY, "x").status_code == 200
    assert len(waits) == 1


def test_backoff_grows_and_is_capped(waits: list[float]) -> None:
    policy = RetryPolicy(retry_statuses=frozenset({500}), max_attempts=8)
    send_with_retry(scripted([500] * 8), policy, "x")
    assert waits[0] < waits[2] < waits[4]
    assert max(waits) <= 61.0


def test_non_transient_request_error_is_not_retried(waits: list[float]) -> None:
    failure: list[int | Exception] = [requests.exceptions.InvalidURL("bad")]
    with pytest.raises(TransportError, match="InvalidURL: bad after 1 tries"):
        send_with_retry(scripted(failure), POLICY, "x")
    assert waits == []


def test_tls_failures_are_not_retried(waits: list[float]) -> None:
    failure: list[int | Exception] = [requests.exceptions.SSLError("certificate verify failed")]
    with pytest.raises(TransportError, match="SSLError: certificate verify failed after 1 tries"):
        send_with_retry(scripted(failure), POLICY, "x")
    assert waits == []


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ChunkedEncodingError("cut"),
        requests.exceptions.ContentDecodingError("gz"),
    ],
)
def test_truncated_bodies_are_retried(error: Exception, waits: list[float]) -> None:
    assert send_with_retry(scripted([error, 200]), POLICY, "x").status_code == 200
    assert len(waits) == 1


def test_long_causes_are_truncated(waits: list[float]) -> None:
    failure: list[int | Exception] = [requests.exceptions.InvalidURL("x" * 1000)]
    with pytest.raises(TransportError) as caught:
        send_with_retry(scripted(failure), POLICY, "x")
    assert len(str(caught.value)) < 300


def test_a_skip_predicate_stops_retries_of_a_retryable_status(waits: list[float]) -> None:
    class Marked(requests.Response):
        text = "ResourceExhausted"  # type: ignore[assignment]

    def send() -> requests.Response:
        marked = Marked()
        marked.status_code = 500
        return marked

    policy = RetryPolicy(
        retry_statuses=frozenset({500}),
        max_attempts=3,
        skip_retry=lambda response: "ResourceExhausted" in response.text,
    )
    assert send_with_retry(send, policy, "x").status_code == 500
    assert waits == []


def test_a_skip_predicate_that_says_no_still_retries(waits: list[float]) -> None:
    policy = RetryPolicy(
        retry_statuses=frozenset({500}), max_attempts=3, skip_retry=lambda response: False
    )
    assert send_with_retry(scripted([500, 200]), policy, "x").status_code == 200
    assert len(waits) == 1
