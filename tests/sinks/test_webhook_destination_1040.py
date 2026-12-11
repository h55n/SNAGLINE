"""WebhookSink destination validation (issue #1040)."""

from __future__ import annotations

import pytest

from snagline.sinks.webhook import WebhookSink


@pytest.mark.parametrize(
    "destination",
    [
        "example.com/hook",
        "javascript:alert(1)",
        "ftp://example.com/hook",
        "//example.com/hook",
        "https://",
    ],
)
def test_rejects_a_destination_that_can_never_deliver(destination: str) -> None:
    with pytest.raises(ValueError, match="must be an http or https URL"):
        WebhookSink(destination)


@pytest.mark.parametrize(
    "destination",
    ["http://hooks.example/alerts", "https://hooks.example/alerts?token=1"],
)
def test_accepts_http_and_https_destinations(destination: str) -> None:
    assert "hooks.example" in repr(WebhookSink(destination))


def test_empty_destination_keeps_its_own_message() -> None:
    with pytest.raises(ValueError, match="non-empty webhook URL"):
        WebhookSink("")


def test_error_names_the_scheme_and_never_echoes_the_credentials() -> None:
    with pytest.raises(ValueError) as excinfo:
        WebhookSink("ftp://user:secret@example.com/hook")

    message = str(excinfo.value)
    assert "'ftp'" in message
    assert "secret" not in message
