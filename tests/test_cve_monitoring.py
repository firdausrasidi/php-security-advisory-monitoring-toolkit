import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from psamt import advisories, cli, web
from psamt.advisories import AdvisoryLookupError, search_nvd_candidates


class FakeResponse:
    def __init__(self, status_code=200, payload=None, json_error=None):
        self.status_code = status_code
        self._payload = payload
        self._json_error = json_error

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._payload


def mock_async_client(monkeypatch, response=None, error=None):
    calls = []

    class FakeAsyncClient:
        def __init__(self, timeout=None, headers=None):
            calls.append({
                "timeout": timeout,
                "headers": dict(headers or {}),
            })

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url, params=None):
            calls[-1]["url"] = url
            calls[-1]["params"] = dict(params or {})
            if error is not None:
                raise error
            return response

    monkeypatch.setattr(
        advisories.httpx,
        "AsyncClient",
        FakeAsyncClient,
    )
    return calls


def sample_nvd_payload():
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-0001",
                    "published": "2026-01-01T00:00:00.000",
                    "lastModified": "2026-01-02T00:00:00.000",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Example PHP advisory.",
                        }
                    ],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-0002",
                    "descriptions": [
                        {"lang": "fr", "value": "Non-English"},
                        {"lang": "en", "value": "Second advisory."},
                    ],
                }
            },
        ]
    }


def test_nvd_successful_search_returns_candidates(monkeypatch):
    payload = sample_nvd_payload()
    calls = mock_async_client(
        monkeypatch,
        response=FakeResponse(payload=payload),
    )

    result = asyncio.run(
        search_nvd_candidates("PHP", 5)
    )

    assert result["source"] == "NVD"
    assert result["keyword"] == "PHP"
    assert result["count"] == 2
    assert len(result["candidates"]) == 2
    assert result["candidates"][0] == {
        "cve_id": "CVE-2026-0001",
        "published": "2026-01-01T00:00:00.000",
        "last_modified": "2026-01-02T00:00:00.000",
        "description": "Example PHP advisory.",
        "source": "NVD",
        "match_status": "POTENTIAL_MATCH",
        "note": (
            "Keyword discovery only; verify affected product, "
            "version range and vendor package status."
        ),
    }
    assert result["candidates"][1]["description"] == (
        "Second advisory."
    )
    assert calls[0]["url"] == advisories.NVD_URL
    assert calls[0]["params"] == {
        "keywordSearch": "PHP",
        "resultsPerPage": 5,
    }
    assert calls[0]["timeout"] == 25
    assert "apiKey" not in calls[0]["headers"]
    assert calls[0]["headers"]["User-Agent"] == (
        "PSAMT/0.1.0 security-research"
    )


def test_nvd_empty_successful_search(monkeypatch):
    mock_async_client(
        monkeypatch,
        response=FakeResponse(payload={"vulnerabilities": []}),
    )

    result = asyncio.run(search_nvd_candidates("PHP", 20))

    assert result == {
        "source": "NVD",
        "keyword": "PHP",
        "count": 0,
        "candidates": [],
    }


def test_nvd_limit_clamping(monkeypatch):
    calls = mock_async_client(
        monkeypatch,
        response=FakeResponse(payload={"vulnerabilities": []}),
    )

    for requested, expected in (
        (-20, 1),
        (0, 1),
        (1, 1),
        (50, 50),
        (100, 100),
        (500, 100),
    ):
        asyncio.run(search_nvd_candidates("PHP", requested))
        assert calls[-1]["params"]["resultsPerPage"] == expected


def test_nvd_api_key_header_present_and_absent(monkeypatch):
    calls = mock_async_client(
        monkeypatch,
        response=FakeResponse(payload={"vulnerabilities": []}),
    )

    monkeypatch.setenv("NVD_API_KEY", "secret-api-key")
    asyncio.run(search_nvd_candidates("PHP", 20))
    assert calls[-1]["headers"]["apiKey"] == "secret-api-key"

    monkeypatch.delenv("NVD_API_KEY", raising=False)
    asyncio.run(search_nvd_candidates("PHP", 20))
    assert "apiKey" not in calls[-1]["headers"]


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (
            FakeResponse(status_code=503),
            "NVD request failed with HTTP status 503.",
        ),
        (
            None,
            "Unable to reach the NVD API.",
        ),
        (
            None,
            "NVD API request timed out.",
        ),
        (
            FakeResponse(json_error=ValueError("bad json")),
            "NVD API returned invalid JSON.",
        ),
        (
            FakeResponse(payload=[]),
            "NVD API returned an unexpected response format.",
        ),
    ],
)
def test_nvd_search_failures_raise_safe_error(
    monkeypatch,
    response,
    error,
):
    monkeypatch.setenv("NVD_API_KEY", "secret-api-key")

    if error == "Unable to reach the NVD API.":
        client_error = httpx.ConnectError("connect failed secret-api-key")
    elif error == "NVD API request timed out.":
        client_error = httpx.ReadTimeout("timeout secret-api-key")
    else:
        client_error = None

    mock_async_client(
        monkeypatch,
        response=response,
        error=client_error,
    )

    with pytest.raises(AdvisoryLookupError) as exc_info:
        asyncio.run(search_nvd_candidates("PHP", 20))

    message = str(exc_info.value)
    assert message == error
    assert "secret-api-key" not in message
    assert "Traceback" not in message
    assert "connect failed" not in message
    assert "bad json" not in message
    assert message != ""


def test_nvd_unexpected_response_structures(monkeypatch):
    for payload in (
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": "invalid"},
        {"vulnerabilities": {"item": {}}},
    ):
        mock_async_client(
            monkeypatch,
            response=FakeResponse(payload=payload),
        )

        with pytest.raises(AdvisoryLookupError) as exc_info:
            asyncio.run(search_nvd_candidates("PHP", 20))

        assert str(exc_info.value) == (
            "NVD API returned an unexpected response format."
        )


def test_nvd_handles_missing_and_malformed_candidate_data(
    monkeypatch,
):
    long_description = "x" * 1500
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-VALID",
                    "descriptions": "not-a-list",
                    "published": 123,
                    "lastModified": None,
                }
            },
            {
                "cve": {
                    "id": "CVE-LONG",
                    "published": "2026-01-01",
                    "lastModified": "2026-01-02",
                    "descriptions": [
                        None,
                        {"lang": "en", "value": long_description},
                    ],
                }
            },
            None,
            {},
            {"cve": None},
            {"cve": {}},
            {"cve": {"id": ""}},
            {"cve": {"id": 42}},
        ]
    }
    mock_async_client(
        monkeypatch,
        response=FakeResponse(payload=payload),
    )

    result = asyncio.run(search_nvd_candidates("PHP", 20))

    assert result["count"] == 2
    assert [item["cve_id"] for item in result["candidates"]] == [
        "CVE-VALID",
        "CVE-LONG",
    ]
    first = result["candidates"][0]
    assert first["description"] == ""
    assert first["published"] is None
    assert first["last_modified"] is None
    assert first["match_status"] == "POTENTIAL_MATCH"
    second = result["candidates"][1]
    assert len(second["description"]) == 1200
    assert second["description"] == "x" * 1200
    assert second["published"] == "2026-01-01"
    assert second["last_modified"] == "2026-01-02"


def test_cli_cve_help_lists_options():
    runner = CliRunner()
    result = runner.invoke(cli.app, ["cve", "--help"])

    assert result.exit_code == 0
    assert "--keyword" in result.output
    assert "--limit" in result.output


def test_cli_cve_success_outputs_json(monkeypatch):
    expected = {
        "source": "NVD",
        "keyword": "PHP",
        "count": 1,
        "candidates": [{"cve_id": "CVE-2026-0001"}],
    }

    async def fake_search(keyword, limit):
        assert keyword == "PHP"
        assert limit == 5
        return expected

    monkeypatch.setenv("NVD_API_KEY", "secret-cli-key")
    monkeypatch.setattr(cli, "search_nvd_candidates", fake_search)
    runner = CliRunner()
    result = runner.invoke(
        cli.app,
        ["cve", "--keyword", "PHP", "--limit", "5"],
    )

    assert result.exit_code == 0
    assert json.loads(result.output) == expected
    assert "secret-cli-key" not in result.output


def test_cli_cve_failure_is_safe_and_nonzero(monkeypatch):
    async def fake_search(keyword, limit):
        raise AdvisoryLookupError("NVD API request timed out.")

    monkeypatch.setenv("NVD_API_KEY", "secret-cli-key")
    monkeypatch.setattr(cli, "search_nvd_candidates", fake_search)
    runner = CliRunner()
    result = runner.invoke(
        cli.app,
        ["cve", "--keyword", "PHP", "--limit", "20"],
    )

    assert result.exit_code == 1
    output = result.output
    for attr in ("stderr", "stdout"):
        stream = getattr(result, attr, None)
        if isinstance(stream, str) and stream and stream not in output:
            output += stream
    assert "Error: NVD API request timed out." in output
    assert "secret-cli-key" not in output
    assert "Traceback" not in output


def invoke_web_nvd(monkeypatch, fake_search, keyword="PHP", limit=20):
    monkeypatch.setattr(web, "search_nvd_candidates", fake_search)
    client = TestClient(web.app)
    response = client.get(
        "/api/advisories/nvd",
        params={"keyword": keyword, "limit": limit},
    )
    return response.status_code, response.json()


def test_web_nvd_endpoint_success_with_candidates(monkeypatch):
    expected = {
        "source": "NVD",
        "keyword": "PHP",
        "count": 1,
        "candidates": [
            {
                "cve_id": "CVE-2026-0001",
                "match_status": "POTENTIAL_MATCH",
            }
        ],
    }

    async def fake_search(keyword, limit):
        return expected

    monkeypatch.setenv("NVD_API_KEY", "secret-web-key")
    status_code, body = invoke_web_nvd(monkeypatch, fake_search)

    assert status_code == 200
    assert body == expected
    assert "secret-web-key" not in json.dumps(body)


def test_web_nvd_endpoint_success_with_zero_candidates(monkeypatch):
    expected = {
        "source": "NVD",
        "keyword": "PHP",
        "count": 0,
        "candidates": [],
    }

    async def fake_search(keyword, limit):
        return expected

    status_code, body = invoke_web_nvd(monkeypatch, fake_search)

    assert status_code == 200
    assert body == expected


def test_web_nvd_endpoint_failure_returns_bounded_error(monkeypatch):
    async def fake_search(keyword, limit):
        raise AdvisoryLookupError("NVD request failed with HTTP status 503.")

    monkeypatch.setenv("NVD_API_KEY", "secret-web-key")
    status_code, body = invoke_web_nvd(monkeypatch, fake_search)

    assert status_code == 502
    assert body == {
        "error": {
            "code": "advisory_lookup_failed",
            "message": "NVD request failed with HTTP status 503.",
        }
    }
    rendered = json.dumps(body)
    assert "secret-web-key" not in rendered
    assert "Traceback" not in rendered
    assert "detail" not in body


def test_web_nvd_endpoint_does_not_return_stale_result_on_failure(
    monkeypatch,
):
    calls = []

    async def fake_search(keyword, limit):
        calls.append(keyword)
        if len(calls) == 1:
            return {
                "source": "NVD",
                "keyword": keyword,
                "count": 1,
                "candidates": [{"cve_id": "CVE-STALE"}],
            }
        raise AdvisoryLookupError("Unable to reach the NVD API.")

    first_status, first_body = invoke_web_nvd(
        monkeypatch,
        fake_search,
        keyword="first",
    )
    second_status, second_body = invoke_web_nvd(
        monkeypatch,
        fake_search,
        keyword="second",
    )

    assert first_status == 200
    assert first_body["count"] == 1
    assert second_status == 502
    assert second_body == {
        "error": {
            "code": "advisory_lookup_failed",
            "message": "Unable to reach the NVD API.",
        }
    }
    assert "CVE-STALE" not in json.dumps(second_body)
    assert "candidates" not in second_body
