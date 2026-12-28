import json

from fastapi.testclient import TestClient

from psamt import web


def test_dashboard_without_scans(monkeypatch):
    calls = []

    def fake_list_scans(limit):
        calls.append(limit)
        return []

    monkeypatch.setattr(web, "list_scans", fake_list_scans)
    response = TestClient(web.app).get("/")

    assert response.status_code == 200
    assert calls == [10]
    assert "PSAMT Security Dashboard" in response.text
    assert "No scan results yet" in response.text


def test_dashboard_with_scan_renders_latest_payload(monkeypatch):
    payload = {
        "system": {
            "hostname": "web-01",
            "os_pretty_name": "Test Linux",
        },
        "php": {"version": "8.4.27"},
        "findings": [
            {
                "rule_id": "PHP-004",
                "severity": "MEDIUM",
                "title": "display_errors is enabled",
                "evidence": "1",
                "status": "NEEDS_REVIEW",
            }
        ],
    }
    scans = [
        {
            "id": 12,
            "created_at": "2026-12-28 00:00:00",
            "hostname": "web-01",
            "payload": json.dumps(payload),
        }
    ]
    calls = []

    def fake_list_scans(limit):
        calls.append(limit)
        return scans

    monkeypatch.setattr(web, "list_scans", fake_list_scans)
    response = TestClient(web.app).get("/")

    assert response.status_code == 200
    assert calls == [10]
    assert "web-01" in response.text
    assert "Test Linux" in response.text
    assert "8.4.27" in response.text
    assert "PHP-004" in response.text
    assert "display_errors is enabled" in response.text
    assert "Scan #12" in response.text


def test_trigger_scan_returns_persisted_payload(monkeypatch):
    payload = {
        "schema_version": "1.0",
        "scan_id": 21,
        "findings": [],
    }
    calls = []

    def fake_run_scan(persist=True):
        calls.append(persist)
        return payload

    monkeypatch.setattr(web, "run_scan", fake_run_scan)
    response = TestClient(web.app).post("/api/scan")

    assert response.status_code == 200
    assert calls == [True]
    assert response.json() == payload


def test_trigger_scan_failure_returns_internal_server_error(
    monkeypatch,
):
    def failing_run_scan(persist=True):
        raise RuntimeError("scan failed")

    monkeypatch.setattr(web, "run_scan", failing_run_scan)
    client = TestClient(web.app, raise_server_exceptions=False)
    response = client.post("/api/scan")

    assert response.status_code == 500
    assert "scan failed" not in response.text
    assert "Traceback" not in response.text


def test_list_scans_api_empty(monkeypatch):
    calls = []

    def fake_list_scans(limit):
        calls.append(limit)
        return []

    monkeypatch.setattr(web, "list_scans", fake_list_scans)
    response = TestClient(web.app).get("/api/scans")

    assert response.status_code == 200
    assert calls == [50]
    assert response.json() == []


def test_list_scans_api_returns_existing_structure(monkeypatch):
    rows = [
        {
            "id": 2,
            "created_at": "2026-12-28 00:00:02",
            "hostname": "host-b",
            "payload": json.dumps({"scan_id": 2}),
        },
        {
            "id": 1,
            "created_at": "2026-12-28 00:00:01",
            "hostname": "host-a",
            "payload": json.dumps({"scan_id": 1}),
        },
    ]
    calls = []

    def fake_list_scans(limit):
        calls.append(limit)
        return rows

    monkeypatch.setattr(web, "list_scans", fake_list_scans)
    response = TestClient(web.app).get("/api/scans")

    assert response.status_code == 200
    assert calls == [50]
    assert response.json() == rows
    assert isinstance(response.json()[0]["payload"], str)


def test_scan_detail_returns_parsed_payload(monkeypatch):
    payload = {
        "schema_version": "1.0",
        "scan_id": 5,
        "findings": [],
    }
    row = {
        "id": 5,
        "created_at": "2026-12-28 00:00:00",
        "hostname": "host-a",
        "payload": json.dumps(payload),
    }
    calls = []

    def fake_get_scan(scan_id):
        calls.append(scan_id)
        return row

    monkeypatch.setattr(web, "get_scan", fake_get_scan)
    response = TestClient(web.app).get("/api/scans/5")

    assert response.status_code == 200
    assert calls == [5]
    assert response.json() == payload


def test_scan_detail_missing_returns_404(monkeypatch):
    calls = []

    def fake_get_scan(scan_id):
        calls.append(scan_id)
        return None

    monkeypatch.setattr(web, "get_scan", fake_get_scan)
    response = TestClient(web.app).get("/api/scans/999")

    assert response.status_code == 404
    assert calls == [999]
    assert response.json() == {"detail": "Scan not found"}


def test_scan_detail_invalid_id_returns_422_without_lookup(
    monkeypatch,
):
    calls = []

    def fake_get_scan(scan_id):
        calls.append(scan_id)
        return None

    monkeypatch.setattr(web, "get_scan", fake_get_scan)
    response = TestClient(web.app).get("/api/scans/not-an-int")

    assert response.status_code == 422
    assert calls == []


def test_health_endpoint():
    response = TestClient(web.app).get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "psamt",
    }


def test_nvd_route_regression_with_mocked_lookup(monkeypatch):
    expected = {
        "source": "NVD",
        "keyword": "PHP",
        "count": 0,
        "candidates": [],
    }

    async def fake_search(keyword, limit):
        return expected

    monkeypatch.setattr(web, "search_nvd_candidates", fake_search)
    response = TestClient(web.app).get("/api/advisories/nvd")

    assert response.status_code == 200
    assert response.json() == expected
