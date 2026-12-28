from datetime import datetime, timedelta

import pytest

from psamt import scanner


def patch_successful_scan(monkeypatch):
    calls = []

    def fake_system():
        calls.append(("system",))
        return {"hostname": "host-scan", "os_id": "testos"}

    def fake_php():
        calls.append(("php",))
        return {"available": True, "version": "8.4.27"}

    def fake_fpm():
        calls.append(("fpm",))
        return {"services": [], "config_files": []}

    def fake_evaluate(php, fpm):
        calls.append(("evaluate", php, fpm))
        return [{"rule_id": "PHP-000"}]

    def fake_save_scan(payload):
        calls.append(("save_scan", payload.copy()))
        return 77

    monkeypatch.setattr(scanner, "inspect_system", fake_system)
    monkeypatch.setattr(scanner, "inspect_php", fake_php)
    monkeypatch.setattr(scanner, "inspect_fpm", fake_fpm)
    monkeypatch.setattr(scanner, "evaluate", fake_evaluate)
    monkeypatch.setattr(scanner, "save_scan", fake_save_scan)
    return calls


def test_run_scan_aggregates_expected_payload(monkeypatch):
    calls = patch_successful_scan(monkeypatch)

    result = scanner.run_scan(persist=False)

    assert result["schema_version"] == "1.0"
    assert result["system"] == {
        "hostname": "host-scan",
        "os_id": "testos",
    }
    assert result["php"] == {
        "available": True,
        "version": "8.4.27",
    }
    assert result["fpm"] == {
        "services": [],
        "config_files": [],
    }
    assert result["findings"] == [{"rule_id": "PHP-000"}]
    assert result["limitations"] == [
        "PHP CLI may differ from PHP-FPM or Apache mod_php runtime.",
        "FPM configuration inspection does not prove effective runtime values.",
        "CVE keyword discovery is not proof of affected status.",
        "Vendor backport verification is not implemented in this MVP.",
    ]

    scanned_at = datetime.fromisoformat(result["scanned_at"])
    assert scanned_at.tzinfo is not None
    assert scanned_at.utcoffset() == timedelta(0)

    assert [call[0] for call in calls] == [
        "system",
        "php",
        "fpm",
        "evaluate",
    ]
    evaluate_call = calls[3]
    assert evaluate_call[1] == result["php"]
    assert evaluate_call[2] == result["fpm"]


def test_run_scan_with_persist_false_skips_persistence(monkeypatch):
    calls = patch_successful_scan(monkeypatch)

    result = scanner.run_scan(persist=False)

    assert "scan_id" not in result
    assert all(call[0] != "save_scan" for call in calls)


def test_run_scan_with_persist_true_saves_payload(monkeypatch):
    calls = patch_successful_scan(monkeypatch)

    result = scanner.run_scan(persist=True)

    assert result["scan_id"] == 77
    save_calls = [
        call for call in calls if call[0] == "save_scan"
    ]
    assert len(save_calls) == 1
    saved_payload = save_calls[0][1]
    assert saved_payload["system"] == result["system"]
    assert saved_payload["php"] == result["php"]
    assert saved_payload["fpm"] == result["fpm"]
    assert saved_payload["findings"] == result["findings"]
    assert "scan_id" not in saved_payload


@pytest.mark.parametrize(
    "failing_stage",
    ["inspect_system", "inspect_php", "inspect_fpm"],
)
def test_run_scan_propagates_inspector_exception(
    monkeypatch,
    failing_stage,
):
    calls = []

    def fake_system():
        calls.append("system")
        if failing_stage == "inspect_system":
            raise RuntimeError("system failed")
        return {"hostname": "host"}

    def fake_php():
        calls.append("php")
        if failing_stage == "inspect_php":
            raise RuntimeError("php failed")
        return {"available": True}

    def fake_fpm():
        calls.append("fpm")
        if failing_stage == "inspect_fpm":
            raise RuntimeError("fpm failed")
        return {"services": []}

    def fake_evaluate(php, fpm):
        calls.append("evaluate")
        return []

    def fake_save_scan(payload):
        calls.append("save_scan")
        return 1

    monkeypatch.setattr(scanner, "inspect_system", fake_system)
    monkeypatch.setattr(scanner, "inspect_php", fake_php)
    monkeypatch.setattr(scanner, "inspect_fpm", fake_fpm)
    monkeypatch.setattr(scanner, "evaluate", fake_evaluate)
    monkeypatch.setattr(scanner, "save_scan", fake_save_scan)

    with pytest.raises(RuntimeError, match="failed"):
        scanner.run_scan(persist=True)

    assert "evaluate" not in calls
    assert "save_scan" not in calls


def test_run_scan_propagates_evaluator_exception(monkeypatch):
    patch_successful_scan(monkeypatch)

    def failing_evaluate(php, fpm):
        raise RuntimeError("eval failed")

    monkeypatch.setattr(scanner, "evaluate", failing_evaluate)

    with pytest.raises(RuntimeError, match="eval failed"):
        scanner.run_scan(persist=True)


def test_run_scan_propagates_persistence_exception(monkeypatch):
    patch_successful_scan(monkeypatch)

    def failing_save(payload):
        raise RuntimeError("save failed")

    monkeypatch.setattr(scanner, "save_scan", failing_save)

    with pytest.raises(RuntimeError, match="save failed"):
        scanner.run_scan(persist=True)
