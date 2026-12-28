import json

from typer.testing import CliRunner

from psamt import cli


def combined_output(result):
    output = result.output or ""
    for attr in ("stderr", "stdout"):
        stream = getattr(result, attr, None)
        if isinstance(stream, str) and stream and stream not in output:
            output += stream
    return output


def test_scan_success_outputs_json(monkeypatch):
    payload = {
        "schema_version": "1.0",
        "scan_id": 7,
        "system": {"hostname": "test-host"},
        "findings": [{"rule_id": "PHP-000"}],
    }
    calls = []

    def fake_run_scan(persist=True):
        calls.append(persist)
        return payload

    monkeypatch.setattr(cli, "run_scan", fake_run_scan)
    result = CliRunner().invoke(cli.app, ["scan"])

    assert result.exit_code == 0
    assert calls == [True]
    assert json.loads(result.output) == payload


def test_scan_output_writes_json_to_temporary_file(
    monkeypatch,
    tmp_path,
):
    payload = {
        "schema_version": "1.0",
        "scan_id": 8,
        "findings": [],
    }
    output_path = tmp_path / "scan-result.json"

    monkeypatch.setattr(
        cli,
        "run_scan",
        lambda persist=True: payload,
    )
    result = CliRunner().invoke(
        cli.app,
        ["scan", "--output", str(output_path)],
    )

    assert result.exit_code == 0
    assert output_path.is_file()
    assert output_path.read_text(encoding="utf-8") == json.dumps(
        payload,
        indent=2,
    )
    assert f"Scan saved to {output_path}" in result.output


def test_scan_run_failure_propagates_and_returns_nonzero(monkeypatch):
    def failing_run_scan(persist=True):
        raise RuntimeError("scan failed")

    monkeypatch.setattr(cli, "run_scan", failing_run_scan)
    result = CliRunner().invoke(cli.app, ["scan"])

    assert result.exit_code != 0
    assert isinstance(result.exception, RuntimeError)
    assert "scan failed" in str(result.exception)
    assert "schema_version" not in combined_output(result)


def test_serve_uses_default_host_and_port(monkeypatch):
    calls = []

    def fake_uvicorn_run(*args, **kwargs):
        calls.append((args, kwargs))

    monkeypatch.delenv("PSAMT_HOST", raising=False)
    monkeypatch.delenv("PSAMT_PORT", raising=False)
    monkeypatch.setattr(cli.uvicorn, "run", fake_uvicorn_run)

    result = CliRunner().invoke(cli.app, ["serve"])

    assert result.exit_code == 0
    assert calls == [
        (
            ("psamt.web:app",),
            {
                "host": "127.0.0.1",
                "port": 8000,
                "reload": False,
            },
        )
    ]


def test_serve_respects_environment_host_and_port(monkeypatch):
    calls = []

    def fake_uvicorn_run(*args, **kwargs):
        calls.append((args, kwargs))

    monkeypatch.setenv("PSAMT_HOST", "0.0.0.0")
    monkeypatch.setenv("PSAMT_PORT", "9090")
    monkeypatch.setattr(cli.uvicorn, "run", fake_uvicorn_run)

    result = CliRunner().invoke(cli.app, ["serve"])

    assert result.exit_code == 0
    assert calls == [
        (
            ("psamt.web:app",),
            {
                "host": "0.0.0.0",
                "port": 9090,
                "reload": False,
            },
        )
    ]


def test_serve_invalid_port_raises_value_error(monkeypatch):
    calls = []
    monkeypatch.setenv("PSAMT_HOST", "127.0.0.1")
    monkeypatch.setenv("PSAMT_PORT", "not-a-port")
    monkeypatch.setattr(
        cli.uvicorn,
        "run",
        lambda *args, **kwargs: calls.append((args, kwargs)),
    )

    result = CliRunner().invoke(cli.app, ["serve"])

    assert result.exit_code != 0
    assert isinstance(result.exception, ValueError)
    assert calls == []
