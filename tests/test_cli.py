"""CLI tests using Typer's CliRunner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from atrei.cli.main import app as cli_app
from atrei.config import get_settings

runner = CliRunner()


@pytest.fixture(autouse=True)
def _clear_settings_cache() -> Any:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    data_dir = tmp_path / "atrei-data"
    monkeypatch.setenv("ATREI_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ATREI_WEB_DIR", str(tmp_path / "no-web"))
    monkeypatch.delenv("ATREI_DATABASE_URL", raising=False)
    monkeypatch.delenv("ATREI_HOST", raising=False)
    get_settings.cache_clear()
    return data_dir


def invoke(*args: str) -> Any:
    return runner.invoke(cli_app, list(args))


def test_version_and_help() -> None:
    version = invoke("--version")
    assert version.exit_code == 0
    assert "ATREI 0.1.0" in version.output
    help_result = invoke("--help")
    assert help_result.exit_code == 0
    for command in ("serve", "doctor", "policy", "db"):
        assert command in help_result.output


def test_policy_check_allow() -> None:
    result = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "active_check",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
        "--active-checks",
    )
    assert result.exit_code == 0, result.output
    assert "ALLOW" in result.output
    assert "action.active_check" in result.output


def test_policy_check_ask_and_json() -> None:
    result = invoke(
        "policy",
        "check",
        "--tool",
        "nmap",
        "--class",
        "active_check",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
    )
    assert result.exit_code == 2
    assert "ASK" in result.output
    assert "action.active_check_approval" in result.output

    as_json = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "read_only_probe",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
        "--json",
    )
    assert as_json.exit_code == 0
    payload = json.loads(as_json.output)
    assert payload["verdict"] == "allow"
    assert payload["rule_id"] == "action.read_only"
    assert payload["action_class"] == "read_only_probe"


def test_policy_check_denials() -> None:
    out_of_scope = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "read_only_probe",
        "--target",
        "https://evil.test/",
        "--domain",
        "example.com",
    )
    assert out_of_scope.exit_code == 1
    assert "DENY" in out_of_scope.output
    assert "scope.out_of_scope" in out_of_scope.output

    prohibited_tool = invoke(
        "policy",
        "check",
        "--tool",
        "hydra",
        "--class",
        "read_only_probe",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
    )
    assert prohibited_tool.exit_code == 1
    assert "safety.prohibited_tool" in prohibited_tool.output

    prohibited_tag = invoke(
        "policy",
        "check",
        "--tool",
        "anything",
        "--class",
        "passive",
        "--tag",
        "persistence",
    )
    assert prohibited_tag.exit_code == 1
    assert "safety.prohibited_tag" in prohibited_tag.output

    metadata = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "read_only_probe",
        "--target",
        "http://169.254.169.254/latest/meta-data/",
        "--ip",
        "169.254.0.0/16",
    )
    assert metadata.exit_code == 1
    assert "DENY" in metadata.output


def test_policy_check_shell_classification() -> None:
    passive = invoke("policy", "check", "--shell", "ls -la /tmp", "--json")
    assert passive.exit_code == 0
    payload = json.loads(passive.output)
    assert payload["verdict"] == "allow"
    assert payload["action_class"] == "passive"

    destructive = invoke("policy", "check", "--shell", "rm -rf /", "--json")
    assert destructive.exit_code == 1
    payload = json.loads(destructive.output)
    assert payload["verdict"] == "deny"
    assert payload["rule_id"] == "safety.prohibited_tag"

    state_changing = invoke(
        "policy",
        "check",
        "--shell",
        "echo hi > /tmp/out.txt",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
        "--json",
    )
    assert state_changing.exit_code == 2
    assert json.loads(state_changing.output)["verdict"] == "ask"


def test_policy_check_validation_errors() -> None:
    no_tool = invoke("policy", "check")
    assert no_tool.exit_code == 2
    assert "Provide --tool or --shell" in no_tool.output

    bad_class = invoke("policy", "check", "--tool", "curl", "--class", "nonsense")
    assert bad_class.exit_code == 2
    assert "Unknown action class" in bad_class.output

    bad_scope = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--target",
        "https://example.com/",
        "--domain",
        "http://example.com",
    )
    assert bad_scope.exit_code == 2
    assert "Invalid scope" in bad_scope.output


def test_policy_rules_lists_catalog() -> None:
    result = invoke("policy", "rules")
    assert result.exit_code == 0
    assert "safety.prohibited_tag" in result.output
    assert "action.state_changing" in result.output
    assert "scope.out_of_scope" in result.output


def test_db_upgrade_and_info(cli_env: Path) -> None:
    upgrade = invoke("db", "upgrade")
    assert upgrade.exit_code == 0, upgrade.output
    assert "at head" in upgrade.output
    assert (cli_env / "atrei.db").is_file()

    info = invoke("db", "info")
    assert info.exit_code == 0
    payload = json.loads(info.output)
    assert payload["backend"] == "sqlite"
    assert payload["is_sqlite"] is True
    assert payload["data_dir"] == str(cli_env)


def test_doctor(cli_env: Path) -> None:
    result = invoke("doctor")
    assert result.exit_code == 0, result.output
    assert "Data directory writable" in result.output
    assert "Database reachable" in result.output
    assert "Environment looks good" in result.output


def test_serve_refuses_non_loopback_bind(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATREI_HOST", "0.0.0.0")
    get_settings.cache_clear()
    result = invoke("serve")
    assert result.exit_code == 2
    assert "Refusing to bind" in result.output
