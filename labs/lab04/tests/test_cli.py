"""Integration tests for Lab 4 CLI (main.py) without network access."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import requests

from labs.lab04 import main as cli_main

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"


def test_cli_local_input_success(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["variant"] == 7
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_cli_missing_file_and_invalid_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "absent.json"
    code1 = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(missing)])
    assert code1 == 1
    assert "not found" in capsys.readouterr().err

    broken = tmp_path / "broken.json"
    broken.write_text("{bad", encoding="utf-8")
    code2 = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(broken)])
    assert code2 == 1
    assert "JSON" in capsys.readouterr().err


def test_cli_invalid_cve_and_network_hides_key(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code_bad = cli_main.main(["--cve", "cve-2021-44228", "--input", str(SAMPLE_PATH)])
    assert code_bad == 2
    assert "Invalid CVE format" in capsys.readouterr().err

    monkeypatch.setenv("NVD_API_KEY", "super-secret-token-999")

    def _raise_conn(_cve: str) -> None:
        raise requests.exceptions.ConnectionError("net err")

    monkeypatch.setattr(cli_main.api_client, "fetch_response", _raise_conn)
    assert cli_main.main(["--cve", "CVE-2021-44228"]) == 1
    err = capsys.readouterr().err
    assert "super-secret-token-999" not in err
    assert "Network error" in err


def test_cli_invalid_variant_and_missing_arg(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli_main, "VARIANT_NUMBER", True)
    code_var = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)])
    assert code_var == 2
    assert "VARIANT_NUMBER" in capsys.readouterr().err

    monkeypatch.setattr(cli_main, "VARIANT_NUMBER", 7)
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main([])
    assert exc_info.value.code == 2
