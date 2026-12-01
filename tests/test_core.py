"""Unit tests for validation, persistence, and report generation."""

import json

import pytest

from black_hawkeye.config import ScanConfig
from black_hawkeye.engine import normalize_target
from black_hawkeye.models import Finding, ScanResult
from black_hawkeye.reporting import write_html, write_json, write_txt
from black_hawkeye.storage import ScanStore


def test_normalize_hostname_and_ip() -> None:
    assert normalize_target("Example.COM.") == "example.com"
    assert normalize_target("127.0.0.1") == "127.0.0.1"


@pytest.mark.parametrize("value", ["https://example.com", "example.com/path", "", "user@example.com"])
def test_reject_invalid_target(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_target(value)


def test_config_rejects_unknown_key(tmp_path) -> None:
    path = tmp_path / "config.json"
    path.write_text('{"unsafe": true}', encoding="utf-8")
    with pytest.raises(ValueError):
        ScanConfig.from_file(path)


def test_store_and_reports(tmp_path) -> None:
    result = ScanResult("example.com")
    result.add(Finding("test", "Sample", "info", "Safe sample", {"key": "value"}))
    store = ScanStore(tmp_path / "history.db")
    scan_id = store.save(result)
    assert scan_id == 1
    assert store.recent()[0]["target"] == "example.com"
    assert json.loads(write_json(result, tmp_path / "out.json").read_text()) ["target"] == "example.com"
    assert "Sample" in write_txt(result, tmp_path / "out.txt").read_text()
    assert "Sample" in write_html(result, tmp_path / "out.html").read_text()
