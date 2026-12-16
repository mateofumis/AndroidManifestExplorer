import io
import json

import pytest
from rich.console import Console

import AndroidManifestExplorer as ame
from conftest import SAMPLE, SAMPLE_OUTPUT, load_json


@pytest.fixture(autouse=True)
def quiet_console(monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(ame, "console", Console(file=buf, width=200, highlight=False, color_system=None))
    return buf


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        ame.main(["--version"])
    assert exc.value.code == 0
    assert ame.__version__ in capsys.readouterr().out


def test_writes_json(tmp_path):
    out = tmp_path / "out.json"
    assert ame.main(["-f", str(SAMPLE), "-o", str(out)]) == 0
    assert load_json(out) == load_json(SAMPLE_OUTPUT)


def test_missing_file(quiet_console, tmp_path):
    assert ame.main(["-f", str(tmp_path / "missing.xml")]) == 1
    assert "File not found" in quiet_console.getvalue()


def test_invalid_xml(quiet_console, tmp_path):
    bad = tmp_path / "AndroidManifest.xml"
    bad.write_bytes(b"\x03\x00\x08\x00binary")
    assert ame.main(["-f", str(bad)]) == 1
    assert "Not a valid XML file" in quiet_console.getvalue()


def test_unexpected_error_is_reported(quiet_console, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(ame, "analyze", boom)
    assert ame.main(["-f", str(SAMPLE)]) == 1
    assert "kaboom" in quiet_console.getvalue()
    assert "--debug" in quiet_console.getvalue()


def test_debug_shows_traceback(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(ame, "analyze", boom)
    with pytest.raises(RuntimeError):
        ame.main(["-f", str(SAMPLE), "--debug"])


def test_analyze_manifest_is_backward_compatible(tmp_path, quiet_console):
    out = tmp_path / "out.json"
    result = ame.analyze_manifest(str(SAMPLE), str(out))
    assert result["package"] == "com.manifestexploitable.app"
    assert json.loads(out.read_text(encoding="utf-8")) == ame.to_json(result)
    assert "Attack Surface" in quiet_console.getvalue()
