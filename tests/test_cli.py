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


@pytest.fixture(autouse=True)
def error_output(monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(ame, "error_console", Console(file=buf, width=200, highlight=False, color_system=None))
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


def test_missing_file(quiet_console, error_output, tmp_path):
    assert ame.main(["-f", str(tmp_path / "missing.xml")]) == 1
    assert "File not found" in error_output.getvalue()
    assert quiet_console.getvalue() == ""


def test_invalid_xml(error_output, tmp_path):
    bad = tmp_path / "AndroidManifest.xml"
    bad.write_bytes(b"\x03\x00\x08\x00binary")
    assert ame.main(["-f", str(bad)]) == 1
    assert "Not a valid XML file" in error_output.getvalue()


def test_unexpected_error_is_reported(error_output, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(ame, "analyze", boom)
    assert ame.main(["-f", str(SAMPLE)]) == 1
    assert "kaboom" in error_output.getvalue()
    assert "--debug" in error_output.getvalue()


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


def test_unwritable_output(error_output, tmp_path):
    assert ame.main(["-f", str(SAMPLE), "-q", "-o", str(tmp_path / "missing-dir" / "out.json")]) == 1
    assert "Can't write" in error_output.getvalue()


def test_stdout_report_replaces_the_terminal_view(quiet_console, capsys):
    assert ame.main(["-f", str(SAMPLE), "-o", "-"]) == 0
    assert json.loads(capsys.readouterr().out) == load_json(SAMPLE_OUTPUT)
    assert quiet_console.getvalue() == ""


def test_format_without_output_goes_to_stdout(quiet_console, capsys):
    assert ame.main(["-f", str(SAMPLE), "--format", "sarif"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    assert quiet_console.getvalue() == ""


@pytest.mark.parametrize("name, check", [
    ("report.sarif", lambda text: json.loads(text)["runs"][0]["tool"]["driver"]["name"] == "AndroidManifestExplorer"),
    ("report.md", lambda text: text.startswith("# AndroidManifestExplorer report")),
    ("report.html", lambda text: text.startswith("<!DOCTYPE html>") and "<title>AndroidManifestExplorer: " in text),
    ("report.txt", lambda text: json.loads(text)["schema_version"] == ame.SCHEMA_VERSION),
])
def test_format_follows_the_extension(tmp_path, name, check):
    out = tmp_path / name
    assert ame.main(["-f", str(SAMPLE), "-q", "-o", str(out)]) == 0
    assert check(out.read_text(encoding="utf-8"))


def test_format_option_wins_over_extension(tmp_path):
    out = tmp_path / "report.json"
    assert ame.main(["-f", str(SAMPLE), "-q", "-o", str(out), "--format", "md"]) == 0
    assert out.read_text(encoding="utf-8").startswith("# ")


def test_quiet(quiet_console):
    assert ame.main(["-f", str(SAMPLE), "-q"]) == 0
    assert quiet_console.getvalue() == ""


@pytest.mark.parametrize("extra, styled", [([], True), (["--no-color"], False)])
def test_no_color(monkeypatch, extra, styled):
    buf = io.StringIO()
    monkeypatch.setattr(ame, "console", Console(file=buf, width=200, highlight=False,
                                                force_terminal=True, color_system="truecolor"))
    assert ame.main(["-f", str(SAMPLE)] + extra) == 0
    assert "Attack Surface" in buf.getvalue()
    assert ("\x1b[" in buf.getvalue()) is styled


@pytest.mark.parametrize("args, code", [
    (["--fail-on", "critical"], 3),
    (["--fail-on", "info", "--type", "provider", "--only-unprotected"], 3),
    # Flags still count; a manifest without flags and without matching components passes.
])
def test_fail_on(args, code, error_output):
    assert ame.main(["-f", str(SAMPLE), "-q"] + args) == code
    assert "--fail-on" in error_output.getvalue()


def test_fail_on_passes_without_findings(fixture_path):
    path = str(fixture_path("provider_half_open.xml"))
    assert ame.main(["-f", path, "-q", "--fail-on", "info", "--type", "activity"]) == 0
    assert ame.main(["-f", path, "-q", "--fail-on", "critical"]) == 3


def test_fail_on_threshold(fixture_path):
    # Only a system-protected (info) component and no flags.
    path = str(fixture_path("noise.xml"))
    args = ["-f", path, "-q", "--exclude-prefix", "com.google.firebase.demoapp.", "--include-sdk", "--type", "service"]
    assert ame.main(args + ["--fail-on", "warn"]) == 0
    assert ame.main(args + ["--fail-on", "info"]) == 3


def test_unknown_type_is_rejected(capsys):
    with pytest.raises(SystemExit) as exc:
        ame.main(["-f", str(SAMPLE), "--type", "widget"])
    assert exc.value.code == 2
    assert "unknown component type widget" in capsys.readouterr().err
