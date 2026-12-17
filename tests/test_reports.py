"""Issue #9: JSON schema, severities and the SARIF, Markdown and HTML reports."""
import json

import pytest

import AndroidManifestExplorer as ame
from conftest import SAMPLE


@pytest.fixture
def sample():
    return ame.analyze(SAMPLE)


def test_json_header(sample):
    data = ame.to_json(sample)
    assert list(data)[:2] == ["schema_version", "tool"]
    assert data["schema_version"] == ame.SCHEMA_VERSION
    assert data["tool"] == {"name": "AndroidManifestExplorer", "version": ame.__version__}


def test_flags_are_booleans(sample):
    flags = sample["app_flags"]
    assert flags["debuggable"] is True and flags["allowBackup"] is True
    assert flags["networkSecurityConfig"] == "@xml/network_security_config"


def test_false_flags_and_resource_references(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b">'
        '<application android:debuggable="false" android:allowBackup="@bool/backup"/></manifest>')
    result = ame.analyze(manifest)
    assert result["app_flags"] == {"debuggable": False, "allowBackup": "@bool/backup"}
    assert result["findings"] == []


def test_grant_uri_permissions_is_boolean(sample):
    provider = next(e for e in sample["attack_surface"] if e["name"].endswith(".AccountsProvider"))
    assert provider["grantUriPermissions"] is True


def test_every_finding_has_a_known_rule_and_priority(sample):
    assert sample["findings"]
    for finding in sample["findings"]:
        assert finding["rule_id"] in ame.RULES and finding["review_priority"] in ame.PRIORITIES
        assert finding["line"]
    # A component's finding has its panel's priority (a disabled one is a level lower than its rule).
    surface = {e["name"]: e for e in sample["attack_surface"]}
    for finding in sample["findings"]:
        if finding.get("component") in surface and finding["rule_id"] == surface[finding["component"]]["rule_id"]:
            assert finding["review_priority"] == surface[finding["component"]]["review_priority"]


def test_summary_counts(sample):
    summary = sample["summary"]
    assert summary["components"] == len(sample["attack_surface"])
    for priority in ame.PRIORITIES:
        assert summary[priority] == sum(1 for f in sample["findings"] if f["review_priority"] == priority)
    assert summary["hidden"] == {"sdk": 1}


def test_component_lines_point_at_the_element(sample):
    lines = SAMPLE.read_text(encoding="utf-8").splitlines()
    for entry in sample["attack_surface"]:
        element = lines[entry["line"] - 1].strip()
        assert element.startswith("<" + entry["type"]), (entry["name"], element)


def test_sarif(sample):
    sarif = ame.to_sarif(sample)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == list(ame.RULES)
    assert len(run["results"]) == len(sample["findings"])
    levels = {"review": "warning", "caution": "note", "info": "note"}
    for result, finding in zip(run["results"], sample["findings"]):
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"] == finding["rule_id"]
        assert result["level"] == levels[finding["review_priority"]]
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"].endswith("sample/AndroidManifest.xml")
        assert location["region"]["startLine"] == finding["line"]
    json.dumps(sarif)


def test_sarif_uri_is_relative_when_the_path_is(monkeypatch):
    monkeypatch.chdir(SAMPLE.parent.parent)
    sarif = ame.to_sarif(ame.analyze("sample/AndroidManifest.xml"))
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "sample/AndroidManifest.xml"


def test_markdown(sample):
    text = ame.to_markdown(sample)
    assert "## Findings" in text and "## Attack surface" in text
    assert "| REVIEW | debuggable |" in text
    assert "### REVIEW · ACTIVITY `com.manifestexploitable.app.TransferActivity`" in text
    assert "```bash" in text


def test_html_is_standalone(sample):
    page = ame.to_html(sample)
    assert page.startswith("<!DOCTYPE html>")
    assert "<title>AndroidManifestExplorer: com.manifestexploitable.app</title>" in page
    assert "TransferActivity" in page
    assert "<script" not in page


def test_format_report_rejects_unknown_formats(sample):
    with pytest.raises(ValueError):
        ame.format_report(sample, "xml")
