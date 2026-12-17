"""Issue #13: compare two releases with --diff."""
import io
import json

import pytest
from rich.console import Console

import AndroidManifestExplorer as ame
from conftest import FIXTURES

OLD, NEW = FIXTURES / "diff" / "old.xml", FIXTURES / "diff" / "new.xml"


@pytest.fixture(scope="module")
def diff():
    return ame.diff_results(ame.analyze(OLD), ame.analyze(NEW))


def short(name):
    return name.rsplit(".", 1)[-1]


def test_releases(diff):
    assert diff["kind"] == "diff"
    assert diff["old"] == {"package": "com.example.diff", "app_version": {"code": "1", "name": "1.0"}}
    assert diff["new"]["app_version"] == {"code": "2", "name": "2.0"}


def test_components(diff):
    components = diff["components"]
    assert [(short(e["name"]), e["review_priority"]) for e in components["added"]] == [("Upload", "review")]
    assert [short(e["name"]) for e in components["removed"]] == ["Legacy"]
    [changed] = components["changed"]
    assert short(changed["name"]) == "Profile"
    assert changed["changes"] == {
        "review_priority": ["caution", "review"],
        "protection": ["dangerous", "none"],
        "permission": ["android.permission.CAMERA", None],
    }


def test_deep_links_permissions_flags_and_sdk(diff):
    profile = "com.example.diff.Profile"
    assert diff["deep_links"] == {"added": [{"component": profile, "uri": "diffapp://account"}],
                                  "removed": [{"component": profile, "uri": "diffapp://profile"}]}
    assert diff["permissions"]["requested"] == {"added": ["android.permission.READ_SMS"], "removed": []}
    assert diff["permissions"]["declared"]["changed"] == [
        {"name": "com.example.diff.READ", "protectionLevel": ["normal", "signature"]}]
    assert diff["app_flags"] == {"debuggable": [False, True]}
    assert diff["sdk"] == {"targetSdkVersion": [33, 34]}


def test_findings(diff):
    added = {(f["rule_id"], short(f.get("component") or f.get("flag"))) for f in diff["findings"]["added"]}
    assert added == {("debuggable", "debuggable"), ("exported-without-permission", "Upload"),
                     ("exported-without-permission", "Profile")}
    removed = {(f["rule_id"], short(f.get("component") or "")) for f in diff["findings"]["removed"]}
    assert removed == {("exported-without-permission", "Legacy"), ("dangerous-permission", "Profile")}
    assert diff["summary"] == {
        "components_added": 1, "components_removed": 1, "components_changed": 1,
        "findings_added": {"review": 3, "caution": 0, "info": 0}, "findings_removed": 2,
    }


def test_same_release_has_no_changes():
    result = ame.analyze(NEW)
    diff = ame.diff_results(result, result)
    assert not any(diff["components"].values()) and not diff["findings"]["added"]


def test_terminal_and_reports(diff):
    buf = io.StringIO()
    ame.render_diff(diff, Console(file=buf, width=200, color_system=None))
    text = buf.getvalue()
    for expected in ("release diff", "+ added", "~ changed", "- removed", "review_priority caution → review",
                     "New Findings", "Resolved Findings", "diffapp://account", "android.permission.READ_SMS",
                     "debuggable false → true", "1 component(s) added"):
        assert expected in text, expected
    assert ame.to_markdown(diff).startswith("# AndroidManifestExplorer release diff")
    # SARIF holds the findings the new release added.
    results = ame.to_sarif(diff)["runs"][0]["results"]
    assert len(results) == len(diff["findings"]["added"])
    assert json.loads(ame.format_report(diff, "json"))["kind"] == "diff"
    assert "release diff" in ame.to_html(diff)


def test_cli_diff(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(ame, "console", Console(file=io.StringIO(), width=200))
    errors = io.StringIO()
    monkeypatch.setattr(ame, "error_console", Console(file=errors, width=200))
    out = tmp_path / "diff.json"
    assert ame.main(["--diff", str(OLD), str(NEW), "-o", str(out)]) == 0
    assert json.loads(out.read_text())["summary"]["components_added"] == 1
    # --fail-on looks at the new findings only: the same release twice passes.
    assert ame.main(["--diff", str(NEW), str(NEW), "-q", "--fail-on", "info"]) == 0
    assert ame.main(["--diff", str(OLD), str(NEW), "-q", "--fail-on", "review"]) == ame.EXIT_FINDINGS
    assert "3 new finding(s)" in errors.getvalue()
    assert ame.main(["--diff", str(OLD), str(tmp_path / "missing.xml")]) == 1


def test_cli_diff_takes_no_other_inputs(capsys):
    with pytest.raises(SystemExit) as exc:
        ame.main(["--diff", str(OLD), str(NEW), str(OLD)])
    assert exc.value.code == 2
    assert "--diff takes the two inputs" in capsys.readouterr().err
