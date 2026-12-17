"""Review priorities: names, colours and how the reports present them (4.0.0)."""
import io
import json
import re

import pytest
from rich.color import Color
from rich.console import Console

import AndroidManifestExplorer as ame
from conftest import FIXTURES, SAMPLE

DIFF_OLD, DIFF_NEW = FIXTURES / "diff" / "old.xml", FIXTURES / "diff" / "new.xml"


@pytest.fixture
def errors(monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(ame, "console", Console(file=io.StringIO(), width=200))
    monkeypatch.setattr(ame, "error_console", Console(file=buf, width=200, highlight=False, color_system=None))
    return buf


def test_names_and_schema():
    assert ame.PRIORITIES == ("review", "caution", "info")
    assert ame.SCHEMA_VERSION == 3
    assert {rule[0] for rule in ame.RULES.values()} == set(ame.PRIORITIES)
    assert ame.PRIORITY_COLORS == {"review": "#FF9F43", "caution": "#EACD45", "info": "#60A5FA"}


def test_component_rules_are_exposure():
    assert set(ame.EXPOSURE_RULES) <= set(ame.RULES)
    result = ame.analyze(str(SAMPLE))
    assert all(e["rule_id"] in ame.EXPOSURE_RULES for e in result["attack_surface"])
    assert ame._context_label("exported-without-permission") == "Exposure"
    assert ame._context_label("debuggable") == "Security Context"


@pytest.mark.parametrize("legacy, current", [("critical", "review"), ("warn", "caution")])
def test_legacy_fail_on_values_still_work(errors, legacy, current, fixture_path):
    noise = ["-f", str(fixture_path("noise.xml")), "-q", "--exclude-prefix", "com.google.firebase.demoapp.",
             "--include-sdk", "--type", "service"]
    for args in (["-f", str(SAMPLE), "-q"], noise):
        assert ame.main(args + ["--fail-on", legacy]) == ame.main(args + ["--fail-on", current])
    assert f"--fail-on {legacy} is deprecated: use --fail-on {current}" in errors.getvalue()


def test_legacy_fail_on_in_a_diff(errors):
    args = ["--diff", str(DIFF_OLD), str(DIFF_NEW), "-q", "--fail-on"]
    assert ame.main(args + ["critical"]) == ame.main(args + ["review"]) == ame.EXIT_FINDINGS
    assert "REVIEW priority or above" in errors.getvalue()


def test_fail_on_help_shows_new_values(capsys):
    with pytest.raises(SystemExit):
        ame.main(["--help"])
    assert "{review,caution,info}" in capsys.readouterr().out


def test_sarif_has_no_numeric_score():
    result = ame.analyze(str(SAMPLE))
    sarif = ame.to_sarif(result)
    assert "security-severity" not in json.dumps(sarif)
    run = sarif["runs"][0]
    levels = {"review": "warning", "caution": "note", "info": "note"}
    for rule in run["tool"]["driver"]["rules"]:
        priority = ame.RULES[rule["id"]][0]
        assert rule["properties"]["review-priority"] == priority
        assert rule["defaultConfiguration"]["level"] == levels[priority]
    for finding, sarif_result in zip(result["findings"], run["results"]):
        assert sarif_result["properties"]["review-priority"] == finding["review_priority"]
        assert sarif_result["level"] == levels[finding["review_priority"]]


def test_markdown_wording():
    text = ame.to_markdown(ame.analyze(str(SAMPLE)))
    assert "| Review Priority | Rule | Where | Line | Security Context |" in text
    assert "- **Exposure:** Exported activity with no permission" in text
    assert "**10** review · **4** caution · **5** info" in text
    for old in ("CRITICAL", "WARN", "Severity", "Risk:"):
        assert old not in text
    diff = ame.to_markdown(ame.diff_results(ame.analyze(str(DIFF_OLD)), ame.analyze(str(DIFF_NEW))))
    assert "| Change | Review Priority | Component | Detail |" in diff
    assert "CRITICAL" not in diff and "Severity" not in diff


def test_terminal_wording(run):
    _, text = run(SAMPLE)
    assert "NONE  (No permission required)" in text
    assert "Exposure    : Exported activity with no permission" in text
    assert "Review Priority" in text and "Security Context" in text
    assert "findings: 10 review · 4 caution · 5 info" in text
    for old in ("High Risk", "Risk        :", "CRITICAL", "WARN", "Severity"):
        assert old not in text


def _is_red(hex_color):
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return r >= 100 and r > 2 * g and r > 2 * b


def test_html_uses_the_priority_colours_and_no_red():
    page = ame.to_html(ame.analyze(str(SAMPLE)))
    colors = {c.lower() for c in re.findall(r"color: (#[0-9a-fA-F]{6})", page)}
    assert {"#ff9f43", "#eacd45", "#60a5fa"} <= colors
    assert not [c for c in colors if _is_red(c)]
    diff_page = ame.to_html(ame.diff_results(ame.analyze(str(DIFF_OLD)), ame.analyze(str(DIFF_NEW))))
    assert not [c for c in re.findall(r"color: (#[0-9a-fA-F]{6})", diff_page) if _is_red(c)]


RED_SGR = re.compile(r"\x1b\[(?:[0-9]+;)*(?:31|91)(?:;[0-9]+)*m")


@pytest.mark.parametrize("color_system", ["standard", "256", "truecolor"])
def test_terminal_has_no_red(color_system):
    buf = io.StringIO()
    console = Console(file=buf, width=200, force_terminal=True, color_system=color_system)
    ame.render(ame.analyze(str(SAMPLE)), console)
    ame.render_diff(ame.diff_results(ame.analyze(str(DIFF_OLD)), ame.analyze(str(DIFF_NEW))), console)
    text = buf.getvalue()
    assert not RED_SGR.search(text)
    for match in re.finditer(r"38;2;(\d+);(\d+);(\d+)", text):
        assert not _is_red("#%02x%02x%02x" % tuple(int(v) for v in match.groups()))
    if color_system == "256":
        assert "38;5;215" in text          # REVIEW orange, downgraded
    if color_system == "standard":
        # No orange in 16 colours: REVIEW gets a colour that isn't red.
        assert Color.parse(ame.PRIORITY_COLORS_16["review"]).number not in (1, 9)


def test_errors_are_still_red(monkeypatch, tmp_path):
    buf = io.StringIO()
    monkeypatch.setattr(ame, "error_console", Console(file=buf, force_terminal=True, color_system="standard"))
    assert ame.main(["-f", str(tmp_path / "missing.xml"), "-q"]) == 1
    assert RED_SGR.search(buf.getvalue())


def test_render_restores_the_console_theme():
    console = Console(file=io.StringIO(), width=120)
    ame.render(ame.analyze(str(SAMPLE)), console)
    with pytest.raises(Exception):
        console.get_style("priority.review")
