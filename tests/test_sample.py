"""The sample manifest is the reference: its output must match sample/output.json."""
import re

import AndroidManifestExplorer as ame
from conftest import SAMPLE, SAMPLE_OUTPUT, load_json


def test_sample_matches_reference_output(run):
    result, _ = run(SAMPLE)
    assert result == load_json(SAMPLE_OUTPUT)


def test_footer_count_matches_json(run):
    result, text = run(SAMPLE)
    count = int(re.search(r"(\d+) component\(s\) found", text).group(1))
    assert count == len(result["attack_surface"])


def test_disabled_component_is_skipped(run):
    result, text = run(SAMPLE)
    assert "HiddenDebugActivity" not in text
    assert all("HiddenDebugActivity" not in e["name"] for e in result["attack_surface"])


def test_resolve_class_name():
    assert ame.resolve_class_name(".Main", "com.x") == "com.x.Main"
    assert ame.resolve_class_name("Main", "com.x") == "com.x.Main"
    assert ame.resolve_class_name("org.y.Main", "com.x") == "org.y.Main"
