"""Issue #4: every authority gets commands, and every printed component is in the JSON."""
import re


def by_name(result, suffix):
    return next(e for e in result["attack_surface"] if e["name"].endswith(suffix))


def test_every_authority_gets_commands(run, fixture_path):
    result, text = run(fixture_path("authorities.xml"))
    entry = by_name(result, ".MultiProvider")
    assert entry["authorities"] == ["com.example.a", "com.example.b"]
    assert [c["authority"] for c in entry["commands"]] == ["com.example.a", "com.example.b"]
    # The first authority's commands stay at the top level for compatibility.
    assert entry["adb_command"] == entry["commands"][0]["adb_command"]
    assert "content://com.example.b/" in text


def test_provider_without_authorities_is_in_json(run, fixture_path):
    result, text = run(fixture_path("authorities.xml"))
    entry = by_name(result, ".NoAuth")
    assert entry["authorities"] == [] and entry["commands"] == []
    assert "adb_command" not in entry
    assert "none declared" in text


def test_footer_count_matches_json(run, fixture_path):
    result, text = run(fixture_path("authorities.xml"))
    count = int(re.search(r"(\d+) component\(s\) found", text).group(1))
    assert count == len(result["attack_surface"]) == 3
