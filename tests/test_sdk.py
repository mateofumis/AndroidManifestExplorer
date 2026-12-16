"""Issue #3: SDK levels and the provider export default."""


def names(result):
    return [e["name"].rsplit(".", 1)[-1] for e in result["attack_surface"]]


def test_legacy_provider_is_exported_by_default(run, fixture_path):
    result, text = run(fixture_path("legacy_provider.xml"))
    assert result["sdk"] == {"minSdkVersion": 15, "targetSdkVersion": 16, "source": "uses-sdk"}
    assert names(result) == ["LegacyProvider"]
    assert result["attack_surface"][0]["exported_reason"] == "sdk-default"
    assert "targetSdkVersion ≤ 16" in text


def test_modern_target_does_not_export_by_default(run, fixture_path):
    result, _ = run(fixture_path("legacy_provider.xml"), target_sdk=17)
    assert result["sdk"]["source"] == "uses-sdk, command line"
    assert names(result) == []


def test_min_sdk_is_used_when_no_target(run, fixture_path):
    result, _ = run(fixture_path("no_sdk_provider.xml"), min_sdk=10)
    assert "MaybeExported" in names(result)


def test_unknown_sdk_reports_note_not_provider(run, fixture_path):
    result, text = run(fixture_path("no_sdk_provider.xml"))
    assert result["sdk"] == {"minSdkVersion": None, "targetSdkVersion": None, "source": None}
    assert "MaybeExported" not in names(result)
    assert "1 provider(s) have no android:exported" in text
    assert "unknown (no <uses-sdk> or apktool.yml found)" in text


def test_apktool_yml_next_to_manifest(run, fixture_path):
    result, text = run(fixture_path("apktool_out/AndroidManifest.xml"))
    assert result["sdk"] == {"minSdkVersion": 14, "targetSdkVersion": 16, "source": "apktool.yml"}
    assert "MaybeExported" in names(result)
    assert "provider(s) have no android:exported" not in text


def test_exported_reasons(run, fixture_path):
    result, _ = run(fixture_path("no_sdk_provider.xml"))
    implicit = next(e for e in result["attack_surface"] if e["name"].endswith(".Implicit"))
    assert implicit["exported_reason"] == "intent-filter"
    result, _ = run(fixture_path("provider_half_open.xml"))
    assert {e["exported_reason"] for e in result["attack_surface"]} == {"explicit"}


def test_cli_overrides(tmp_path, fixture_path):
    import json
    import AndroidManifestExplorer as ame
    out = tmp_path / "out.json"
    assert ame.main(["-f", str(fixture_path("no_sdk_provider.xml")), "--target-sdk", "16", "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["sdk"]["targetSdkVersion"] == 16
    assert any(e["name"].endswith("MaybeExported") for e in data["attack_surface"])
