"""Issue #7: severities, launcher activity, SDK components and filters."""
import AndroidManifestExplorer as ame


def names(result):
    return [e["name"].rsplit(".", 1)[-1] for e in result["attack_surface"]]


def by_name(result, suffix):
    return next(e for e in result["attack_surface"] if e["name"].endswith(suffix))


def test_sorted_by_priority(run, fixture_path):
    result, _ = run(fixture_path("noise.xml"))
    ranks = [ame.PRIORITIES.index(e["review_priority"]) for e in result["attack_surface"]]
    assert ranks == sorted(ranks)
    # Document order is kept within a priority.
    assert names(result) == ["LinkingLauncher", "Alias", "DebugReceiver", "OpenService", "Files",
                             "JobsActivity", "MainActivity"]


def test_launcher_activity_is_informational(run, fixture_path):
    result, text = run(fixture_path("noise.xml"))
    main = by_name(result, ".MainActivity")
    assert (main["review_priority"], main["rule_id"], main["launcher"]) == ("info", "launcher-activity", True)
    assert "NONE  (launcher activity)" in text


def test_launcher_with_deep_links_stays_review(run, fixture_path):
    result, _ = run(fixture_path("noise.xml"))
    entry = by_name(result, ".LinkingLauncher")
    assert entry["launcher"] is True
    assert entry["review_priority"] == "review"


def test_alias_without_filters_is_not_a_launcher(run, fixture_path):
    result, _ = run(fixture_path("noise.xml"))
    alias = by_name(result, ".Alias")
    assert alias["launcher"] is False
    assert alias["rule_id"] == "exported-without-permission"


def test_system_protected_component_is_labelled(run, fixture_path):
    result, text = run(fixture_path("noise.xml"))
    entry = by_name(result, ".JobsActivity")
    assert (entry["review_priority"], entry["rule_id"]) == ("info", "system-permission")
    assert "system-protected" in text


def test_sdk_components_hidden_by_default(run, fixture_path):
    result, text = run(fixture_path("noise.xml"))
    assert not any(e["sdk"] for e in result["attack_surface"])
    assert result["summary"]["hidden"] == {"sdk": 3}
    assert "3 component(s) of common SDKs hidden" in text


def test_app_package_is_never_treated_as_sdk(run, fixture_path):
    # The package starts with com.google.firebase., an SDK prefix, but these are the app's own components.
    result, _ = run(fixture_path("noise.xml"))
    assert "OpenService" in names(result)


def test_include_sdk(run, fixture_path):
    result, text = run(fixture_path("noise.xml"), include_sdk=True)
    sdk = [e["name"] for e in result["attack_surface"] if e["sdk"]]
    assert sorted(sdk) == ["androidx.work.impl.background.systemjob.SystemJobService",
                           "com.facebook.CustomTabActivity",
                           "com.google.firebase.iid.FirebaseInstanceIdReceiver"]
    assert result["summary"]["hidden"] == {}
    assert "SDK" in text


def test_type_filter(run, fixture_path):
    result, _ = run(fixture_path("noise.xml"), types=["activity"])
    assert {e["type"] for e in result["attack_surface"]} == {"activity", "activity-alias"}
    result, _ = run(fixture_path("noise.xml"), types=["service", "provider"])
    assert names(result) == ["OpenService", "Files"]
    assert result["summary"]["hidden"] == {"sdk": 3, "type": 5}


def test_only_unprotected(run, fixture_path):
    result, _ = run(fixture_path("noise.xml"), only_unprotected=True)
    assert "JobsActivity" not in names(result)
    assert all(e["protection"] in ("none", "normal") for e in result["attack_surface"])
    assert result["summary"]["hidden"]["protected"] == 1


def test_exclude_prefix(run, fixture_path):
    result, _ = run(fixture_path("noise.xml"), exclude_prefixes=["com.google.firebase.demoapp.internal."])
    assert "DebugReceiver" not in names(result)
    assert result["summary"]["hidden"]["prefix"] == 1


def test_filters_change_the_findings(run, fixture_path):
    result, _ = run(fixture_path("noise.xml"), types=["provider"])
    assert [f["component"] for f in result["findings"]] == ["com.google.firebase.demoapp.Files"]
    assert result["summary"]["review"] == 1
