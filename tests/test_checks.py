"""Issue #10 and the resource checks of #12, on the apktool folder fixtures/checks/."""
import pytest

import AndroidManifestExplorer as ame
from conftest import FIXTURES, SAMPLE

CHECKS = FIXTURES / "checks"


@pytest.fixture(scope="module")
def result():
    return ame.to_json(ame.analyze(CHECKS, include_sdk=True))


def by_rule(result, rule_id):
    return [f for f in result["findings"] if f["rule_id"] == rule_id]


def short(name):
    return name.rsplit(".", 1)[-1]


def test_bool_and_string_references_are_resolved(result):
    assert result["app_flags"]["debuggable"] is False                 # @bool/debug_build
    link = next(e for e in result["attack_surface"] if e["name"].endswith(".LinkActivity"))
    assert link["exported_reason"] == "explicit"                      # android:exported="@bool/links_exported"


def test_secrets_in_meta_data(result):
    secrets = {f["subject"]: (f["review_priority"], f["value"]) for f in by_rule(result, "hardcoded-secret")}
    assert secrets == {
        "meta-data com.google.android.geo.API_KEY": ("caution", "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"),
        "meta-data com.facebook.sdk.ClientToken": ("caution", "0f1e2d3c4b5a69788796a5b4c3d2e1f0"),   # @string
        "meta-data analytics.api_token": ("info", "a8f5f167f44f4964e6c998dee827110c"),            # android:resource
    }


@pytest.mark.parametrize("name, value, expected", [
    ("aws", "AKIAIOSFODNN7EXAMPLE", ("AWS access key ID", "review")),
    ("x", "sk_live_" + "a" * 24, ("Stripe secret key", "review")),
    ("api_key", "short", None),
    ("app.version", "1.2.3.4.5.6.7.8.9.10.11", None),
    ("com.facebook.sdk.ApplicationId", "1234567890", None),
])
def test_secret_patterns(name, value, expected):
    assert ame._secret_in(name, value) == expected


def test_network_security_config(result):
    found = sorted((f["rule_id"], f["review_priority"], f["value"]) for f in result["findings"]
                   if f.get("subject") == "@xml/network_security_config")
    assert found == [
        ("cleartext-traffic", "caution", "default (true)"),                    # targetSdk 27, base-config unset
        ("cleartext-traffic", "info", "cleartextTrafficPermitted=true"),       # legacy.example.com only
        ("expired-pin-set", "caution", "expiration=2020-01-01"),
        ("user-certificates", "caution", "certificates src=user"),             # base-config
        ("user-certificates", "info", "certificates src=user"),                # debug-overrides, not debuggable
    ]
    nsc = by_rule(result, "expired-pin-set")[0]
    assert nsc["file"].endswith("res/xml/network_security_config.xml") and nsc["line"] == 14
    assert not by_rule(result, "network-security-config")      # replaced by the config's own findings


def test_defaults_without_network_security_config():
    old = ame.to_json(ame.analyze(FIXTURES / "legacy_provider.xml"))       # targetSdk 16
    assert {(f["rule_id"], f["value"]) for f in old["findings"] if "flag" in f} == {
        ("cleartext-traffic", "default (true)"), ("user-certificates", "none")}
    modern = ame.to_json(ame.analyze(FIXTURES / "legacy_provider.xml", target_sdk=28))
    assert not [f for f in modern["findings"] if "flag" in f]


def test_backup_priority_depends_on_target_and_rules(tmp_path):
    def backup(manifest, **kwargs):
        path = tmp_path / "AndroidManifest.xml"
        path.write_text(manifest, encoding="utf-8")
        return by_rule(ame.to_json(ame.analyze(path, **kwargs)), "allow-backup")[0]

    plain = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="p">'
             '<application android:allowBackup="true"/></manifest>')
    assert backup(plain)["review_priority"] == "review"                    # targetSdk unknown: assume the worst
    assert backup(plain, target_sdk=30)["review_priority"] == "review"
    assert backup(plain, target_sdk=31)["review_priority"] == "caution"
    rules = plain.replace('allowBackup="true"', 'allowBackup="true" android:fullBackupContent="@xml/rules"')
    assert backup(rules, target_sdk=30)["review_priority"] == "caution"
    assert "fullBackupContent=@xml/rules" in backup(rules, target_sdk=30)["message"]


def test_app_links(result):
    [finding] = by_rule(result, "app-links")
    assert finding["value"].split() == ["https://checks.example.com/.well-known/assetlinks.json",
                                        "https://example.org/.well-known/assetlinks.json"]
    link = next(e for e in result["attack_surface"] if e["name"].endswith(".LinkActivity"))
    assert {dl["uri"]: dl.get("assetlinks_url") for dl in link["deep_links"]} == {
        "https://checks.example.com": "https://checks.example.com/.well-known/assetlinks.json",
        "https://*.example.org": "https://example.org/.well-known/assetlinks.json",
    }
    assert all(dl["auto_verify"] for dl in link["deep_links"])


def test_task_hijacking(result):
    found = {short(f["component"]): f["review_priority"] for f in by_rule(result, "task-hijacking")}
    # SafeActivity has taskAffinity="", the documented mitigation.
    assert found == {"MainActivity": "caution", "ReparentActivity": "caution"}
    patched = ame.to_json(ame.analyze(CHECKS, min_sdk=30))
    assert {f["review_priority"] for f in by_rule(patched, "task-hijacking")} == {"info"}


def test_custom_task_affinity_alone_is_info(tmp_path):
    path = tmp_path / "AndroidManifest.xml"
    path.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="p">'
                    '<application><activity android:name=".A" android:taskAffinity="com.bank"/>'
                    '<activity android:name=".B" android:taskAffinity="p"/></application></manifest>',
                    encoding="utf-8")
    found = by_rule(ame.to_json(ame.analyze(path)), "task-hijacking")
    assert [(short(f["component"]), f["review_priority"]) for f in found] == [("A", "info")]


def test_malware_triage_indicators(result):
    found = {f["rule_id"]: short(f.get("component") or f["subject"]) for f in result["findings"]
             if f["rule_id"] in ame.MALWARE_TRIAGE_RULES}
    assert found == {
        "accessibility-service": "ReaderService",
        "notification-listener": "NotificationService",
        "device-admin": "AdminReceiver",
        "sms-receiver": "SmsReceiver",
        "install-packages": "REQUEST_INSTALL_PACKAGES",
        "overlay-permission": "SYSTEM_ALERT_WINDOW",
    }
    assert "priority 999" in by_rule(result, "sms-receiver")[0]["message"]


def test_file_provider_paths(result):
    found = [(f["rule_id"], f["review_priority"], f["value"]) for f in result["findings"]
             if f["rule_id"].startswith("file-provider")]
    assert found == [
        ("file-provider-root-path", "caution", '<root-path name="root" path="">'),
        ("file-provider-broad-path", "info", '<files-path name="all_files" path=".">'),
    ]


def test_disabled_component_is_shown_one_level_lower(run):
    result, text = run(SAMPLE)
    entry = next(e for e in result["attack_surface"] if e["name"].endswith(".HiddenDebugActivity"))
    assert entry["enabled"] is False
    assert entry["review_priority"] == "caution"                    # exported with no permission: review when enabled
    assert "reachable only once the app enables it" in entry["message"]
    assert "disabled in the manifest; the app can enable it at runtime" in text


def test_terminal_view_places_findings(run):
    _, text = run(CHECKS, include_sdk=True)
    app_findings = text[text.index("App Findings"):text.index("Attack Surface")]
    assert "@xml/network_security_config" in app_findings
    assert "ReparentActivity" in app_findings                 # not exported: no panel of its own
    assert "Accessibility service" not in app_findings        # shown in the service's panel
    assert "Context     : INFO Accessibility service" in text
    assert "App Link: check https://checks.example.com/.well-known/assetlinks.json" in text


def test_sarif_points_at_resource_files_and_tags_triage_rules():
    log = ame.to_sarif(ame.analyze(CHECKS, include_sdk=True))
    run = log["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert "malware-triage" in rules["accessibility-service"]["properties"]["tags"]
    assert "security" in rules["user-certificates"]["properties"]["tags"]
    uris = {r["ruleId"]: r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]}
    assert uris["expired-pin-set"].endswith("res/xml/network_security_config.xml")
    assert uris["file-provider-root-path"].endswith("res/xml/file_paths.xml")
    assert uris["hardcoded-secret"].endswith("checks/AndroidManifest.xml")
