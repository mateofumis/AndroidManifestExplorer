"""Issue #8: protection levels of custom and system permissions."""
import pytest

import AndroidManifestExplorer as ame


def by_name(result, suffix):
    return next(e for e in result["attack_surface"] if e["name"].endswith(suffix))


@pytest.fixture
def custom(run, fixture_path):
    return run(fixture_path("custom_permissions.xml"))


@pytest.mark.parametrize("suffix, priority, protection, rule_id", [
    (".AdminPanelActivity", "review", "normal", "normal-permission"),
    (".DefaultLevel", "review", "normal", "normal-permission"),       # no protectionLevel means normal
    (".SignatureService", "info", "signature", "signature-permission"),
    (".HexService", "info", "signature", "signature-permission"),       # protectionLevel="0x2"
    (".DangerousReceiver", "caution", "dangerous", "dangerous-permission"),
    (".SquattedReceiver", "caution", "undeclared", "undeclared-permission"),
    (".TreeReceiver", "caution", "unknown", "unknown-permission-level"),  # under a <permission-tree>
    (".JobService", "info", "signature", "system-permission"),
    (".PushReceiver", "info", "signature", "system-permission"),
    (".BootReceiver", "review", "normal", "normal-permission"),
    (".CameraGated", "caution", "dangerous", "dangerous-permission"),
    (".OverlayGated", "caution", "appop", "special-access-permission"),
    (".GmsGated", "caution", "unknown", "unknown-permission-level"),
])
def test_component_assessment(custom, suffix, priority, protection, rule_id):
    entry = by_name(custom[0], suffix)
    assert (entry["review_priority"], entry["protection"], entry["rule_id"]) == (priority, protection, rule_id)


def test_provider_uses_its_weakest_side(custom):
    entry = by_name(custom[0], ".MixedProvider")
    assert entry["protection"] == "normal"
    assert entry["review_priority"] == "review"
    assert "can write it" in entry["message"]


def test_declared_permissions_in_json(custom):
    declared = {p["name"]: p for p in custom[0]["permissions"]["declared"]}
    assert declared["com.example.custom.DEFAULT_LEVEL"]["protectionLevel"] == "normal"
    assert declared["com.example.custom.UNUSED"]["protection"] == "signature"
    assert declared["com.example.custom.NORMAL"]["line"] == 6


def test_used_permissions_in_json(custom):
    used = {p["name"]: p for p in custom[0]["permissions"]["used"]}
    shared = used["com.other.vendor.SHARED"]
    assert shared["origin"] == "undeclared"
    assert shared["components"] == ["com.example.custom.SquattedReceiver"]
    normal = used["com.example.custom.NORMAL"]
    assert normal["origin"] == "app"
    assert sorted(normal["components"]) == ["com.example.custom.AdminPanelActivity", "com.example.custom.MixedProvider"]
    assert used["android.permission.BIND_JOB_SERVICE"]["origin"] == "system"


def test_terminal_explains_the_level(custom):
    _, text = custom
    assert "Custom Permissions" in text
    assert "(declared by the app, normal: any app can request it)" in text
    assert "(system, signature: only the system can hold it)" in text
    assert "permission squatting" in text


def test_sample_admin_panel_is_flagged(run):
    from conftest import SAMPLE
    result, _ = run(SAMPLE)
    entry = by_name(result, ".AdminPanelActivity")
    assert entry["rule_id"] == "normal-permission" and entry["review_priority"] == "review"


@pytest.mark.parametrize("level, protection", [
    (None, "normal"), ("normal", "normal"), ("dangerous", "dangerous"),
    ("signature", "signature"), ("signatureOrSystem", "signature"), ("signature|privileged", "signature"),
    ("internal|role", "signature"), ("signature|appop", "appop"), ("0x0", "normal"), ("0x1", "dangerous"),
    ("0x2", "signature"), ("0x42", "appop"), ("0xzz", "unknown"), ("custom", "unknown"),
])
def test_protection_of_level(level, protection):
    assert ame.protection_of_level(level) == protection


def test_system_permission_table_comes_from_the_reference():
    assert ame.permission_info("android.permission.BIND_ACCESSIBILITY_SERVICE")["protectionLevel"] == "signature"
    assert ame.permission_info("android.permission.INTERNET")["protection"] == "normal"
    assert ame.permission_info("android.permission.DUMP")["protection"] == "signature"   # "Not for use by third-party applications"
    assert ame.permission_info("android.permission.READ_EXTERNAL_STORAGE")["protection"] == "dangerous"
