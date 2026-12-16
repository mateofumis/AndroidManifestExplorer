"""Issue #5: the permission audit."""
import AndroidManifestExplorer as ame


def test_dangerous_permissions(run, fixture_path):
    result, _ = run(fixture_path("permissions.xml"))
    assert result["dangerous_permissions"] == [
        "com.android.voicemail.permission.ADD_VOICEMAIL",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.CAMERA",
        "android.permission.WRITE_EXTERNAL_STORAGE",
    ]


def test_special_permissions(run, fixture_path):
    result, text = run(fixture_path("permissions.xml"))
    assert result["special_permissions"] == [
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.SYSTEM_ALERT_WINDOW",
    ]
    assert "Special & Sensitive Permissions" in text
    assert "2 special permission(s)" in text


def test_max_sdk_version(run, fixture_path):
    result, text = run(fixture_path("permissions.xml"))
    assert result["permission_max_sdk"] == {"android.permission.WRITE_EXTERNAL_STORAGE": 28}
    assert "(only up to SDK 28)" in text


def test_lists_are_consistent():
    dangerous, special = set(ame.DANGEROUS_PERMISSIONS), set(ame.SPECIAL_PERMISSIONS)
    assert not dangerous & special
    for normal in ("android.permission.USE_BIOMETRIC", "android.permission.USE_FINGERPRINT",
                   "android.permission.ADD_VOICEMAIL"):
        assert normal not in dangerous | special
    for new in ("POST_NOTIFICATIONS", "NEARBY_WIFI_DEVICES", "BODY_SENSORS_BACKGROUND",
                "ACCESS_MEDIA_LOCATION", "BLUETOOTH_ADVERTISE", "ACCESS_LOCAL_NETWORK", "RANGING"):
        assert f"android.permission.{new}" in dangerous
    assert len(dangerous) >= 40


def test_every_permission_has_a_description():
    for table in (ame.DANGEROUS_PERMISSIONS, ame.SPECIAL_PERMISSIONS):
        assert all(desc.strip() for desc in table.values())
