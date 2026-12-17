"""Issue #2: effective permissions of components and providers."""


def by_name(result, suffix):
    return next(e for e in result["attack_surface"] if e["name"].endswith(suffix))


def test_application_permission_is_inherited(run, fixture_path):
    result, text = run(fixture_path("permissions_inherited.xml"))
    entry = by_name(result, ".Inherits")
    assert entry["permission"] == "com.example.APPWIDE"
    assert entry["permission_source"] == "application"
    assert "(from <application>)" in text


def test_component_permission_wins(run, fixture_path):
    result, _ = run(fixture_path("permissions_inherited.xml"))
    entry = by_name(result, ".OwnPermission")
    assert entry["permission"] == "com.example.OWN"
    assert entry["permission_source"] == "component"


def test_provider_write_falls_back_to_application(run, fixture_path):
    result, _ = run(fixture_path("permissions_inherited.xml"))
    entry = by_name(result, ".ReadOnly")
    assert entry["readPermission"] == "com.example.READ"
    assert entry["writePermission"] == "com.example.APPWIDE"


def test_provider_read_only_is_half_open(run, fixture_path):
    result, text = run(fixture_path("provider_half_open.xml"))
    entry = by_name(result, ".UserDataProvider")
    assert entry["permission"] is None
    assert entry["readPermission"] == "com.example.ACCESS_ACCOUNTS"
    assert entry["writePermission"] is None
    assert "(any app can write)" in text
    assert "(any app can read)" not in text


def test_provider_permission_covers_read_and_write(run, fixture_path):
    result, _ = run(fixture_path("provider_half_open.xml"))
    entry = by_name(result, ".Both")
    assert entry["readPermission"] == entry["writePermission"] == "com.example.BOTH"


def test_unprotected_provider(run, fixture_path):
    result, text = run(fixture_path("provider_half_open.xml"))
    entry = by_name(result, ".Open")
    assert entry["readPermission"] is None and entry["writePermission"] is None
    assert "NONE  (No permission required)" in text
