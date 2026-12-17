"""Issue #11: adb commands carry the intent filter's action, survive both shells, and say when they can't work."""
import pytest

import AndroidManifestExplorer as ame
from conftest import FIXTURES, SAMPLE, device_args

CHECKS = FIXTURES / "checks"


def arg_after(args, flag):
    return args[args.index(flag) + 1]


@pytest.fixture(scope="module")
def surface():
    result = ame.to_json(ame.analyze(CHECKS, include_sdk=True))
    return {e["name"].rsplit(".", 1)[-1]: e for e in result["attack_surface"]}


def all_commands(entry):
    if entry["type"] == "provider":
        return [c[key] for c in entry["commands"] for key, _ in ame.PROVIDER_COMMANDS]
    return entry["adb_commands"] + [dl["attack_command"] for dl in entry.get("deep_links", [])]


def test_every_command_parses_in_both_shells(surface):
    sample = ame.to_json(ame.analyze(SAMPLE, include_sdk=True))["attack_surface"]
    for entry in list(surface.values()) + sample:
        for command in all_commands(entry):
            assert device_args(command)


def test_actions_and_categories_from_the_intent_filter(surface):
    commands = [device_args(c) for c in surface["BootReceiver"]["adb_commands"]]
    assert [arg_after(c, "-a") for c in commands] == ["android.intent.action.BOOT_COMPLETED",
                                                      "com.example.checks.REFRESH"]
    launcher = device_args(surface["MainActivity"]["adb_command"])
    assert launcher[:2] == ["am", "start"]
    assert arg_after(launcher, "-a") == "android.intent.action.MAIN"
    assert arg_after(launcher, "-c") == "android.intent.category.LAUNCHER"


def test_class_names_with_dollar_signs(surface):
    args = device_args(surface["Outer$Inner"]["adb_command"])
    assert arg_after(args, "-n") == "com.example.checks/com.example.checks.Outer$Inner"


def test_protected_broadcasts(surface):
    boot = surface["BootReceiver"]
    assert any("only the system may send android.intent.action.BOOT_COMPLETED" in n for n in boot["command_notes"])
    assert len(boot["adb_commands"]) == 2           # REFRESH isn't protected: no extra command needed
    sms = surface["SmsReceiver"]
    # Every action is protected, so a last command without one is added.
    assert "-a" not in device_args(sms["adb_commands"][-1])
    assert any("sends no action" in n for n in sms["command_notes"])


def test_services_offer_start_foreground_service(surface):
    commands = [device_args(c)[:2] for c in surface["ReaderService"]["adb_commands"]]
    assert commands == [["am", "startservice"], ["am", "start-foreground-service"]]
    notes = " ".join(surface["ReaderService"]["command_notes"])
    assert "in the background (Android 8+)" in notes and "only allows binding" in notes
    assert "uid 2000" in notes                       # protected by a permission


def test_provider_payloads():
    entry = next(e for e in ame.analyze(SAMPLE)["attack_surface"] if e["name"].endswith(".AccountsProvider"))
    cmds = entry["commands"][0]
    uri = "content://com.manifestexploitable.app.accounts/"
    assert device_args(cmds["adb_command"]) == ["content", "query", "--uri", uri]
    assert arg_after(device_args(cmds["sqli_test"]), "--where") == "1=1"
    assert arg_after(device_args(cmds["sqli_error_test"]), "--where") == "'"
    assert arg_after(device_args(cmds["sqli_projection_test"]), "--projection") == "* FROM sqlite_master--"
    prefs = "data/data/com.manifestexploitable.app/shared_prefs/com.manifestexploitable.app_preferences.xml"
    assert arg_after(device_args(cmds["lfi_test"]), "--uri") == uri + "../" * 8 + prefs
    assert arg_after(device_args(cmds["lfi_encoded_test"]), "--uri") == uri + "..%2F" * 8 + prefs.replace("/", "%2F")


def test_crafted_names_cannot_inject_commands(tmp_path):
    """Names come from the APK, which an attacker may have written."""
    path = tmp_path / "AndroidManifest.xml"
    path.write_text('''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="p">
        <application>
            <receiver android:name=".R" android:exported="true">
                <intent-filter><action android:name="x;reboot"/><category android:name="$(id)"/></intent-filter>
            </receiver>
            <provider android:name=".P" android:exported="true" android:authorities="a`id`;b&quot;c"/>
        </application>
    </manifest>''', encoding="utf-8")
    result = ame.analyze(path)
    receiver = next(e for e in result["attack_surface"] if e["type"] == "receiver")
    args = device_args(receiver["adb_command"])
    assert arg_after(args, "-a") == "x;reboot" and arg_after(args, "-c") == "$(id)"
    provider = next(e for e in result["attack_surface"] if e["type"] == "provider")
    for authority in provider["commands"]:
        for key, _ in ame.PROVIDER_COMMANDS:
            assert arg_after(device_args(authority[key]), "--uri").startswith(f"content://{authority['authority']}/")
