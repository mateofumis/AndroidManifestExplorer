"""Issue #13: intent extras read in smali or DEX, Drozer commands and Kotlin PoC snippets.

fixtures/extras.apk is fixtures/extras/ built with aapt2 and smali 2.5.2 (the source of its classes*.dex):
    aapt2 link -I android.jar --manifest tests/fixtures/extras/AndroidManifest.xml -o extras.apk
    smali assemble tests/fixtures/extras/smali -o classes.dex
    smali assemble tests/fixtures/extras/smali_classes2 -o classes2.dex
    zip -X extras.apk classes.dex classes2.dex
Rebuild it whenever the folder changes.
"""
import random
import shlex
import struct
import zipfile

import pytest

import AndroidManifestExplorer as ame
from conftest import FIXTURES, SAMPLE, device_args

EXTRAS = FIXTURES / "extras"
EXTRAS_APK = FIXTURES / "extras.apk"


@pytest.fixture(scope="module")
def surface():
    result = ame.to_json(ame.analyze(EXTRAS))
    assert result["input"] == {"kind": "xml", "resources": False, "smali": True, "dex": False}
    return {e["name"].rsplit(".", 1)[-1]: e for e in result["attack_surface"]}


def extras(entry):
    return [(x["name"], x["type"]) for x in entry.get("extras", [])]


def test_extras_from_smali(surface):
    # The outer class first, then its inner classes; a key built at runtime isn't reported.
    assert extras(surface["TransferActivity"]) == [
        ("account", "String"), ("amount", "int"), ("confirm", "boolean"), ("café", "String"),
        ("receipt", "Parcelable"),
    ]
    assert surface["TransferActivity"]["extras"][0]["source"] == "smali/com/example/extras/TransferActivity.smali:20"
    # Bundle getters count only after Intent.getExtras(); saved instance state doesn't.
    assert extras(surface["CommandReceiver"]) == [("cmd", "String"), ("ttl", "long"), ("ids", "ArrayList<String>")]
    assert extras(surface["StateActivity"]) == []
    # invoke-virtual/range, in a second smali folder
    assert extras(surface["SyncService"]) == [("token", "String")]
    assert surface["SyncService"]["extras"][0]["source"].startswith("smali_classes2/")
    # An alias runs its target's code.
    assert extras(surface["QuickTransfer"]) == extras(surface["TransferActivity"])
    assert surface["NoSmaliActivity"]["extras"] == []


BRANCH_EXTRAS = [("mode", "int"), ("level", "int"), ("new_id", "String"), ("old_id", "String"),
                 ("fallback", "String"), ("key \U0001f511", "String")]


def test_keys_follow_branches(surface):
    # Keys set before a switch, by either side of an if, and before an exception. The string that
    # another case puts in the same register isn't a key.
    assert extras(surface["BranchActivity"]) == BRANCH_EXTRAS


def test_smali_methods_without_code_or_with_odd_labels():
    getter = ('const-string v1, "k"\ninvoke-virtual {v0, v1}, '
              'Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;\n')
    text = ('.method abstract a()V\n.annotation runtime LExtra;\nreturnValue = "x"\n.end annotation\n.end method\n'
            '.method b()V\n.annotation runtime LExtra;\nreturnValue = "x"\n.end annotation\n'
            f'if-eqz v0, :missing\n{getter}packed-switch v0, :nowhere\n.catch broken\n.end method\n')
    assert [(key, value_type) for key, value_type, _ in ame.extras_in_smali(text)] == [("k", "String")]


def without_input(result):
    """The JSON result without what depends on where the code was read."""
    data = ame.to_json(result)
    data.pop("input")
    for entry in data["attack_surface"]:
        for extra in entry.get("extras", []):
            extra.pop("source")
    return data


def test_dex_gives_the_same_result_as_smali():
    result = ame.analyze(EXTRAS_APK)
    assert result["input"] == {"kind": "apk", "resources": True, "smali": False, "dex": True}
    assert result["_notes"] == []
    assert without_input(result) == without_input(ame.analyze(EXTRAS))
    sources = {x["name"]: x["source"] for e in result["attack_surface"] for x in e.get("extras", [])}
    assert sources["account"] == "classes.dex:com.example.extras.TransferActivity.onCreate"
    assert sources["receipt"] == "classes.dex:com.example.extras.TransferActivity$onCreate$1.run"
    assert sources["token"] == "classes2.dex:com.example.extras.SyncService.onStartCommand"


def test_dex_next_to_the_manifest(tmp_path):
    zipfile.ZipFile(EXTRAS_APK).extractall(tmp_path)
    result = ame.analyze(tmp_path)          # an unzipped APK
    assert result["input"] == {"kind": "binary-xml", "resources": True, "smali": False, "dex": True}
    assert without_input(result) == without_input(ame.analyze(EXTRAS))
    (tmp_path / "AndroidManifest.xml").write_bytes((EXTRAS / "AndroidManifest.xml").read_bytes())
    result = ame.analyze(tmp_path)          # apktool d -s
    assert result["input"]["dex"] and without_input(result) == without_input(ame.analyze(EXTRAS))


def test_dex_in_a_bundle(tmp_path):
    path = tmp_path / "app.apks"
    with zipfile.ZipFile(path, "w") as z:
        z.write(EXTRAS_APK, "splits/base-master.apk")
    assert without_input(ame.analyze(path)) == without_input(ame.analyze(EXTRAS))


def dex_apk(tmp_path, **files):
    """extras.apk with these DEX files instead of its own."""
    path = tmp_path / "app.apk"
    with zipfile.ZipFile(EXTRAS_APK) as old, zipfile.ZipFile(path, "w") as new:
        new.writestr("AndroidManifest.xml", old.read("AndroidManifest.xml"))
        for name, data in files.items():
            new.writestr(f"{name}.dex", data)
    return path


@pytest.fixture(scope="module")
def dexes():
    with zipfile.ZipFile(EXTRAS_APK) as z:
        return z.read("classes.dex"), z.read("classes2.dex")


def names(result):
    return {e["name"].rsplit(".", 1)[-1]: extras(e) for e in result["attack_surface"]}


def test_unreadable_dex_is_noted(tmp_path, dexes):
    result = ame.analyze(dex_apk(tmp_path, classes=b"encrypted", classes2=dexes[1]))
    assert result["_notes"] == ["classes.dex couldn't be read: intent extras may be missing."]
    assert names(result)["SyncService"] == [("token", "String")] and names(result)["TransferActivity"] == []
    # None could be read: that isn't the same as components that read no extras.
    container = b"dex\n041\0" + dexes[0][8:]
    result = ame.analyze(dex_apk(tmp_path, classes=container))
    assert result["input"]["dex"] is False and len(result["_notes"]) == 1
    assert all("extras" not in e for e in result["attack_surface"])


def test_first_definition_of_a_class_wins(tmp_path, dexes):
    decoy = dexes[0].replace(b"\x07account\0", b"\x07accounx\0")
    assert decoy != dexes[0]
    path = dex_apk(tmp_path, classes=dexes[0], classes1=decoy, classes3=decoy, classes2=dexes[1])
    assert names(ame.analyze(path)) == names(ame.analyze(EXTRAS_APK))


def test_mutated_dex_never_crashes(dexes):
    """Random damage gives fewer or other extras, never a crash or an endless loop."""
    rng = random.Random(2024)
    classes = [f"com.example.extras.{name}" for name in names(ame.analyze(EXTRAS_APK))]
    for i in range(600):
        data = bytearray(dexes[i % 2])
        for _ in range(rng.randint(1, 10)):
            at = rng.randrange(len(data))
            if rng.random() < 0.8:
                data[at] = rng.randrange(256)
            else:
                del data[at:at + rng.randint(1, 48)]
        index = ame.DexIndex(["classes.dex"], lambda _: bytes(data))
        index.load(classes)
        assert all(isinstance(index.extras(c), list) for c in classes)


def test_code_read_over_and_over_is_refused(dexes):
    """A code_item that claims a size no honest file has is refused before it's read."""
    dex = ame.DexFile(dexes[0])
    [transfer, _] = dex.class_types("com.example.extras.TransferActivity")
    _, code = next(dex._methods(dex.classes[transfer]))
    data = bytearray(dexes[0])
    struct.pack_into("<I", data, code + 12, len(data) + 1)
    with pytest.raises(ValueError, match="bad code size"):
        ame.DexFile(bytes(data)).extras(transfer)


def test_inputs_without_code_have_no_extras_key():
    for entry in ame.analyze(SAMPLE)["attack_surface"]:
        assert "extras" not in entry


def test_commands_send_the_extras(surface):
    args = device_args(surface["TransferActivity"]["adb_command"])
    assert args[args.index("-a") + 1] == "com.example.extras.TRANSFER"
    sent = [args[i:i + 3] for i, a in enumerate(args) if a.startswith("--e")]
    assert sent == [["--es", "account", "test"], ["--ei", "amount", "1"], ["--ez", "confirm", "true"],
                    ["--es", "café", "test"]]
    assert any("receipt (Parcelable)" in n for n in surface["TransferActivity"]["command_notes"])
    args = device_args(surface["CommandReceiver"]["adb_command"])
    assert args[args.index("--esal") + 1:args.index("--esal") + 3] == ["ids", "test,test2"]


def test_smali_lookup_stays_inside_the_smali_folders(tmp_path):
    folder = tmp_path / "app"
    (folder / "smali").mkdir(parents=True)
    (folder / "secret.smali").write_text(".method x()V\n.end method\n")
    index = ame.SmaliIndex(folder)
    for name in ("..secret", ".secret", "a..b", "a/../../secret", "a\\b"):
        assert index._files(name) == []
    outside = tmp_path / "outside"       # outside the scanned folder
    outside.mkdir()
    (outside / "Leak.smali").write_text(
        '.method f()V\nconst-string v1, "k"\n'
        'invoke-virtual {v0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;\n'
        '.end method\n')
    (folder / "smali" / "Leak.smali").symlink_to(outside / "Leak.smali")
    assert ame.SmaliIndex(folder).extras("Leak") == []


def drozer_args(command):
    """Split a Drozer console command as Drozer does."""
    return shlex.split(command, comments=True)


def test_drozer_commands(surface):
    args = drozer_args(surface["TransferActivity"]["drozer_commands"][0])
    assert args[:4] == ["run", "app.activity.start", "--component", "com.example.extras"]
    assert args[4] == "com.example.extras.TransferActivity"
    assert args[args.index("--action") + 1] == "com.example.extras.TRANSFER"
    sent = [args[i + 1:i + 4] for i, a in enumerate(args) if a == "--extra"]
    # Drozer has no type for an ArrayList or a Parcelable: those are left out.
    assert sent == [["string", "account", "test"], ["integer", "amount", "1"], ["boolean", "confirm", "true"],
                    ["string", "café", "test"]]
    assert drozer_args(surface["SyncService"]["drozer_commands"][0])[1] == "app.service.start"
    assert drozer_args(surface["CommandReceiver"]["drozer_commands"][0])[1] == "app.broadcast.send"


def test_drozer_provider_and_deep_link_commands():
    result = ame.analyze(SAMPLE)
    provider = next(e for e in result["attack_surface"] if e["name"].endswith(".AccountsProvider"))
    commands = [drozer_args(c) for c in provider["commands"][0]["drozer"]]
    uri = "content://com.manifestexploitable.app.accounts/"
    assert commands[0] == ["run", "app.provider.query", uri]
    assert commands[1] == ["run", "app.provider.query", uri, "--selection", "'"]
    assert commands[2][-2:] == ["--projection", "* FROM sqlite_master--"]
    assert [c[1] for c in commands[3:]] == ["app.provider.read", "scanner.provider.injection",
                                             "scanner.provider.traversal"]
    link = next(e for e in result["attack_surface"] if e["name"].endswith(".DeepLinkActivity"))["deep_links"][0]
    args = drozer_args(link["drozer_command"])
    assert args[args.index("--data-uri") + 1] == link["test_uri"]
    # Drozer can't limit an implicit intent to one package: the command names the component.
    assert args[args.index("--component") + 1:] == ["com.manifestexploitable.app",
                                                    "com.manifestexploitable.app.DeepLinkActivity"]
    # A provider behind a permission: the commands fail without it, and Drozer's scanners can't tell.
    guarded = next(e for e in result["attack_surface"] if e["name"].endswith(".UserDataProvider"))
    [note] = guarded["command_notes"]
    assert note.startswith("Needs com.manifestexploitable.app.ACCESS_ACCOUNTS") and "'Not Vulnerable'" in note
    assert provider["command_notes"] == []          # AccountsProvider has no permission


def test_drozer_quotes_what_its_console_would_split_or_drop(tmp_path):
    path = tmp_path / "AndroidManifest.xml"
    path.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="p">'
                    '<application><receiver android:name=".R" android:exported="true"><intent-filter>'
                    '<action android:name="a#b c"/></intent-filter></receiver></application></manifest>')
    entry = ame.analyze(path)["attack_surface"][0]
    args = drozer_args(entry["drozer_commands"][0])
    assert args[args.index("--action") + 1] == "a#b c"


def test_kotlin_poc(surface):
    poc = surface["TransferActivity"]["poc_kotlin"]
    assert 'setClassName("com.example.extras", "com.example.extras.TransferActivity")' in poc
    assert 'action = "com.example.extras.TRANSFER"' in poc
    assert 'putExtra("amount", 1)' in poc and 'putExtra("confirm", true)' in poc
    assert '// putExtra("receipt", ...)  // a Parcelable' in poc
    assert poc.rstrip().endswith("startActivity(intent)")
    assert '<queries><package android:name="com.example.extras" /></queries>' in poc
    # A custom permission the app doesn't declare: the PoC declares it first.
    service = surface["SyncService"]["poc_kotlin"]
    assert '<permission android:name="com.example.extras.SYNC" android:protectionLevel="normal" />' in service
    assert '<uses-permission android:name="com.example.extras.SYNC" />' in service
    assert "startService(intent)" in service


def test_kotlin_poc_escapes_and_permissions():
    assert ame._kt('a"b$c\\d\n') == '"a\\"b\\$c\\\\d\\n"'
    # Names also go in // comments, where a line break would let a crafted name inject code.
    poc = ame._poc_component("activity", "p", "p.A\nRuntime.getRuntime().exec(\"id\")", [(None, ())], [],
                             ame._poc_manifest_lines("p\r\nx", ["q\u2028y"], None))
    assert all(line.startswith(("//", "val ", "    ", "}", "startActivity")) for line in poc.splitlines())
    result = ame.analyze(SAMPLE)
    by_name = {e["name"].rsplit(".", 1)[-1]: e for e in result["attack_surface"]}
    assert "only the system can hold it" in by_name["SyncJobService"]["poc_kotlin"]
    receiver = by_name["SmsInterceptReceiver"]["poc_kotlin"]
    assert "protected broadcast" in receiver and "action =" not in receiver
    provider = by_name["AccountsProvider"]["poc_kotlin"]
    assert 'Uri.parse("content://com.manifestexploitable.app.accounts/")' in provider
    assert "contentResolver.query(uri" in provider


def test_terminal_shows_drozer_and_poc_only_when_asked(run):
    _, text = run(EXTRAS)
    assert "Extras      : account (String)" in text
    assert "dz> " not in text and "PoC (Kotlin)" not in text
    import io
    from rich.console import Console
    buf = io.StringIO()
    ame.render(ame.analyze(EXTRAS), Console(file=buf, width=250, color_system=None), show={"drozer", "poc"})
    assert "dz> run app.activity.start" in buf.getvalue() and "PoC (Kotlin):" in buf.getvalue()


def test_markdown_has_drozer_and_poc():
    text = ame.to_markdown(ame.analyze(EXTRAS))
    assert "- **Extras:** `account` (String)" in text
    assert "Drozer:" in text and "<summary>Kotlin PoC</summary>" in text
