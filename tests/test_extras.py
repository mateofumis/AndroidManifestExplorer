"""Issue #13: intent extras read in smali, Drozer commands and Kotlin PoC snippets."""
import shlex

import pytest

import AndroidManifestExplorer as ame
from conftest import FIXTURES, SAMPLE, device_args

EXTRAS = FIXTURES / "extras"


@pytest.fixture(scope="module")
def surface():
    result = ame.to_json(ame.analyze(EXTRAS))
    assert result["input"] == {"kind": "xml", "resources": False, "smali": True}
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


def test_inputs_without_smali_have_no_extras_key():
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
