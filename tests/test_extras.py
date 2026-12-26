"""Issue #13: intent extras read in smali or DEX, Drozer commands and Kotlin PoC snippets.

fixtures/extras.apk is fixtures/extras/ built with aapt2 and smali 2.5.2 (the source of its classes*.dex):
    aapt2 link -I android.jar --manifest tests/fixtures/extras/AndroidManifest.xml -o extras.apk
    smali assemble tests/fixtures/extras/smali -o classes.dex
    smali assemble tests/fixtures/extras/smali_classes2 -o classes2.dex
    zip -X extras.apk classes.dex classes2.dex
Rebuild it whenever the folder changes.
"""
import io
import random
import shlex
import struct
import zipfile

import pytest
from rich.console import Console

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


def uleb(value):
    out = b""
    while value > 0x7f:
        out, value = out + bytes([value & 0x7f | 0x80]), value >> 7
    return out + bytes([value])


GETTER = b"getStringExtra"
CONST, INVOKE = 0x1a, 0x6e          # const-string v0, invoke-virtual {v1, v0}


def read_key(key):
    """Code that reads an extra: the string with this index, through method 0."""
    return [CONST, key, INVOKE | 0x2000, 0, 0x0001]


def make_dex(code, classes=(b"La;",), keys=(b"key",), handlers=(), methods=1, names=(GETTER,), calls=None):
    """A minimal DEX file whose classes all share one class_data_item: methods times the same code.

    code is given the index of the first key. handlers cover all of it. names are the Intent methods.
    """
    intent = b"Landroid/content/Intent;"
    strings = sorted({*classes, intent, *names, *keys})
    index = {text: i for i, text in enumerate(strings)}
    types = sorted(index[t] for t in (*classes, intent))
    called = [(types.index(index[intent]), 0, index[name]) for name in (calls or names)]
    code = [*code(index[keys[0]]), 0x0e]
    strings_at = 112
    types_at = strings_at + 4 * len(strings)
    methods_at = types_at + 4 * len(types)
    classes_at = methods_at + 8 * len(called)
    data_at = classes_at + 32 * len(classes)
    item = struct.pack("<4H2I", 2, 0, 2, 1 if handlers else 0, 0, len(code)) + struct.pack(f"<{len(code)}H", *code)
    if handlers:
        count = signed_leb(len(handlers))
        item += b"\0\0" * (len(code) % 2) + struct.pack("<IHH", 0, len(code) - 1, 0) + count
        item += b"".join(uleb(0) + uleb(at) for at in handlers)
    data = item + uleb(0) * 2 + uleb(methods) + uleb(0) + (uleb(0) * 2 + uleb(data_at)) * methods
    offsets, texts = [], b""
    for text in strings:
        offsets.append(data_at + len(data) + len(texts))
        texts += uleb(len(text)) + text + b"\0"
    header = bytearray(112)
    header[:8] = b"dex\n035\0"
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<12I", header, 56, len(strings), strings_at, len(types), types_at, 0, 0, 0, 0,
                     len(called), methods_at, len(classes), classes_at)
    return b"".join([header, struct.pack(f"<{len(offsets)}I", *offsets), struct.pack(f"<{len(types)}I", *types),
                     *(struct.pack("<HHI", *method) for method in called),
                     *(struct.pack("<8I", types.index(index[c]), 0, 0, 0, 0, 0, data_at + len(item), 0)
                       for c in classes), data, texts])


def signed_leb(value):
    out = b""
    while value > 0x3f:
        out, value = out + bytes([value & 0x7f | 0x80]), value >> 7
    return out + bytes([value])


def scan(*files, work=ame._MAX_WORK, class_names=("a",)):
    """(DexIndex after reading the files, work it took)."""
    data = {f"classes{i or ''}.dex": file for i, file in zip((0, *range(2, len(files) + 1)), files)}
    index = ame.DexIndex(data, data.get)
    index._budget = ame._Budget(work)
    index.load(class_names)
    return index, work - index._budget.left


def test_made_dex_is_read():
    index, _ = scan(make_dex(read_key, handlers=[5]))
    assert [(x["name"], x["type"]) for x in index.extras("a")] == [("key", "String")]
    assert index.notes() == []


CRAFTED = {
    # Each doubles with n, and so would the work of the other half: n * n steps if they weren't charged.
    "exception handlers": lambda n: make_dex(lambda key: [0] * n + read_key(key), handlers=[n] * n),
    "shared class data": lambda n: make_dex(read_key, [b"La;"] + [b"La$%05d;" % i for i in range(n)], methods=n),
    "switch targets": lambda n: make_dex(lambda key: [
        *[unit for i in range(n) for unit in (0x2b, 3 * (n - i) + 6, 0)], *read_key(key), 0x0e,
        0x0100, n, 0, 0, *[3, 0] * n]),
}


@pytest.mark.parametrize("name", CRAFTED)
def test_crafted_dex_runs_out_of_work(name):
    """Small files whose code takes ages to follow stop the search for extras, not the scan."""
    index, _ = scan(CRAFTED[name](400), work=20_000)
    assert index.notes() == [ame._OUT_OF_WORK_NOTE]
    assert isinstance(index.extras("a"), list)


def test_crafted_method_names_are_not_decoded(monkeypatch):
    decoded = []
    monkeypatch.setattr(ame, "_from_mutf8", lambda raw: decoded.append(len(raw)) or raw.decode())
    index, _ = scan(make_dex(read_key, names=(GETTER, b"z" * 100_000), calls=[GETTER] + [b"z" * 100_000] * 500))
    assert len(index.extras("a")) == 1 and sum(decoded) < 1000


def test_budget_is_shared_by_the_files_of_an_app():
    files = [make_dex(lambda key: [0] * 500 + read_key(key), classes=(b"L%c;" % c,)) for c in b"abcdefghij"]
    _, work = scan(files[0])
    index, _ = scan(*files, work=5 * work, class_names="abcdefghij")
    assert index.extras("a") and not index.extras("j") and index.notes() == [ame._OUT_OF_WORK_NOTE]


def test_damage_does_not_use_up_the_budget(dexes):
    """A bad size in one class can't hide the extras of the others."""
    bad = bytearray(make_dex(read_key))
    size_at = bad.index(struct.pack("<I", 6) + struct.pack("<H", CONST))
    struct.pack_into("<I", bad, size_at, 0xffffffff)
    index, work = scan(bytes(bad), make_dex(read_key, classes=(b"Lb;",)), class_names=("a", "b"))
    assert index.extras("a") == [] and len(index.extras("b")) == 1 and work < 1000
    assert index.notes() == ["classes.dex has damaged code: intent extras may be missing."]


def test_jump_out_of_the_method_is_damage():
    index, _ = scan(make_dex(lambda key: [*read_key(key), 0x8028]))      # goto -128
    assert index.extras("a") == [] and "damaged code" in index.notes()[0]


def test_keys_per_register_are_limited():
    """Code that jumps to one getter with thousands of different keys doesn't give them all."""
    def code(key, n=100):
        # if-eqz v1 (to the next block), const-string v0, goto/16 the getter
        blocks = [unit for i in range(n) for unit in (0x0138, 6, CONST, key + i, 0x29, 6 * (n - i) - 4)]
        return [*blocks, INVOKE | 0x2000, 0, 0x0001]
    index, _ = scan(make_dex(code, keys=[b"key%03d" % i for i in range(100)]))
    assert 2 <= len(index.extras("a")) <= ame._MAX_KEYS and index.notes() == []


def test_large_honest_dex_is_read_in_full():
    """An app far larger than usual keeps every extra, with most of the budget to spare."""
    keys = [b"key%04d" % i for i in range(300)]
    names = ["com.example.C%03d" % i for i in range(100)]
    files = [make_dex(lambda key: [unit for i in range(300) for unit in [*read_key(key + i), 0x0138, 2]],
                      classes=[b"L%s;" % n.replace(".", "/").encode() for n in names], keys=keys, handlers=[0, 5])] * 4
    index, work = scan(*files, class_names=names)
    assert all(len(index.extras(name)) == 300 for name in names)
    assert index.notes() == [] and work < ame._MAX_WORK / 10


def test_dex_file_names_and_limits(monkeypatch):
    made = make_dex(read_key)
    files = {name: made for name in ("classes2.dex", "classes.dex", "classes10.dex", "classes3.dex", "classes4.dex",
                                     "classes1.dex", "classes02.dex", "classes" + "1" * 5000 + ".dex",
                                     "classes\u0663.dex", "lib/classes5.dex")}
    index = ame.DexIndex(files, files.get)
    assert index.files == ["classes.dex", "classes2.dex", "classes3.dex", "classes4.dex", "classes10.dex"]
    monkeypatch.setattr(ame, "_MAX_DEX_TOTAL", len(made))
    index.load(["a"])
    assert index and len(index.extras("a")) == 1
    assert index.notes() == ["classes2.dex, classes3.dex, classes4.dex and 1 more wasn't read (too much code): "
                             "intent extras may be missing."]


def test_dex_file_without_permission():
    def denied(name):
        raise PermissionError(13, "Permission denied")
    index = ame.DexIndex(["classes.dex"], denied)
    index.load(["a"])
    assert not index and "couldn't be read" in index.notes()[0]


def test_crafted_smali_runs_out_of_work(tmp_path):
    n = 300
    text = (".class public La;\n.method public a()V\n:s\n" + "nop\n" * n + ":e\n"
            + "".join(f".catchall {{:s .. :e}} :h{i}\n:h{i}\nnop\n" for i in range(n))
            + "invoke-virtual {v0}, Landroid/content/Intent;->getExtras()Landroid/os/Bundle;\n.end method\n")
    (tmp_path / "smali").mkdir()
    (tmp_path / "smali" / "a.smali").write_text(text)
    index = ame.SmaliIndex(tmp_path)
    index._budget = ame._Budget(20_000)
    assert index.extras("a") == [] and index.notes() == [ame._OUT_OF_WORK_NOTE]


def test_control_characters_are_escaped_in_the_terminal(tmp_path):
    key = "k\x1b[2J\x9b1m\nx"
    (tmp_path / "AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="b"><application>'
        '<activity android:name="a" android:exported="true"/></application></manifest>')
    (tmp_path / "classes.dex").write_bytes(make_dex(read_key, classes=(b"Lb/a;",), keys=(key.encode(),)))
    result = ame.analyze(tmp_path)
    out = io.StringIO()
    ame.render(result, Console(file=out, width=300), show=("drozer", "poc"))
    shown = out.getvalue()
    assert "\x1b" not in shown and "\x9b" not in shown
    assert r"k\x1b[2J\x9b1m\x0ax" in shown and r"k\u001b[2J\u009b1m\nx" in shown
    [entry] = result["attack_surface"]
    assert entry["extras"][0]["name"] == key         # the data keeps the key as it is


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
