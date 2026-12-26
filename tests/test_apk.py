"""Issue #12: APKs, split-APK bundles, binary manifests and apktool folders.

fixtures/checks.apk is fixtures/checks/ built with apktool 3.0.1:
    cp -r tests/fixtures/checks /tmp/checks && apktool b /tmp/checks -o tests/fixtures/checks.apk
Rebuild it whenever the folder changes.
"""
import io
import json
import struct
import zipfile

import pytest

import AndroidManifestExplorer as ame
from conftest import FIXTURES

APK = FIXTURES / "checks.apk"
FOLDER = FIXTURES / "checks"


def comparable(result):
    """The JSON result without what depends on the kind of input."""
    data = ame.to_json(result)
    data.pop("input")
    data["sdk"].pop("source")
    for finding in data["findings"]:
        finding.pop("file", None)
    return data


@pytest.fixture(scope="module")
def from_folder():
    return comparable(ame.analyze(FOLDER, include_sdk=True))


def test_apk_matches_its_apktool_folder(from_folder):
    result = ame.analyze(APK, include_sdk=True)
    assert result["input"] == {"kind": "apk", "resources": True, "smali": False, "dex": False}
    # The binary manifest keeps <uses-sdk>, which apktool moves to apktool.yml.
    assert result["sdk"] == {"minSdkVersion": 23, "targetSdkVersion": 27, "source": "uses-sdk"}
    assert comparable(result) == from_folder


def test_folder_input(from_folder):
    result = ame.analyze(FOLDER, include_sdk=True)
    assert result["input"] == {"kind": "apktool", "resources": True, "smali": False, "dex": False}
    assert result["sdk"]["source"] == "apktool.yml"


def bundle(tmp_path, name, files):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as z:
        for entry, data in files.items():
            z.writestr(entry, data)
    return path


def test_apks_bundle_reads_base_apk(tmp_path, from_folder):
    apk = APK.read_bytes()
    path = bundle(tmp_path, "app.apks", {"toc.pb": b"", "splits/base-master.apk": apk,
                                         "splits/base-en.apk": b"not this one"})
    result = ame.analyze(path, include_sdk=True)
    assert result["input"]["kind"] == "apks"
    assert result["_source"].endswith("app.apks!/splits/base-master.apk")
    assert comparable(result) == from_folder


def test_xapk_uses_its_manifest_json(tmp_path, from_folder):
    meta = {"package_name": "com.example.checks",
            "split_apks": [{"file": "config.en.apk", "id": "config.en"}, {"file": "com.example.checks.apk", "id": "base"}]}
    path = bundle(tmp_path, "app.xapk", {"manifest.json": json.dumps(meta), "config.en.apk": b"x",
                                         "com.example.checks.apk": APK.read_bytes()})
    result = ame.analyze(path, include_sdk=True)
    assert result["input"]["kind"] == "xapk"
    assert comparable(result) == from_folder


def test_binary_manifest_file_without_resources(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_bytes(zipfile.ZipFile(APK).read("AndroidManifest.xml"))
    result = ame.to_json(ame.analyze(manifest))
    assert result["input"] == {"kind": "binary-xml", "resources": False, "smali": False, "dex": False}
    assert result["package"] == "com.example.checks"
    # Without resources.arsc references stay as IDs, and the security config can't be read.
    assert result["app_flags"]["networkSecurityConfig"].startswith("@0x7f")
    assert "network-security-config" in {f["rule_id"] for f in result["findings"]}


def test_unzipped_apk_reads_resources(tmp_path, from_folder):
    zipfile.ZipFile(APK).extractall(tmp_path)
    result = ame.analyze(tmp_path / "AndroidManifest.xml", include_sdk=True)
    assert result["input"] == {"kind": "binary-xml", "resources": True, "smali": False, "dex": False}
    assert comparable(result) == from_folder


def test_unzipped_apk_reads_files_inside_its_folder_only(tmp_path):
    (tmp_path / "inside.xml").write_bytes(b"<x/>")
    read = ame._folder_file_reader(tmp_path / "apk")
    (tmp_path / "apk").mkdir()
    assert read("../inside.xml") is None
    assert read("/etc/hostname") is None


# --- Tampered APKs: what malware does to break analysis tools ----------------------------

def rezip(entries, tamper=None):
    """A stored (uncompressed) zip of entries; tamper(name, local_header_offset, data) can patch it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    data = bytearray(buf.getvalue())
    if tamper:
        tamper(data)
    return bytes(data)


def apk_entries():
    z = zipfile.ZipFile(APK)
    return {name: z.read(name) for name in z.namelist()}


def write(tmp_path, data, name="tampered.apk"):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_unknown_compression_method_is_read_as_stored(tmp_path, from_folder):
    """Android treats any method but deflate as stored; Python's zipfile refuses to read it."""
    def tamper(data):
        for signature, offset in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
            start = 0
            while (start := data.find(signature, start)) != -1:
                name_at = start + (30 if signature == b"PK\x03\x04" else 46)
                if data[name_at:name_at + 19] == b"AndroidManifest.xml":
                    data[start + offset:start + offset + 2] = struct.pack("<H", 0x1337)
                start += 4
    path = write(tmp_path, rezip(apk_entries(), tamper))
    with pytest.raises(NotImplementedError):
        zipfile.ZipFile(path).read("AndroidManifest.xml")
    assert comparable(ame.analyze(path, include_sdk=True)) == from_folder


def test_attribute_names_removed_from_string_pool(tmp_path, from_folder):
    """Android finds android: attributes by resource ID; obfuscators blank or change their names."""
    entries = apk_entries()
    manifest = entries["AndroidManifest.xml"]
    for name in ("exported", "permission", "name"):
        # The whole string in the UTF-16 pool: its length, its characters, its terminator.
        old = struct.pack("<H", len(name)) + name.encode("utf-16-le") + b"\0\0"
        assert manifest.count(old) == 1
        manifest = manifest.replace(old, old[:2] + b"\0\0" * len(name) + b"\0\0")
    entries["AndroidManifest.xml"] = manifest
    result = ame.analyze(write(tmp_path, rezip(entries)), include_sdk=True)
    assert comparable(result) == from_folder


def chunks(data):
    pos = 8
    while pos + 8 <= len(data):
        ctype, _, size = struct.unpack_from("<HHI", data, pos)
        yield pos, ctype, size
        pos += size


def test_junk_inside_element_chunks(tmp_path, from_folder):
    """Extra bytes after an element's attributes, inside the size its header declares."""
    manifest = bytearray(apk_entries()["AndroidManifest.xml"])
    starts = [(pos, size) for pos, ctype, size in chunks(manifest) if ctype == 0x0102]
    for pos, size in reversed(starts):
        manifest[pos + size:pos + size] = b"\xde\xad\xbe\xef" * 2
        struct.pack_into("<I", manifest, pos + 4, size + 8)
    entries = apk_entries()
    entries["AndroidManifest.xml"] = bytes(manifest)
    assert comparable(ame.analyze(write(tmp_path, rezip(entries)), include_sdk=True)) == from_folder


def test_junk_between_chunks_and_bad_file_header(tmp_path):
    original = apk_entries()["AndroidManifest.xml"]
    manifest = bytearray(original)
    first_element = next(pos for pos, ctype, _ in chunks(manifest) if ctype == 0x0102)
    manifest[first_element:first_element] = b"\x00" * 6
    manifest[0:2] = b"\x00\x00"           # the file header's type, which Android doesn't check
    (tmp_path / "original.xml").write_bytes(original)
    (tmp_path / "tampered.xml").write_bytes(bytes(manifest))
    expected = ame.to_json(ame.analyze(tmp_path / "original.xml", include_sdk=True))
    assert ame.to_json(ame.analyze(tmp_path / "tampered.xml", include_sdk=True)) == expected


# --- Errors ------------------------------------------------------------------------------

def test_app_bundle_is_explained(tmp_path):
    path = bundle(tmp_path, "app.aab", {"base/manifest/AndroidManifest.xml": b"\x0a\x00"})
    with pytest.raises(ame.ManifestError, match="Android App Bundle"):
        ame.analyze(path)


def test_zip_without_manifest(tmp_path):
    path = bundle(tmp_path, "notes.zip", {"readme.txt": b"hello"})
    with pytest.raises(ame.ManifestError, match="No AndroidManifest.xml or base APK"):
        ame.analyze(path)


def test_folder_without_manifest(tmp_path):
    with pytest.raises(ame.ManifestError, match="No AndroidManifest.xml in the folder"):
        ame.analyze(tmp_path)


def test_garbage_binary_file(tmp_path):
    path = tmp_path / "AndroidManifest.xml"
    path.write_bytes(bytes(range(256)) * 4)
    with pytest.raises(ame.ManifestError, match="Not a valid XML file"):
        ame.analyze(path)


def test_truncated_binary_manifest(tmp_path):
    manifest = apk_entries()["AndroidManifest.xml"]
    # manifest, uses-sdk, three uses-permission, then application: cut inside <application>.
    application = [pos for pos, ctype, _ in chunks(manifest) if ctype == 0x0102][5]
    path = tmp_path / "AndroidManifest.xml"
    path.write_bytes(manifest[:application + 20])
    result = ame.analyze(path)      # decodes what's there
    assert result["package"] == "com.example.checks"
    assert len(result["dangerous_permissions"] + result["special_permissions"]) == 3

    path.write_bytes(manifest[:len(manifest) // 2])     # the string pool alone
    with pytest.raises(ame.ManifestError, match="no elements found"):
        ame.analyze(path)


def test_mutated_manifests_never_crash():
    """Random damage to the binary manifest gives a result or a ManifestError, never a crash."""
    import random
    rng = random.Random(2024)
    manifest = apk_entries()["AndroidManifest.xml"]
    for _ in range(300):
        data = bytearray(manifest)
        for _ in range(rng.randint(1, 10)):
            at = rng.randrange(len(data))
            if rng.random() < 0.7:
                data[at] = rng.randrange(256)
            else:
                del data[at:at + rng.randint(1, 48)]
        try:
            ame._parse_bytes(bytes(data), "fuzz", binary=True)
        except ame.ManifestError:
            pass
