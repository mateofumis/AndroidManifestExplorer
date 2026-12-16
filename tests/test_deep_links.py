"""Issue #6: deep link URIs and commands."""
import shlex

import pytest

import AndroidManifestExplorer as ame


def links(result, suffix):
    entry = next(e for e in result["attack_surface"] if e["name"].endswith(suffix))
    return entry["deep_links"]


def device_args(command):
    """Parse a command as the host shell and then the device shell would."""
    host = shlex.split(command)
    assert host[:2] == ["adb", "shell"] and len(host) == 3
    return shlex.split(host[2])


def arg_after(args, flag):
    return args[args.index(flag) + 1]


def test_wildcard_host_port_suffix_and_pattern(run, fixture_path):
    result, _ = run(fixture_path("deep_links.xml"))
    uris = {dl["uri"]: dl["test_uri"] for dl in links(result, ".Wild")}
    assert uris == {
        "https://*.example.com:8443/*.pdf": "https://test.example.com:8443/test.pdf",
        # The declared pattern is shown as written in the XML (escape doubled, as apktool prints it).
        "https://*.example.com:8443/files/.*\\\\.json": "https://test.example.com:8443/files/test.json",
    }


def test_missing_default_category_uses_explicit_component(run, fixture_path):
    result, text = run(fixture_path("deep_links.xml"))
    for dl in links(result, ".Wild"):
        assert dl["has_default_category"] is False
        args = device_args(dl["attack_command"])
        assert arg_after(args, "-n") == "com.example.app/com.example.app.Wild"
        assert arg_after(args, "-d") == dl["test_uri"]
    assert "no DEFAULT category" in text


def test_commands_survive_both_shells(run, fixture_path):
    result, _ = run(fixture_path("deep_links.xml"))
    tested = {}
    for dl in links(result, ".Links"):
        args = device_args(dl["attack_command"])
        assert args[:3] == ["am", "start", "-W"]
        assert args[-1] == "com.example.app"
        if "test_uri" in dl:
            assert arg_after(args, "-d") == dl["test_uri"]
            tested[dl["uri"]] = dl["test_uri"]
        if "mime_type" in dl:
            assert arg_after(args, "-t") == dl["mime_type"]
    assert tested == {
        "app://open/it's": "app://open/it's",
        "app://open/id/[0-9]+": "app://open/id/0",
        "app://open/q?a=1&b=2": "app://open/q?a=1&b=2",
        "tel:+1555": "tel:+1555",
    }


def test_mime_only_intent(run, fixture_path):
    result, _ = run(fixture_path("deep_links.xml"))
    mime = [dl for dl in links(result, ".Links") if "uri" not in dl]
    assert [(dl["action"], dl["mime_type"]) for dl in mime] == [("android.intent.action.SEND", "image/*")]


@pytest.mark.parametrize("pattern, advanced, sample", [
    ("/account/.*", False, "/account/test"),
    ("/files/.*\\\\.json", False, "/files/test.json"),   # as apktool prints it
    ("/files/.*\\.json", False, "/files/test.json"),
    (".*\\.pdf", False, "test.pdf"),
    ("/a*b", False, "/ab"),
    ("/v.", False, "/va"),
    ("/id/[0-9]+/x{2}", True, "/id/0/xx"),
])
def test_sample_from_pattern(pattern, advanced, sample):
    assert ame.sample_from_pattern(pattern, advanced) == sample
