import io
import json
from pathlib import Path

import pytest
from rich.console import Console

import AndroidManifestExplorer as ame

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SAMPLE = ROOT / "sample" / "AndroidManifest.xml"
SAMPLE_OUTPUT = ROOT / "sample" / "output.json"


@pytest.fixture
def fixture_path():
    return lambda name: FIXTURES / name


@pytest.fixture
def run():
    """Analyze a manifest and return (JSON result, terminal text)."""
    def _run(path, **kwargs):
        buf = io.StringIO()
        console = Console(file=buf, width=200, highlight=False, color_system=None)
        result = ame.analyze(path, **kwargs)
        ame.render(result, console)
        return ame.to_json(result), buf.getvalue()
    return _run


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def shell_words(text):
    """Split text into words as a POSIX shell would, without running anything.

    Handles single quotes, double quotes (where a backslash escapes only $ ` " \\ and newline)
    and backslashes. Fails on an unquoted metacharacter or an unescaped $ or ` in double quotes:
    in a printed command those would let a crafted name run something else.
    """
    words, word, quoted, i = [], [], False, 0
    while i < len(text):
        c = text[i]
        if c in " \t\n":
            if word or quoted:
                words.append("".join(word))
            word, quoted, i = [], False, i + 1
        elif c == "'":
            end = text.index("'", i + 1)
            word.append(text[i + 1:end])
            quoted, i = True, end + 1
        elif c == '"':
            i, quoted = i + 1, True
            while text[i] != '"':
                if text[i] == "\\" and text[i + 1] in '$`"\\\n':
                    word.append(text[i + 1])
                    i += 2
                else:
                    assert text[i] not in "$`", f"unescaped {text[i]!r} in double quotes: {text}"
                    word.append(text[i])
                    i += 1
            i += 1
        elif c == "\\":
            word.append(text[i + 1])
            i += 2
        else:
            assert c not in ";&|<>()$`*?!", f"unquoted {c!r}: {text}"
            word.append(c)
            i += 1
    if word or quoted:
        words.append("".join(word))
    return words


def device_args(command):
    """The arguments the device runs for a printed 'adb shell "..."' command: split by the host
    shell, then by the device shell."""
    host = shell_words(command)
    assert host[:2] == ["adb", "shell"] and len(host) == 3, command
    return shell_words(host[2])
