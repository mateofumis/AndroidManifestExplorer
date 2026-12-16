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
