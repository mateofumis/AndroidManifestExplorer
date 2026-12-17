#!/usr/bin/env python3
"""Generate assets/preview.svg and assets/preview.png from the tool's output on the sample manifest.

Needs ImageMagick 7 ('magick') to convert the SVG to PNG.
"""
import subprocess
import sys
from pathlib import Path

import AndroidManifestExplorer as ame
from rich.console import Console

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"
SVG = ASSETS / "preview.svg"
PNG = ASSETS / "preview.png"

recording_console = Console(record=True, highlight=False)

ame.analyze_manifest(str(ROOT / "sample" / "AndroidManifest.xml"), console=recording_console)

ASSETS.mkdir(exist_ok=True)
recording_console.save_svg(str(SVG), title="AndroidManifestExplorer")
print(f"Saved {SVG.relative_to(ROOT)}")

try:
    subprocess.run(["magick", str(SVG), str(PNG)], check=True)
except FileNotFoundError:
    sys.exit("magick not found: install ImageMagick 7 to convert the SVG to PNG")
except subprocess.CalledProcessError as e:
    sys.exit(f"magick failed with exit status {e.returncode}")
print(f"Saved {PNG.relative_to(ROOT)}")
