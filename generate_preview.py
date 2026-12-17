#!/usr/bin/env python3
"""Generate assets/preview.svg and assets/preview.png from the tool's output on the sample manifest.

Needs ImageMagick 7 ('magick') to convert the SVG to PNG.
"""
import os
import subprocess
import sys
from pathlib import Path

import AndroidManifestExplorer as ame
from rich.console import Console

# Work from the repository folder with relative paths: the preview shows the manifest's path,
# and an absolute one would put the local folder layout in a public image.
os.chdir(Path(__file__).resolve().parent)
ASSETS = Path("assets")
SVG = ASSETS / "preview.svg"
PNG = ASSETS / "preview.png"

# Truecolor, so the preview shows the exact review priority colours whatever terminal runs this.
recording_console = Console(record=True, highlight=False, color_system="truecolor")

ame.analyze_manifest("sample/AndroidManifest.xml", console=recording_console)

ASSETS.mkdir(exist_ok=True)
recording_console.save_svg(str(SVG), title="AndroidManifestExplorer")
print(f"Saved {SVG}")

try:
    subprocess.run(["magick", str(SVG), str(PNG)], check=True)
except FileNotFoundError:
    sys.exit("magick not found: install ImageMagick 7 to convert the SVG to PNG")
except subprocess.CalledProcessError as e:
    sys.exit(f"magick failed with exit status {e.returncode}")
print(f"Saved {PNG}")
