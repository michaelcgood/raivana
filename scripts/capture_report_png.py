"""Capture a crisp PNG of an HTML report with a local headless Chrome, Chromium or Edge (no Python deps).

    python scripts/capture_report_png.py                                   # README screenshot (defaults below)
    python scripts/capture_report_png.py report.html out.png --height 2400

Defaults: examples/nhi_demo/sample_audit_report.html -> docs/assets/sample_audit_report.png, 1280 px wide at 2x
device scale, the first 1700 CSS px of the page (cover, executive summary and OWASP coverage). Set RAIVANA_CHROME to
pick the browser. Offline: the report is a self-contained file and the browser runs with a throwaway profile.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from raivana.report import find_browser  # noqa: E402


def capture(html: Path, png: Path, width: int = 1280, height: int = 1700, scale: int = 2) -> Path:
    browser = find_browser()
    if not browser:
        raise SystemExit("No Chrome, Chromium or Edge found: install one or set RAIVANA_CHROME")
    png = png.resolve()
    png.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as profile:
        proc = subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-first-run",
                               "--no-default-browser-check", f"--user-data-dir={profile}", "--hide-scrollbars",
                               f"--force-device-scale-factor={scale}", f"--window-size={width},{height}",
                               "--run-all-compositor-stages-before-draw", "--virtual-time-budget=2000",
                               f"--screenshot={png}", html.resolve().as_uri()],
                              capture_output=True, text=True, timeout=120)
    if not png.is_file() or png.stat().st_size == 0:
        raise SystemExit(f"screenshot failed: {proc.stderr.strip()[-500:]}")
    return png


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("html", nargs="?", type=Path, default=ROOT / "examples" / "nhi_demo" / "sample_audit_report.html")
    ap.add_argument("png", nargs="?", type=Path, default=ROOT / "docs" / "assets" / "sample_audit_report.png")
    ap.add_argument("--width", type=int, default=1280)
    ap.add_argument("--height", type=int, default=1700)
    ap.add_argument("--scale", type=int, default=2)
    a = ap.parse_args()
    print(f"wrote {capture(a.html, a.png, a.width, a.height, a.scale)}")


if __name__ == "__main__":
    main()
