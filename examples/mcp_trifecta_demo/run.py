"""Run the MCP "lethal trifecta" demo from a source checkout: same as `raivana demo-trifecta`.

    python examples/mcp_trifecta_demo/run.py                 # writes ./raivana-trifecta-demo/
    python examples/mcp_trifecta_demo/run.py --policy my.txt # your own plain-English guard policy
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))  # use this checkout's raivana

from raivana.cli import main  # noqa: E402

if __name__ == "__main__":
    main(["demo-trifecta", *sys.argv[1:]])
