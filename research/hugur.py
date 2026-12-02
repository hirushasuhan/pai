#!/usr/bin/env python3
"""
HUGUR AI - Unified Command Line Interface

Entrypoint for `hugur` CLI commands, forwarding cleanly to `pai.py`
while preserving full module & test compatibility.
"""

import os
import sys
from pathlib import Path

_RESEARCH_DIR = str(Path(__file__).resolve().parent)
if _RESEARCH_DIR in sys.path:
    sys.path.remove(_RESEARCH_DIR)
sys.path.insert(0, _RESEARCH_DIR)

import pai  # noqa: E402


def main(argv=None) -> int:
    return pai.main(argv, prog="hugur")


if __name__ == "__main__":
    raise SystemExit(main())
