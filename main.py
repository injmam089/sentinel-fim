"""Minimal application entry point for Sentinel FIM."""

from __future__ import annotations

import sys

from sentinel_fim.cli import main

if __name__ == "__main__":
    sys.exit(main())
