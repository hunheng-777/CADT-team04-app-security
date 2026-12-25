"""Reads settings from environment variables (and from the .env file)."""

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")  # does NOT override variables that are already set


def get(name, default=None):
    return os.environ.get(name, default)


def require(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required setting: {name}")
    return value


def is_live():
    return get("MODE", "live").lower() == "live"


def path(name, default):
    """Return a Path from a setting; relative paths are relative to the project root."""
    p = Path(get(name, default))
    return p if p.is_absolute() else ROOT / p
