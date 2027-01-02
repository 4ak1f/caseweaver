"""Vercel entry point for the public copy."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from caseweaver.api import create_app

app = create_app(Path(tempfile.gettempdir()) / "caseweaver", public=True)
