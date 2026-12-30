"""Application configuration."""

import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent


class Config:
    SECRET_KEY = os.environ.get("CYBERGUARD_SECRET_KEY", "local-development-key")
    DATABASE_PATH = Path(
        os.environ.get("CYBERGUARD_DATABASE", PROJECT_ROOT / "instance" / "cyberguard.sqlite3")
    )
    DEMO_MODE = True
    DETECTION_DOS_WINDOW_SECONDS = 10
    DETECTION_DOS_THRESHOLD = 3
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("CYBERGUARD_HTTPS_ONLY", "0").lower() in {"1", "true", "yes"}
