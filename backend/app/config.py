from __future__ import annotations

import os
from pathlib import Path
from pydantic_settings import BaseSettings

ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = ROOT_DIR / "data" / "telecomops.db"
DEFAULT_C_LIB = ROOT_DIR / "c_lib" / "libcalllog.so"
SAMPLES_DIR = ROOT_DIR / "data" / "samples"


class Settings(BaseSettings):
    app_name: str = "TelecomOps AI"
    database_url: str = os.getenv("DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}")
    ollama_url: str = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
    ollama_timeout_sec: float = float(os.getenv("OLLAMA_TIMEOUT_SEC", "20.0"))
    c_lib_path: str = os.getenv("C_LIB_PATH", str(DEFAULT_C_LIB))
    auto_seed_samples: bool = os.getenv("AUTO_SEED_SAMPLES", "false").lower() == "true"


settings = Settings()
