from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _find_root(marker: str = "pyproject.toml") -> Path:
    here = Path(__file__).resolve()
    for p in [here.parent, *here.parents]:
        if (p / marker).exists():
            return p
    raise RuntimeError("pyproject.toml not found")

def _env(prefix: str, key: str, default: str) -> str:
    return os.getenv(f"{prefix}_{key.upper()}", default)

@dataclass(frozen=True)
class Paths:
    #PROJECT_ROOT = Path(__file__).resolve().parents[2]
    PROJECT_ROOT = _find_root()
    PROJECT_SRC = PROJECT_ROOT / "src"
    REPORTS_DIR = PROJECT_ROOT / "reports"
    DATA_DIR = PROJECT_ROOT / "data"
    RAW_DATA_DIR = DATA_DIR / "raw"
    TEMPLATES_DIR = PROJECT_ROOT / "templates"
    OUTPUT_DIR = PROJECT_ROOT / "output"
    INPUT_DIR = PROJECT_ROOT / "input"

    @staticmethod
    def get_project_paths():
        return Paths()
    


@dataclass(frozen=True)
class Config:

    nessus_url: str = os.getenv("NESSUS_URL", "").rstrip("/")
    access_key: str = os.getenv("NESSUS_ACCESS_KEY", "")
    secret_key: str = os.getenv("NESSUS_SECRET_KEY", "")
    ca_bundle: str | None = os.getenv("NESSUS_CA_BUNDLE") or None
    timeout_s: float = float(os.getenv("TIMEOUT_S", "10.0"))
    user_agent: str = os.getenv("USER_AGENT", "py-api-client/1.0")

    project_root: Path = Paths.PROJECT_ROOT
    input_dir: Path = Paths.INPUT_DIR
    output_dir: Path = Paths.OUTPUT_DIR
    data_dir: Path = Paths.DATA_DIR

    def validate(self):
        if not self.nessus_url:
            raise ValueError("NESSUS_URL fehlt")
        if not (self.access_key and self.secret_key):
            raise ValueError("ACCESS/SECRET fehlen")
        #self.ensure_dirs()

    #def ensure_dirs(self) -> None:
    # Ordner sicherstellen, ohne Exceptions wenn vorhanden
    #    for p in {self.data_dir, self.export_dir}:
    #        p.mkdir(parents=True, exist_ok=True)


# Bequeme, sofort nutzbare Instanz
config = Config()