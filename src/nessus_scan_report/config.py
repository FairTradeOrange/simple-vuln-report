from pathlib import Path

PROJ_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = PROJ_ROOT / "reports"
DATA_DIR = PROJ_ROOT / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
TEMPLATES_DIR = PROJ_ROOT / "templates"
OUTPUT_DIR = PROJ_ROOT / "output"
INPUT_DIR = PROJ_ROOT / "input"


def get_project_root():
    return PROJ_ROOT