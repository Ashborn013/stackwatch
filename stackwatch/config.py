import os
from dataclasses import dataclass
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("CVECHECK_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.environ.get("CVECHECK_DB_PATH", DATA_DIR / "stackwatch.db"))


@dataclass
class AppConfig:
    host: str = os.environ.get("CVECHECK_HOST", "0.0.0.0")
    port: int = int(os.environ.get("CVECHECK_PORT", "8888"))
    db_path: Path = DB_PATH
    http_timeout: float = float(os.environ.get("CVECHECK_HTTP_TIMEOUT", "15.0"))
    kev_cache_hours: int = 6
    msrc_cache_hours: int = 12
    nvd_api_key: str = os.environ.get("NVD_API_KEY", "")
    github_token: str = os.environ.get("GITHUB_TOKEN", "")
    user_agent: str = "StackWatch/1.0 (Security Inventory & CVE Enumerator)"
