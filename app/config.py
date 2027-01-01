"""Application configuration loaded from .env_toletum and environment variables."""

from dataclasses import dataclass
import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.engine import URL

DEFAULT_ENV_FILE = Path(__file__).resolve().parent.parent / ".env_toletum"


def _clean_env(name: str, default: str = "") -> str:
    """Read an env var and strip whitespace plus matching outer quotes (e.g. Podman env_file)."""
    value = os.getenv(name)
    if value is None:
        return default
    cleaned = value.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        return cleaned[1:-1].strip()
    return cleaned


def _parse_bool(value: str, default: bool) -> bool:
    if not value:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Typed runtime settings for the Ip2Ban service."""

    abuse_key: str
    mysql_database: str
    mysql_host: str
    mysql_password: str
    mysql_port: int
    mysql_user: str
    abuse_confidence_threshold: int = 50
    abuse_max_age_days: int = 90
    abuse_cache_ttl: int = 3600
    abuse_cache_maxsize: int = 10000
    abuse_timeout_seconds: float = 3.0
    abuse_fail_open: bool = True
    whitelist_cache_ttl: int = 60

    @property
    def database_url(self) -> URL:
        """Build a safely escaped SQLAlchemy MySQL connection URL."""
        return URL.create(
            drivername="mysql+pymysql",
            username=self.mysql_user,
            password=self.mysql_password,
            host=self.mysql_host,
            port=self.mysql_port,
            database=self.mysql_database,
            query={"charset": "utf8mb4"},
        )


def load_settings(env_file: Path | None = DEFAULT_ENV_FILE) -> Settings:
    """Load settings from the env file (without overriding existing env vars)."""
    if env_file is not None and env_file.is_file():
        load_dotenv(dotenv_path=env_file, override=False)

    return Settings(
        abuse_key=_clean_env("ABUSE_KEY"),
        mysql_database=_clean_env("MYSQL_DATABASE", "mayordomo"),
        mysql_host=_clean_env("MYSQL_HOST", "db"),
        mysql_password=_clean_env("MYSQL_PASSWORD"),
        mysql_port=int(_clean_env("MYSQL_PORT", "3306")),
        mysql_user=_clean_env("MYSQL_USER", "mayordomo"),
        abuse_confidence_threshold=int(_clean_env("ABUSE_CONFIDENCE_THRESHOLD", "50")),
        abuse_max_age_days=int(_clean_env("ABUSE_MAX_AGE_DAYS", "90")),
        abuse_cache_ttl=int(_clean_env("ABUSE_CACHE_TTL", "3600")),
        abuse_cache_maxsize=int(_clean_env("ABUSE_CACHE_MAXSIZE", "10000")),
        abuse_timeout_seconds=float(_clean_env("ABUSE_TIMEOUT_SECONDS", "3.0")),
        abuse_fail_open=_parse_bool(_clean_env("ABUSE_FAIL_OPEN"), default=True),
        whitelist_cache_ttl=int(_clean_env("WHITELIST_CACHE_TTL", "60")),
    )
