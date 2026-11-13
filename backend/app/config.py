from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List

ROOT_DIR = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    """Application settings with defaults from environment."""

    # Environment
    ENVIRONMENT: str = "development"

    # Database
    DATABASE_URL: str = "postgresql+psycopg2://postgres:postgres123@localhost:5432/devsecops"

    @property
    def sync_database_url(self) -> str:
        """Ensure psycopg2 driver dialect is used for SQLAlchemy."""
        url = self.DATABASE_URL
        if url.startswith("postgresql://"):
            return url.replace("postgresql://", "postgresql+psycopg2://", 1)
        return url

    # Backend server
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000

    # CORS
    FRONTEND_URL: str = "http://localhost:5173"
    ALLOWED_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # ----------------------------------------------------------------------
    # Automated Scan Engine settings
    # ----------------------------------------------------------------------

    # Root folder where cloned repositories and per-scan artifacts are written.
    WORKSPACE_DIR: str = str(ROOT_DIR / "workspace")

    # Maximum number of scan jobs executed concurrently.
    MAX_CONCURRENT_SCANS: int = 2

    # Per-scanner wall-clock timeout, in seconds.
    SCANNER_TIMEOUT_SECONDS: int = 900

    # git clone timeout, in seconds.
    CLONE_TIMEOUT_SECONDS: int = 600

    # Allow falling back to containerised scanners when the CLI is not installed.
    ENABLE_DOCKER_SCANNERS: bool = True

    # Container images used for the Docker fallback path.
    SEMGREP_IMAGE: str = "semgrep/semgrep:latest"
    # Semgrep ruleset. "auto" is deliberately avoided: it requires Semgrep
    # telemetry to be enabled, which would send scan metadata off the host.
    SEMGREP_CONFIG: str = "p/default"
    TRIVY_IMAGE: str = "aquasec/trivy:latest"
    TRUFFLEHOG_IMAGE: str = "trufflesecurity/trufflehog:latest"

    # Clone depth for shallow checkouts (0 = full history).
    CLONE_DEPTH: int = 1

    # Seed a brand-new database with the bundled sample scan results.
    # Off by default: the dashboard is populated by real scans launched from the UI.
    SEED_DEMO_DATA: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def workspace_path(self) -> Path:
        path = Path(self.WORKSPACE_DIR)
        if not path.is_absolute():
            path = ROOT_DIR / path
        return path

    @property
    def root_path(self) -> Path:
        return ROOT_DIR


settings = Settings()

# Add dynamic frontend URL if set in environment and not already in list
if settings.FRONTEND_URL and settings.FRONTEND_URL not in settings.ALLOWED_ORIGINS:
    settings.ALLOWED_ORIGINS.append(settings.FRONTEND_URL)
