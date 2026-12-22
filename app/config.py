"""Application configuration via environment variables."""

from functools import lru_cache
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the SSRF validation backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ART SSRF Security Testing Backend"
    app_version: str = "1.0.0"
    environment: str = "production"
    host: str = "0.0.0.0"
    port: int = 8000
    log_level: str = "info"

    default_allowed_schemes: str = "https,http"
    max_redirects: int = Field(default=5, ge=0, le=20)
    max_url_length: int = Field(default=4096, ge=128, le=65536)
    max_decode_iterations: int = Field(default=5, ge=1, le=10)

    api_key: Optional[str] = None
    cors_origins: str = "*"

    def parsed_default_schemes(self) -> tuple[str, ...]:
        """Return normalized tuple of default allowed schemes."""
        return tuple(
            s.strip().lower()
            for s in self.default_allowed_schemes.split(",")
            if s.strip()
        )

    def parsed_cors_origins(self) -> list[str]:
        """Return list of CORS origins."""
        if not self.cors_origins.strip():
            return ["*"]
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
