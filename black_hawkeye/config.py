"""Configuration loading and validation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Runtime limits for a scan."""

    timeout: float = 2.0
    workers: int = 32
    ports: tuple[int, ...] = (21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 5432, 8080, 8443)
    subdomains: tuple[str, ...] = ("www", "mail", "api", "dev", "test", "staging")
    user_agent: str = "BlackHawkeye/3.0 (authorized-security-assessment)"
    max_body_bytes: int = 65536

    @classmethod
    def from_file(cls, path: str | Path) -> "ScanConfig":
        """Load a JSON configuration and reject unknown or unsafe values."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        allowed = {"timeout", "workers", "ports", "subdomains", "user_agent", "max_body_bytes"}
        unknown = set(raw) - allowed
        if unknown:
            raise ValueError(f"Unknown configuration keys: {', '.join(sorted(unknown))}")
        if "ports" in raw:
            raw["ports"] = tuple(int(p) for p in raw["ports"])
        if "subdomains" in raw:
            raw["subdomains"] = tuple(str(s) for s in raw["subdomains"])
        config = cls(**raw)
        if not 0.1 <= config.timeout <= 10:
            raise ValueError("timeout must be between 0.1 and 10 seconds")
        if not 1 <= config.workers <= 64:
            raise ValueError("workers must be between 1 and 64")
        if not config.ports or any(p < 1 or p > 65535 for p in config.ports):
            raise ValueError("ports must contain values from 1 to 65535")
        if config.max_body_bytes < 1024 or config.max_body_bytes > 1_000_000:
            raise ValueError("max_body_bytes must be between 1024 and 1000000")
        return config
