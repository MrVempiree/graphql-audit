"""Scan configuration."""
from __future__ import annotations

from dataclasses import dataclass, field

DEFAULT_PROTECTED_FIELDS = ("me", "viewer", "currentUser", "admin", "users")


@dataclass(frozen=True)
class ScanConfig:
    depth: int = 12
    alias_count: int = 50
    batch_size: int = 5
    protected_fields: tuple = field(default_factory=lambda: DEFAULT_PROTECTED_FIELDS)
