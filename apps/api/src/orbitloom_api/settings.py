"""Runtime settings. No secrets live here (CLAUDE.md rule 7): sessions use random
tokens stored hashed in the database, so there is no signing key to protect."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from lifeguard.approvals.webauthn import RelyingParty


@dataclass(frozen=True)
class Settings:
    rp_id: str  # the exact HTTPS host, e.g. orbit-mac.tailXXXX.ts.net
    db_path: Path
    rp_name: str = "Orbitloom"
    target: str = ""  # bound into every approval; defaults to rp_id
    session_ttl: timedelta = timedelta(hours=12)
    max_body_bytes: int = 64 * 1024
    enroll_rate: tuple[int, timedelta] = (5, timedelta(minutes=10))
    login_rate: tuple[int, timedelta] = (20, timedelta(minutes=1))
    web_dir: Path | None = None  # static web build (apps/web/out); None = API only
    relying_party: RelyingParty = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # RelyingParty validates the host name (lowercase, no scheme/port/path, has a dot).
        object.__setattr__(self, "relying_party", RelyingParty(id=self.rp_id, name=self.rp_name))
        object.__setattr__(self, "db_path", Path(self.db_path))
        if self.web_dir is not None:
            object.__setattr__(self, "web_dir", Path(self.web_dir))
        if not self.target:
            object.__setattr__(self, "target", self.rp_id)
        if self.max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")

    @property
    def origin(self) -> str:
        return self.relying_party.origin

    @classmethod
    def from_env(cls) -> Settings:
        rp_id = os.environ.get("ORBITLOOM_RP_ID", "").strip()
        db = os.environ.get("ORBITLOOM_DB", "").strip()
        if not rp_id:
            raise ValueError("ORBITLOOM_RP_ID is required (the Tailscale HTTPS host name)")
        if not db:
            raise ValueError("ORBITLOOM_DB is required (path to the SQLite database)")
        web = os.environ.get("ORBITLOOM_WEB_DIR", "").strip()
        return cls(
            rp_id=rp_id,
            db_path=Path(db).expanduser(),
            web_dir=Path(web).expanduser() if web else None,
        )
