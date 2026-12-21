"""Path and environment configuration. Runtime secrets are never stored here."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RuntimeConfig:
    project_root: Path
    data_dir: Path
    home: Path

    @property
    def state_db(self) -> Path:
        override = os.environ.get("ULTRON_STATE_DB")
        return Path(override).expanduser() if override else self.home / "state.sqlite3"

    @property
    def keystore_dir(self) -> Path:
        return self.home / "keystore"

    @property
    def plans_dir(self) -> Path:
        return self.home / "plans"

    @property
    def reports_dir(self) -> Path:
        return self.home / "reports"

    @property
    def cassettes_dir(self) -> Path:
        return self.home / "cassettes"

    @property
    def stealth_dir(self) -> Path:
        return self.home / "stealth"

    def ensure(self) -> None:
        for path in (
            self.home,
            self.keystore_dir,
            self.plans_dir,
            self.reports_dir,
            self.cassettes_dir,
            self.stealth_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)


def load_runtime_config() -> RuntimeConfig:
    project_root = Path(__file__).resolve().parents[1]
    data_override = os.environ.get("ULTRON_DATA_DIR")
    data_dir = Path(data_override).expanduser() if data_override else project_root / "data"
    home_override = os.environ.get("ULTRON_HOME")
    home = (
        Path(home_override).expanduser()
        if home_override
        else Path.home() / ".local" / "share" / "ultron"
    )
    return RuntimeConfig(project_root=project_root, data_dir=data_dir, home=home)
