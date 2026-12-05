"""Load and check the TOML config: one [[probes]] block per Zeek probe."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from .normalize import LOGS


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Source:
    """One log file Module 4 follows, e.g. probe1's conn.log."""

    probe_id: str
    log_type: str
    path: Path
    include_archive: bool = True

    @property
    def source_id(self) -> str:
        return f"{self.probe_id}:{self.log_type}"

    def archive_files(self) -> list[tuple[str, Path]]:
        """Old copies moved aside by the probe start script: <dir>/archive/<run>/<name>."""
        root = self.path.parent / "archive"
        if not self.include_archive or not root.is_dir():
            return []
        return [(f"{self.source_id}:archive/{f.parent.name}", f)
                for f in sorted(root.glob(f"*/{self.path.name}")) if f.is_file()]


@dataclass(frozen=True)
class Config:
    database: Path
    sources: tuple[Source, ...]
    poll_interval: float = 1.0
    read_chunk_bytes: int = 1_048_576


def load_config(path: str | Path) -> Config:
    path = Path(path).resolve()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {path}") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from None

    def resolve(p: str) -> Path:
        q = Path(p).expanduser()
        return q if q.is_absolute() else (path.parent / q).resolve()

    if "database" not in raw:
        raise ConfigError("config needs `database = \"...\"`")

    sources, probe_ids = [], set()
    for i, probe in enumerate(raw.get("probes", [])):
        try:
            probe_id, log_dir = str(probe["probe_id"]).strip(), resolve(probe["log_dir"])
        except KeyError as e:
            raise ConfigError(f"probes[{i}] is missing {e}") from None
        if not probe_id or ":" in probe_id or probe_id in probe_ids:
            raise ConfigError(f"probes[{i}]: probe_id must be unique, non-empty and contain no ':'")
        probe_ids.add(probe_id)
        logs = probe.get("logs", list(LOGS))
        unknown = sorted(set(logs) - set(LOGS))
        if unknown:
            raise ConfigError(f"probes[{i}]: unknown log type(s) {unknown}; supported: {sorted(LOGS)}")
        archive = bool(probe.get("include_archive", True))
        sources += [Source(probe_id, log, log_dir / f"{log}.log", archive) for log in logs]

    if not sources:
        raise ConfigError("config has no [[probes]]")
    if len({s.path for s in sources}) < len(sources):
        raise ConfigError("two probes share one log_dir")

    cfg = Config(
        database=resolve(raw["database"]),
        sources=tuple(sources),
        poll_interval=float(raw.get("poll_interval", 1.0)),
        read_chunk_bytes=int(raw.get("read_chunk_bytes", 1_048_576)),
    )
    if cfg.poll_interval <= 0 or cfg.read_chunk_bytes < 4096:
        raise ConfigError("poll_interval must be > 0 and read_chunk_bytes >= 4096")
    return cfg
