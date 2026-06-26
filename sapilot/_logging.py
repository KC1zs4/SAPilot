"""Logging module — structured logs to file + console."""

import datetime
import sys
from pathlib import Path


class Logger:
    """Dual-channel logger: stderr console + file."""

    LEVELS = {"DEBUG": 0, "INFO": 1, "WARN": 2, "ERROR": 3}

    def __init__(self, log_dir: str | Path, name: str = "sapilot", level: str = "INFO"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.name = name
        self.level = self.LEVELS.get(level.upper(), 1)
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self._log_file = self.log_dir / f"{name}_{ts}.log"

    def _write(self, level: str, message: str, phase: str = "") -> None:
        if self.LEVELS.get(level, 1) < self.level:
            return
        now = datetime.datetime.now()
        ts_full = now.strftime("%Y-%m-%d %H:%M:%S")
        ts_short = now.strftime("%H:%M:%S")
        phase_tag = f" [{phase}]" if phase else ""
        # Console: short time + phase, cleaner format
        console = f"{ts_short}{phase_tag} {message}"
        print(console, file=sys.stderr)
        # File: full format with level for debugging
        log_line = f"[{level}] [{ts_full}]{phase_tag} {message}"
        with open(self._log_file, "a") as f:
            f.write(log_line + "\n")

    def debug(self, message: str, phase: str = "") -> None:
        self._write("DEBUG", message, phase)

    def info(self, message: str, phase: str = "") -> None:
        self._write("INFO", message, phase)

    def warn(self, message: str, phase: str = "") -> None:
        self._write("WARN", message, phase)

    def error(self, message: str, phase: str = "") -> None:
        self._write("ERROR", message, phase)
