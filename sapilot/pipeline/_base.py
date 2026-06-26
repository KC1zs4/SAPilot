"""Abstract base class for pipeline stages."""

from abc import ABC, abstractmethod

from sapilot._config import Config
from sapilot._logging import Logger
from sapilot._state import StateStore

class PipelineStage(ABC):
    """A single pipeline stage with save/load/resume semantics."""

    def __init__(self, config: Config, logger: Logger, state: StateStore):
        self.config = config
        self.log = logger
        self.state = state

    @abstractmethod
    def run(self, top_n: int | None = None) -> None:
        """Execute this stage. ``top_n`` limits the number of items processed."""

    @property
    @abstractmethod
    def stage_number(self) -> int:
        """1-based stage index."""

    @classmethod
    @abstractmethod
    def description(cls) -> str:
        """Human-readable stage name/description."""
