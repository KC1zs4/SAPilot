"""Abstract language interface for SAPilot.

Each supported language subclasses LanguageBase and provides
source-file patterns, CodeQL database creation commands, and
CodeQL-based API extraction.
"""

from abc import ABC, abstractmethod
from pathlib import Path


class LanguageBase(ABC):
    """Interface for language-specific analysis support."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Language identifier, e.g. 'java'."""

    @property
    @abstractmethod
    def source_extensions(self) -> set[str]:
        """File extensions to scan, e.g. {'.java'}."""

    @property
    def extract_blacklisted_types(self) -> set[str]:
        """Set of ``package.class`` pairs to filter from extraction results.

        Language-specific types that are too common or uninteresting for
        security analysis are blacklisted here.  Returns an empty set by
        default (no filtering).
        """
        return set()

    @property
    @abstractmethod
    def trivial_return_types(self) -> set[str]:
        """Type names considered trivial / uninteresting for API role analysis.

        Records whose return type (and, for static methods, all parameter
        types) fall entirely within this set are pruned during extraction.
        Each language must define its own set of primitive / wrapper / void
        types.
        """

    @abstractmethod
    def get_codeql_create_cmd(self, project_path: Path, db_path: Path) -> list[str]:
        """Return the ``codeql database create`` command for this language."""

    @abstractmethod
    def extract_api_usages(
        self,
        project_path: Path,
        db_path: Path | None,
        runner: object | None,
    ) -> list[dict]:
        """Extract external API usages via CodeQL.

        Returns a list of API-info dicts with keys ``api_name``,
        ``signature``, ``location``, plus CodeQL-specific keys.
        Returns empty list when CodeQL is unavailable.
        """

    @classmethod
    def get_language(cls, lang: str) -> "LanguageBase":
        """Factory: resolve language name to implementation."""
        from sapilot.languages._java import JavaLanguage

        registry: dict[str, type["LanguageBase"]] = {
            "java": JavaLanguage,
        }
        key = lang.lower()
        if key not in registry:
            msg = f"Unsupported language '{lang}'. Available: {list(registry)}"
            raise ValueError(msg)
        return registry[key]()
