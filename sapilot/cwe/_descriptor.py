"""Base CWE descriptor for declarative rule definitions."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CweDescriptor:
    """Describes a single CWE rule with its metadata and analysis config."""

    cwe_id: str                     # e.g. "089"
    name: str                       # e.g. "SQL Injection"
    description: str                # Short description
    long_description: str = ""      # Detailed description
    codeql_queries: list[str] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    sinks: list[dict] = field(default_factory=list)
    taint_propagators: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cwe_id": self.cwe_id,
            "name": self.name,
            "description": self.description,
            "long_description": self.long_description,
            "codeql_queries": self.codeql_queries,
            "sources": self.sources,
            "sinks": self.sinks,
            "taint_propagators": self.taint_propagators,
        }
