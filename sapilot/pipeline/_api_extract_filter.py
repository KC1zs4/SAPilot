"""Filter for extracted API candidates.

Separated from the extraction stage to keep the filtering logic
independent of any specific extraction mechanism.
"""
from pathlib import Path


class ApiFilter:
    """Filter chain for API candidate records.

    Parameters
    ----------
    project_path : Path
        Root of the target project.
    blacklist : set[str] | None
        ``package.class`` pairs to exclude from results.
        When ``None``, no package-level blacklist is applied.
    trivial_types : set[str] | None
        Return/parameter type names considered trivial and filtered out.
        Must be provided by the caller (typically from
        ``LanguageBase.trivial_return_types``). When ``None``, defaults
        to an empty set (no type-based filtering).
    """

    def __init__(
        self,
        project_path: Path,
        blacklist: set[str] | None = None,
        trivial_types: set[str] | None = None,
    ) -> None:
        self._project_path = project_path
        self._blacklist = blacklist or set()
        self._trivial_types = trivial_types or set()
        self._project_root = project_path.resolve()

    def apply(self, records: list[dict]) -> list[dict]:
        result = records
        result = [r for r in result if self._not_in_test_dir(r)]
        result = [r for r in result if self._not_blacklisted(r)]
        result = [
            r for r in result
            if self._has_non_trivial_params(r) or self._has_non_trivial_return(r)
        ]
        result = self._deduplicate(result)
        return result

    @staticmethod
    def _not_in_test_dir(r: dict) -> bool:
        file_path = r.get("file", "")
        return "/src/test/" not in file_path and not file_path.startswith("src/test/")

    def _not_blacklisted(self, r: dict) -> bool:
        pkg = r.get("package", "")
        cls = r.get("class", "")
        return f"{pkg}.{cls}" not in self._blacklist

    def _has_non_trivial_return(self, r: dict) -> bool:
        ret = r.get("return_type", "")
        return ret not in self._trivial_types and ret != ""

    def _has_non_trivial_params(self, r: dict) -> bool:
        is_static = r.get("is_static", "false").lower() == "true"
        if not is_static:
            return True
        param_types = r.get("parameter_types", "")
        if not param_types:
            return False
        return any(
            pt not in self._trivial_types and pt != ""
            for pt in param_types.split(";")
        )

    @staticmethod
    def _deduplicate(records: list[dict]) -> list[dict]:
        seen: set[tuple[str, str, str, str, str, str]] = set()
        result: list[dict] = []
        for r in records:
            key = (
                r.get("kind", ""),
                r.get("package", ""),
                r.get("class", ""),
                r.get("method", ""),
                r.get("parameter_types", ""),
                r.get("param_index", ""),
            )
            if key not in seen:
                seen.add(key)
                result.append(r)
        return result
