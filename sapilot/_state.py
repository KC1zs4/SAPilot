"""State persistence for incremental/reusable pipeline stages.

Each stage writes typed records with a ``status`` field so subsequent
runs know what to pick up and what to skip.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _new_id() -> str:
    return uuid.uuid4().hex[:12]

class ApiRecord:
    """A single extracted API."""

    def __init__(
        self,
        api_name: str,
        signature: str,
        location: dict,
        status: str = "extracted",
        record_id: str | None = None,
        extracted_at: str | None = None,
        # ── Extended metadata (optional, backward-compatible) ──
        package: str | None = None,
        class_name: str | None = None,
        method_name: str | None = None,
        return_type: str | None = None,
        parameter_types: list[str] | None = None,
        is_static: bool | None = None,
        modifiers: list[str] | None = None,
        kind: str | None = None,
        annotations: list[str] | None = None,
        classification: str | None = None,
        classification_confidence: float | None = None,
        classification_reasoning: str | None = None,
        classification_cwe_id: str | None = None,
        sink_args: list[str] | None = None,
        param_names: list[str] | None = None,
        internal_signature: str | None = None,
        location_str: str | None = None,
        doc: str | None = None,
        framework: str | None = None,
        param_index: int | None = None,
        param_name: str | None = None,
        param_type: str | None = None,
    ):
        self.id = record_id or _new_id()
        self.api_name = api_name
        self.signature = signature
        self.location = location
        self.status = status
        self.extracted_at = extracted_at or _now()
        self.package = package
        self.class_name = class_name
        self.method_name = method_name
        self.return_type = return_type
        self.parameter_types = parameter_types
        self.is_static = is_static
        self.modifiers = modifiers
        self.kind = kind
        self.annotations = annotations
        self.classification = classification
        self.classification_confidence = classification_confidence
        self.classification_reasoning = classification_reasoning
        self.classification_cwe_id = classification_cwe_id
        self.sink_args = sink_args
        self.param_names = param_names
        self.internal_signature = internal_signature
        self.location_str = location_str
        self.doc = doc
        self.framework = framework
        self.param_index = param_index
        self.param_name = param_name
        self.param_type = param_type

    def to_dict(self) -> dict:
        d = {
            "id": self.id,
            "api_name": self.api_name,
            "signature": self.signature,
            "location": self.location,
            "status": self.status,
            "extracted_at": self.extracted_at,
        }
        # Only include extended fields when they are non-None so old
        # persisted records remain forward-compatible.
        if self.package is not None:
            d["package"] = self.package
        if self.class_name is not None:
            d["class_name"] = self.class_name
        if self.method_name is not None:
            d["method_name"] = self.method_name
        if self.return_type is not None:
            d["return_type"] = self.return_type
        if self.parameter_types is not None:
            d["parameter_types"] = self.parameter_types
        if self.is_static is not None:
            d["is_static"] = self.is_static
        if self.modifiers is not None:
            d["modifiers"] = self.modifiers
        if self.kind is not None:
            d["kind"] = self.kind
        if self.annotations is not None:
            d["annotations"] = self.annotations
        if self.classification is not None:
            d["classification"] = self.classification
        if self.classification_confidence is not None:
            d["classification_confidence"] = self.classification_confidence
        if self.classification_reasoning is not None:
            d["classification_reasoning"] = self.classification_reasoning
        if self.classification_cwe_id is not None:
            d["classification_cwe_id"] = self.classification_cwe_id
        if self.sink_args is not None:
            d["sink_args"] = self.sink_args
        if self.param_names is not None:
            d["param_names"] = self.param_names
        if self.internal_signature is not None:
            d["internal_signature"] = self.internal_signature
        if self.location_str is not None:
            d["location_str"] = self.location_str
        if self.doc is not None:
            d["doc"] = self.doc
        if self.framework is not None:
            d["framework"] = self.framework
        if self.param_index is not None:
            d["param_index"] = self.param_index
        if self.param_name is not None:
            d["param_name"] = self.param_name
        if self.param_type is not None:
            d["param_type"] = self.param_type
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "ApiRecord":
        return cls(
            api_name=d["api_name"],
            signature=d["signature"],
            location=d["location"],
            status=d.get("status", "extracted"),
            record_id=d.get("id"),
            extracted_at=d.get("extracted_at"),
            package=d.get("package"),
            class_name=d.get("class_name"),
            method_name=d.get("method_name"),
            return_type=d.get("return_type"),
            parameter_types=d.get("parameter_types"),
            is_static=d.get("is_static"),
            modifiers=d.get("modifiers"),
            kind=d.get("kind"),
            annotations=d.get("annotations"),
            classification=d.get("classification"),
            classification_confidence=d.get("classification_confidence"),
            classification_reasoning=d.get("classification_reasoning"),
            classification_cwe_id=d.get("classification_cwe_id"),
            sink_args=d.get("sink_args"),
            param_names=d.get("param_names"),
            internal_signature=d.get("internal_signature"),
            location_str=d.get("location_str"),
            doc=d.get("doc"),
            framework=d.get("framework"),
            param_index=d.get("param_index"),
            param_name=d.get("param_name"),
            param_type=d.get("param_type"),
        )

class ChainRecord:
    """A candidate vulnerability chain from CodeQL."""

    def __init__(
        self,
        source: dict,
        sink: dict,
        path: list[dict],
        cwe_id: str,
        status: str = "modeled",
        harm_score: float | None = None,
        poc_draft: str | None = None,
        is_vulnerable: bool | None = None,
        matches_target_cwe: bool | None = None,
        observed_weakness: str | None = None,
        poc_plan: dict | None = None,
        node_annotations: list | None = None,
        explanation: str | None = None,
        evidence_items: list | None = None,
        defenses_identified: list | None = None,
        bypass_analysis: str | None = None,
        chain_summary: str | None = None,
        confidence_level: str | None = None,
        verification_attempts: int = 0,
        max_attempts: int = 7,
        record_id: str | None = None,
        created_at: str | None = None,
        exploitation_prerequisites: dict | None = None,
        poc_steps: list[dict] | None = None,
    ):
        self.id = record_id or _new_id()
        self.source = source
        self.sink = sink
        self.path = path
        self.cwe_id = cwe_id
        self.status = status
        self.harm_score = harm_score
        self.poc_draft = poc_draft
        self.is_vulnerable = is_vulnerable
        self.matches_target_cwe = matches_target_cwe
        self.observed_weakness = observed_weakness
        self.poc_plan = poc_plan
        self.node_annotations = node_annotations or []
        self.explanation = explanation
        self.evidence_items = evidence_items or []
        self.defenses_identified = defenses_identified or []
        self.bypass_analysis = bypass_analysis
        self.chain_summary = chain_summary
        self.confidence_level = confidence_level
        self.verification_attempts = verification_attempts
        self.max_attempts = max_attempts
        self.created_at = created_at or _now()
        self.exploitation_prerequisites = exploitation_prerequisites
        self.poc_steps = poc_steps or []

    def to_dict(self) -> dict:
        d = {
            "id": self.id,
            "source": self.source,
            "sink": self.sink,
            "path": self.path,
            "cwe_id": self.cwe_id,
            "status": self.status,
            "harm_score": self.harm_score,
            "poc_draft": self.poc_draft,
            "verification_attempts": self.verification_attempts,
            "max_attempts": self.max_attempts,
            "created_at": self.created_at,
        }
        if self.is_vulnerable is not None:
            d["is_vulnerable"] = self.is_vulnerable
        if self.matches_target_cwe is not None:
            d["matches_target_cwe"] = self.matches_target_cwe
        if self.observed_weakness is not None:
            d["observed_weakness"] = self.observed_weakness
        if self.poc_plan is not None:
            d["poc_plan"] = self.poc_plan
        if self.node_annotations:
            d["node_annotations"] = self.node_annotations
        if self.explanation is not None:
            d["explanation"] = self.explanation
        if self.evidence_items:
            d["evidence_items"] = self.evidence_items
        if self.defenses_identified:
            d["defenses_identified"] = self.defenses_identified
        if self.bypass_analysis is not None:
            d["bypass_analysis"] = self.bypass_analysis
        if self.exploitation_prerequisites is not None:

            d["exploitation_prerequisites"] = self.exploitation_prerequisites

        if self.poc_steps:

            d["poc_steps"] = self.poc_steps

        if self.chain_summary is not None:
            d["chain_summary"] = self.chain_summary
        if self.confidence_level is not None:
            d["confidence_level"] = self.confidence_level
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "ChainRecord":
        return cls(
            source=d["source"],
            sink=d["sink"],
            path=d["path"],
            cwe_id=d["cwe_id"],
            status=d.get("status", "modeled"),
            harm_score=d.get("harm_score"),
            poc_draft=d.get("poc_draft"),
            is_vulnerable=d.get("is_vulnerable"),
            matches_target_cwe=d.get("matches_target_cwe"),
            observed_weakness=d.get("observed_weakness"),
            poc_plan=d.get("poc_plan"),
            node_annotations=d.get("node_annotations"),
            explanation=d.get("explanation"),
            evidence_items=d.get("evidence_items"),
            defenses_identified=d.get("defenses_identified"),
            bypass_analysis=d.get("bypass_analysis"),
            chain_summary=d.get("chain_summary"),
            confidence_level=d.get("confidence_level"),
            verification_attempts=d.get("verification_attempts", 0),
            max_attempts=d.get("max_attempts", 7),
            record_id=d.get("id"),
            created_at=d.get("created_at"),
            exploitation_prerequisites=d.get("exploitation_prerequisites"),
            poc_steps=d.get("poc_steps"),
        )

class VerificationRecord:
    """Result of a single dynamic-verification attempt."""

    def __init__(
        self,
        chain_id: str,
        attempt: int,
        success: bool,
        output: str = "",
        error: str = "",
        poc_adjusted: str | None = None,
        record_id: str | None = None,
        timestamp: str | None = None,
        evidence: str = "",
        status_code: int = 0,
        poc_method: str = "",
        poc_url: str = "",
    ):
        self.id = record_id or _new_id()
        self.chain_id = chain_id
        self.attempt = attempt
        self.success = success
        self.output = output
        self.error = error
        self.poc_adjusted = poc_adjusted
        self.timestamp = timestamp or _now()
        self.evidence = evidence
        self.status_code = status_code
        self.poc_method = poc_method
        self.poc_url = poc_url

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "chain_id": self.chain_id,
            "attempt": self.attempt,
            "success": self.success,
            "output": self.output,
            "error": self.error,
            "poc_adjusted": self.poc_adjusted,
            "timestamp": self.timestamp,
            "evidence": self.evidence,
            "status_code": self.status_code,
            "poc_method": self.poc_method,
            "poc_url": self.poc_url,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "VerificationRecord":
        return cls(
            chain_id=d["chain_id"],
            attempt=d["attempt"],
            success=d["success"],
            output=d.get("output", ""),
            error=d.get("error", ""),
            poc_adjusted=d.get("poc_adjusted"),
            record_id=d.get("id"),
            timestamp=d.get("timestamp"),
            evidence=d.get("evidence", ""),
            status_code=d.get("status_code", 0),
            poc_method=d.get("poc_method", ""),
            poc_url=d.get("poc_url", ""),
        )

class ApiClassificationCache:
    """CWE-scoped API classification cache.

    Cache key = ``cwe-id::package:class_name:method_name:parameter_types``.
    API roles are not globally reusable across CWEs: for example,
    ``java.io.File.length`` can be relevant to path traversal but irrelevant to
    command injection, XSS, or code injection.  Binding the cache entry to the
    target CWE keeps Stage 2 reusable without leaking one CWE's sink/source
    choices into another CWE's CodeQL model.
    """

    def __init__(self, cache_dir: str | Path):
        self._path = Path(cache_dir) / "api_classifications.json"

    def load(self) -> dict:
        if not self._path.exists():
            return {}
        return json.loads(self._path.read_text())

    def save(self, cache: dict) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(cache, indent=2))

    @staticmethod
    def _api_key(api: "ApiRecord") -> str:
        pkg = api.package or ""
        cls = api.class_name or ""
        method = api.method_name or api.api_name.split(".")[-1]
        params = ";".join(api.parameter_types) if api.parameter_types else ""
        kind = api.kind or ""
        param_index = "" if api.param_index is None else str(api.param_index)
        return f"{kind}:{pkg}:{cls}:{method}:{params}:{param_index}"

    @staticmethod
    def _cwe_key(cwe_id: str) -> str:
        normalized = str(cwe_id).strip().lower()
        if normalized.startswith("cwe-"):
            normalized = normalized[4:]
        return f"cwe-{normalized}"

    def _cache_key(self, api: "ApiRecord", cwe_id: str) -> str:
        return f"{self._cwe_key(cwe_id)}::{self._api_key(api)}"

    def lookup(self, api: "ApiRecord", cwe_id: str) -> dict | None:
        return self.load().get(self._cache_key(api, cwe_id))

    def update(self, apis: list, cwe_id: str) -> dict:
        cache = self.load()
        for api in apis:
            if api.classification:
                cache[self._cache_key(api, cwe_id)] = {
                    "classification": api.classification,
                    "confidence": api.classification_confidence,
                    "reasoning": api.classification_reasoning or "",
                    "sink_args": api.sink_args,
                }
        self.save(cache)
        return cache

class StateStore:
    """JSON-file-based state persistence for an analysis workspace.

    ``common_dir`` is the project-level directory shared across CWE runs
    (stores Stage 1 ``apis.json``).  ``cwe_dir`` is the CWE-specific
    subdirectory (stores chains, analysis logs, verifications).  When only
    one argument is supplied it serves as both.
    """

    def __init__(
        self,
        common_dir: str | Path,
        cwe_dir: str | Path | None = None,
    ):
        self.common_dir = Path(common_dir)
        self.cwe_dir = Path(cwe_dir) if cwe_dir else self.common_dir
        # Backward-compatibility alias
        self.workspace_dir = self.cwe_dir

    # ── Stage 1: APIs ──

    def load_apis(self) -> list[ApiRecord]:
        path = self.common_dir / "stage1_apis" / "apis.json"
        if not path.exists():
            return []
        with open(path) as f:
            return [ApiRecord.from_dict(d) for d in json.load(f)]

    def save_apis(self, records: list[ApiRecord]) -> None:
        path = self.common_dir / "stage1_apis" / "apis.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump([r.to_dict() for r in records], f, indent=2)

    # ── Stage 2: Chains ──

    def load_chains(self) -> list[ChainRecord]:
        path = self.cwe_dir / "stage3_codeql" / "chains.json"
        if not path.exists():
            return []
        with open(path) as f:
            return [ChainRecord.from_dict(d) for d in json.load(f)]

    def save_chains(self, records: list[ChainRecord]) -> None:
        path = self.cwe_dir / "stage3_codeql" / "chains.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump([r.to_dict() for r in records], f, indent=2)

    # ── Stage 3: LLM analysis results ──



    # ── Stage 4: Verification ──

    def save_enclosing_decls(self, decls: dict) -> None:
        """Persist function/class location maps (one per project, shared across CWEs).

        The data is written to the project-level (CWE-agnostic) directory
        so it can be reused by all CWE runs for the same project.
        """
        path = self.common_dir / "enclosing_decls.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(decls, indent=2))

    def load_enclosing_decls(self) -> dict:
        """Load function/class location maps.

        Returns
        -------
        dict with keys ``\"functions\"`` and ``\"classes\"``, or empty dict
        if no declaration data has been extracted yet.
        """
        path = self.common_dir / "enclosing_decls.json"
        if not path.exists():
            return {"functions": [], "classes": []}
        return json.loads(path.read_text())

    def load_verifications(self) -> list[VerificationRecord]:
        path = self.cwe_dir / "stage5_verify" / "verify.json"
        if not path.exists():
            return []
        with open(path) as f:
            return [VerificationRecord.from_dict(d) for d in json.load(f)]

    def save_verifications(self, records: list[VerificationRecord]) -> None:
        path = self.cwe_dir / "stage5_verify" / "verify.json"

        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump([r.to_dict() for r in records], f, indent=2)

    def save_verification_environments(
        self, records,
    ) -> None:
        """Persist container environment records to env.json."""
        path = self.cwe_dir / "stage5_verify" / "env.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump([r.to_dict() for r in records], f, indent=2)

    def load_verification_environments(self):
        """Load container environment records from env.json."""
        path = self.cwe_dir / "stage5_verify" / "env.json"
        if not path.exists():
            return []
        with open(path) as f:
            return [VerificationEnvironmentRecord.from_dict(d) for d in json.load(f)]

# Stage 5: Verification environment records

class VerificationEnvironmentRecord:
    """Metadata for a stopped container, enabling manual reproduction."""

    def __init__(
        self,
        chain_id: str,
        container_id: str | None = None,
        container_name: str | None = None,
        image: str = "",
        ports: dict | None = None,
        volumes: list[dict] | None = None,
        verification_mode: str = "",
        started_at: str = "",
        stopped_at: str = "",
        resume_command: str = "",
        poc_command: str = "",
        record_id: str | None = None,
    ):
        self.chain_id = chain_id
        self.container_id = container_id
        self.container_name = container_name
        self.image = image
        self.ports = ports or {}
        self.volumes = volumes or []
        self.verification_mode = verification_mode
        self.started_at = started_at
        self.stopped_at = stopped_at
        self.resume_command = resume_command
        self.poc_command = poc_command
        self.id = record_id or _new_id()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "chain_id": self.chain_id,
            "container_id": self.container_id,
            "container_name": self.container_name,
            "image": self.image,
            "ports": self.ports,
            "volumes": self.volumes,
            "verification_mode": self.verification_mode,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "resume_command": self.resume_command,
            "poc_command": self.poc_command,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "VerificationEnvironmentRecord":
        return cls(
            chain_id=d["chain_id"],
            container_id=d.get("container_id"),
            container_name=d.get("container_name"),
            image=d.get("image", ""),
            ports=d.get("ports", {}),
            volumes=d.get("volumes", []),
            verification_mode=d.get("verification_mode", ""),
            started_at=d.get("started_at", ""),
            stopped_at=d.get("stopped_at", ""),
            resume_command=d.get("resume_command", ""),
            poc_command=d.get("poc_command", ""),
            record_id=d.get("id"),
        )
