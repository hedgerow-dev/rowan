"""The frozen v2 finding and evidence schema.

Every analyzer emits these models and every output format is a view of them.
Two promises are enforced here rather than by convention:

* Same input, same output, byte for byte. Findings and coverage are put in a
  canonical order when a ScanResult is built, ids are content fingerprints,
  and nothing time- or machine-dependent (timestamps, absolute paths) exists
  in the model.
* No High or Critical without computed proof. Severity is derived from the
  evidence tier and the assumptions made; callers cannot set it.

The ``exploit-confirmed`` tier is never produced by a scan: a validator that
proved the finding live (ai-red's ``validate --annotate``) sets it, and it is
only accepted with a ``confirmed`` validation record attached.
"""

import hashlib
import json
import re
from collections.abc import Iterable
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_serializer, model_validator


class SourceKind(str, Enum):
    http_input = "http_input"
    tool_param = "tool_param"
    llm_output = "llm_output"
    file = "file"
    config = "config"
    store = "store"
    # Not attacker input: a predictable generator (random, uuid1) whose output an
    # attacker can guess, so a secret made from it is the weakness.
    weak_random = "weak_random"
    # Not attacker input either: the details of a caught exception, or a password,
    # key or token the app holds. Each is the weakness when it reaches the wrong
    # place (a response, a log).
    exception = "exception"
    credential = "credential"


class EvidenceTier(str, Enum):
    taint_flow = "taint-flow"
    artifact_verified = "artifact-verified"
    pattern_only = "pattern-only"
    # Set by a validator that proved the taint flow live, never by a scan.
    exploit_confirmed = "exploit-confirmed"


# Tiers whose flow is a computed source-to-sink path.
FLOW_TIERS = frozenset({EvidenceTier.taint_flow, EvidenceTier.exploit_confirmed})


class StepKind(str, Enum):
    source = "source"
    propagate = "propagate"
    sanitizer = "sanitizer"
    sink = "sink"


class Severity(str, Enum):
    """Ordered from least to most severe; comparisons follow that order, not
    the alphabetical order of the values."""

    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    def __lt__(self, other):
        return self.rank < Severity(other).rank

    def __le__(self, other):
        return self.rank <= Severity(other).rank

    def __gt__(self, other):
        return self.rank > Severity(other).rank

    def __ge__(self, other):
        return self.rank >= Severity(other).rank


_SEVERITY_ORDER = list(Severity)


def _check_repo_path(path: str) -> str:
    """Accept only a repo-relative POSIX path that stays inside the repo."""
    if not path or "\\" in path or path.startswith("/") or (len(path) > 1 and path[1] == ":"):
        raise ValueError(f"path must be repo-relative POSIX, got {path!r}")
    if ".." in PurePosixPath(path).parts:
        raise ValueError(f"path must not leave the repo, got {path!r}")
    return path


RepoPath = Annotated[str, AfterValidator(_check_repo_path)]
Line = Annotated[int, Field(ge=1)]
Count = Annotated[int, Field(ge=0)]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FlowStep(_Frozen):
    file: RepoPath
    line: Line
    column: Line | None = None
    snippet: str
    kind: StepKind
    note: str | None = None


class Assumption(_Frozen):
    """Something the analyzer took on trust, e.g. kind "name-match-call"."""

    kind: str
    file: RepoPath
    line: Line
    detail: str


def derive_severity(base: Severity, tier: EvidenceTier, n_assumptions: int) -> Severity:
    """Return the severity a finding has earned from its evidence.

    Each assumption lowers severity one level, with a floor of info. Pattern-only
    evidence is then capped at medium, so high and critical need taint-flow or
    artifact-verified evidence. The result never exceeds the rule's base.
    Exploit-confirmed evidence keeps the base: the live run showed the path the
    assumptions guessed at exists.
    """
    if n_assumptions < 0:
        raise ValueError("n_assumptions must be >= 0")
    if tier == EvidenceTier.exploit_confirmed:
        return Severity(base)
    rank = max(Severity(base).rank - n_assumptions, 0)
    if tier == EvidenceTier.pattern_only:
        rank = min(rank, Severity.medium.rank)
    return _SEVERITY_ORDER[rank]


# Folders whose code a project runs in development, CI or a reader's copy, not in what
# it ships: tests, examples and samples, demos, docs, scripts and benchmarks, named
# alone or with a suffix (sample-app, examples_v2). A folder named for one word inside
# another (latest, contest, docsgpt) is not one.
_UNSHIPPED_DIR = re.compile(
    r"(tests?|testing|__tests?__|e2e|examples?|samples?|demos?|docs?|scripts?|benchmarks?)"
    r"([-_.].*)?",
    re.IGNORECASE,
)
# Files named as tests by their language's own convention, wherever they sit.
_TEST_FILE = re.compile(
    r"test_.+\.py|.+_test\.(py|go)|conftest\.py|.+\.(test|spec)\.[cm]?[jt]sx?"
    r"|.+(?:Test|Tests)\.(?:java|kt)|.+[a-z0-9]IT\.java"
)


def unshipped(path: str) -> bool:
    """Whether a repo path is test, example, script or docs code: a folder on it is
    one of those, or the file is named as a test."""
    *dirs, name = path.split("/")
    return any(_UNSHIPPED_DIR.fullmatch(d) for d in dirs) or bool(_TEST_FILE.fullmatch(name))


def fingerprint(
    rule: str, sink_file: str, sink_snippet: str, source_kind: SourceKind | None
) -> str:
    """Return a 16 hex char sha256 identity for a finding.

    Built from the rule, the sink file, the sink snippet with whitespace
    collapsed, and the source kind. Line numbers are left out on purpose so the
    id survives code moving up or down the file.
    """
    snippet = " ".join(sink_snippet.split())
    kind = SourceKind(source_kind).value if source_kind is not None else ""
    material = "\0".join([rule, sink_file, snippet, kind])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class Validation(_Frozen):
    """One live validation of a finding, as a validator recorded it (ai-red's
    ledger row): its verdict, how it was reached, and which model, if any."""

    verdict: Annotated[str, Field(min_length=1)]
    level: str | None = None
    route: str | None = None
    model: str | None = None
    reason: str | None = None


class Entry(_Frozen):
    """How an attacker reaches a finding's source, for a validator to drive it
    (rowan2.entries): the route, MCP tool, or in-process agent tool that owns the
    source and the field the tainted value comes from. One per place the route is
    mounted."""

    kind: Literal["http", "mcp", "agent"]
    framework: str
    methods: list[str] = Field(
        default_factory=list, description="HTTP: empty when the route's methods are not known."
    )
    path: str | None = Field(
        default=None,
        description="HTTP: the full path, prefixes included, in the framework's own syntax.",
    )
    tool: str | None = Field(
        default=None, description="MCP or agent: the tool name the server or model sees."
    )
    field: str | None = Field(
        default=None, description="The request field or tool argument, when the flow shows which."
    )
    location: str | None = Field(
        default=None,
        description="form, query, json, path, header or cookie; arguments for an MCP or agent tool.",
    )
    required_fields: dict[str, str] = Field(
        default_factory=dict,
        description="HTTP: required fields of a JSON body model (field name to simple type), when known.",
    )

    @model_validator(mode="after")
    def _sort_required_fields(self):
        if self.required_fields:
            object.__setattr__(self, "required_fields", dict(sorted(self.required_fields.items())))
        return self

    @model_serializer(mode="wrap")
    def _drop_empty_required_fields(self, handler):
        data = handler(self)
        if not data.get("required_fields"):
            data.pop("required_fields", None)
        else:
            data["required_fields"] = dict(sorted(data["required_fields"].items()))
        return data


class Finding(_Frozen):
    """One result. `id` and `severity` are always computed; values passed in
    for them are ignored, so a loaded document is re-derived, not trusted."""

    id: str = ""
    rule: Annotated[str, Field(min_length=1)]
    cwe: Annotated[str, Field(pattern=r"^CWE-[0-9]+$")]
    base_severity: Severity
    severity: Severity = Severity.info
    evidence_tier: EvidenceTier
    source_kind: SourceKind | None = None
    flow: Annotated[list[FlowStep], Field(min_length=1)]
    assumptions: list[Assumption] = []
    sanitizers_seen: list[str] = []
    message: str
    validation: list[Validation] = Field(
        default=[],
        description="Live validations a validator attached; absent from a plain scan's output.",
    )
    entries: list[Entry] = Field(
        default=[],
        description="How an attacker reaches the source (rowan2.entries); absent when not known.",
    )

    @property
    def sink(self) -> FlowStep:
        return self.flow[-1]

    @property
    def in_unshipped_code(self) -> bool:
        """Every file on the flow is test, example, script or docs code (unshipped), so
        severity is capped at low: the flow runs in development, CI or a reader's copy,
        not in what the project ships. One shipped file on it keeps the full rating."""
        return all(unshipped(step.file) for step in self.flow)

    @model_validator(mode="after")
    def _derive(self):
        if self.sink.kind != StepKind.sink:
            raise ValueError("the last flow step must be the sink")
        if self.evidence_tier in FLOW_TIERS and self.source_kind is None:
            raise ValueError(f"{self.evidence_tier.value} findings need a source_kind")
        if self.evidence_tier == EvidenceTier.exploit_confirmed and not any(
            v.verdict == "confirmed" for v in self.validation
        ):
            raise ValueError("exploit-confirmed findings need a confirmed validation record")
        derived = {
            "id": fingerprint(self.rule, self.sink.file, self.sink.snippet, self.source_kind),
            "severity": min(
                derive_severity(self.base_severity, self.evidence_tier, len(self.assumptions)),
                Severity.low if self.in_unshipped_code else Severity.critical,
            ),
            "assumptions": sorted(
                self.assumptions, key=lambda a: (a.file, a.line, a.kind, a.detail)
            ),
            "sanitizers_seen": sorted(set(self.sanitizers_seen)),
        }
        # The model is frozen for callers; the validator is the one writer.
        for name, value in derived.items():
            object.__setattr__(self, name, value)
        return self

    @model_serializer(mode="wrap")
    def _drop_empty_lists(self, handler):
        # No empty "validation" or "entries" key: they appear only when they say something.
        data = handler(self)
        for key in ("validation", "entries"):
            if not data.get(key):
                data.pop(key, None)
        return data


class LanguageCoverage(_Frozen):
    """What one language's analysis could and could not see."""

    files_parsed: Count
    files_failed: Count
    calls_unresolved: Count
    bounds_hit: Count
    failed_files: list[RepoPath] = []
    unmodelled_packages: dict[str, Count] = Field(
        default={},
        description="Python only: third-party packages the files import that no source, "
        "sink or sanitizer spec names, each with the number of files importing it. "
        "A flow through one of them is not seen.",
    )
    runs_timed_out: Count = Field(
        default=0,
        description="Cross-file Opengrep runs that hit the time limit or failed. Each "
        "drops the step it was for, which can be a whole round of the walk, so findings "
        "through calls may be missing. The steps they drop are in bounds_hit too.",
    )
    skipped_reason: str | None = Field(
        default=None,
        description="Why this coverage entry was intentionally not analyzed (for example "
        "'offline_network_disabled' when --sca was omitted), rather than failing to parse.",
    )

    @model_validator(mode="after")
    def _sort(self):
        object.__setattr__(self, "failed_files", sorted(self.failed_files))
        object.__setattr__(
            self, "unmodelled_packages", dict(sorted(self.unmodelled_packages.items()))
        )
        return self

    @model_serializer(mode="wrap")
    def _drop_empty_skipped_reason(self, handler):
        data = handler(self)
        if data.get("skipped_reason") is None:
            data.pop("skipped_reason", None)
        return data


def _sort_key(f: Finding) -> tuple:
    return (f.sink.file, f.sink.line, f.rule, f.id)


class GuardedSink(_Frozen):
    """A taint flow suppressed by a dominating security guard.

    Emitted on ScanResult.guarded_sinks as a verification surface for live
    validators (such as ai-red) and manual reviewers without adding SAST
    findings. Absent from JSON when empty."""

    id: str = ""
    rule: Annotated[str, Field(min_length=1)]
    cwe: Annotated[str, Field(pattern=r"^CWE-[0-9]+$")]
    source_kind: SourceKind | None = None
    sink: FlowStep
    guard_file: RepoPath
    guard_line: Line
    guard_kind: Annotated[str, Field(min_length=1)]
    entries: list[Entry] = Field(
        default=[],
        description="How an attacker reaches the source (rowan2.entries); absent when not known.",
    )

    @model_validator(mode="after")
    def _derive(self):
        if self.sink.kind != StepKind.sink:
            raise ValueError("guarded_sinks.sink must have kind='sink'")
        object.__setattr__(
            self,
            "id",
            fingerprint(self.rule, self.sink.file, self.sink.snippet, self.source_kind),
        )
        return self

    @model_serializer(mode="wrap")
    def _drop_empty_entries(self, handler):
        data = handler(self)
        if not data.get("entries"):
            data.pop("entries", None)
        return data


def _guarded_sort_key(g: GuardedSink) -> tuple:
    return (g.sink.file, g.sink.line, g.rule, g.guard_file, g.guard_line, g.guard_kind, g.id)


def _guarded_dedup_key(g: GuardedSink) -> tuple:
    return (
        g.sink.file,
        g.sink.line,
        g.sink.snippet,
        g.sink.note,
        g.rule,
        g.cwe,
        g.source_kind,
        g.guard_file,
        g.guard_line,
        g.guard_kind,
    )


def _assign_ids(items: list, sort_key) -> list:
    """Sort canonically and add -1, -2... suffixes to duplicate base fingerprints."""
    ordered = sorted(
        items,
        key=lambda item: (
            *sort_key(item),
            json.dumps(item.model_dump(mode="json"), sort_keys=True),
        ),
    )
    seen: dict[str, int] = {}
    out = []
    for item in ordered:
        base = item.id.split("-")[0]
        n = seen.get(base, 0)
        seen[base] = n + 1
        out.append(item.model_copy(update={"id": f"{base}-{n}" if n else base}))
    return sorted(out, key=sort_key)


class ScanResult(_Frozen):
    """A whole scan. Building one puts coverage and findings in canonical
    order and makes finding ids unique with occurrence suffixes."""

    engine_version: str
    rules_version: str
    input_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    coverage: dict[str, LanguageCoverage] = {}
    findings: list[Finding] = []
    guarded_sinks: list[GuardedSink] = Field(
        default=[],
        description="Taint flows suppressed by a security guard (rowan2.guards); absent when empty.",
    )

    @model_validator(mode="after")
    def _canonicalize(self):
        # Order duplicates by line (ties broken by full content), then give
        # the first occurrence the bare fingerprint and later ones -1, -2...
        object.__setattr__(self, "findings", _assign_ids(self.findings, _sort_key))
        object.__setattr__(self, "coverage", dict(sorted(self.coverage.items())))

        merged: dict[tuple, tuple[GuardedSink, dict[str, Entry]]] = {}
        for g in sorted(
            self.guarded_sinks, key=lambda x: (x.sink.column is None, x.sink.column or 0)
        ):
            key = _guarded_dedup_key(g)
            if key not in merged:
                merged[key] = (g, {})
            entry_map = merged[key][1]
            for entry in g.entries:
                ekey = json.dumps(entry.model_dump(mode="json"), sort_keys=True)
                entry_map[ekey] = entry
        deduped = [
            g.model_copy(update={"entries": [entry_map[k] for k in sorted(entry_map)]})
            for g, entry_map in merged.values()
        ]
        object.__setattr__(self, "guarded_sinks", _assign_ids(deduped, _guarded_sort_key))
        return self

    @model_serializer(mode="wrap")
    def _drop_empty_guarded(self, handler):
        data = handler(self)
        if not data.get("guarded_sinks"):
            data.pop("guarded_sinks", None)
        return data


def hash_inputs(paths_and_bytes: Iterable[tuple[str, bytes | Path]]) -> str:
    """Return the sha256 hex of the scanned inputs.

    Hashes the sorted (repo-relative path, sha256 of content) pairs, so the
    result depends on what was scanned, not on walk order or where the repo
    sits on disk. Content given as a Path is read in chunks, so a file of any
    size is never held whole.
    """
    pairs = sorted((_check_repo_path(path), _sha256_hex(data)) for path, data in paths_and_bytes)
    digest = hashlib.sha256()
    for path, content_hash in pairs:
        digest.update(f"{path}\0{content_hash}\n".encode())
    return digest.hexdigest()


def _sha256_hex(data: bytes | Path) -> str:
    if isinstance(data, bytes):
        return hashlib.sha256(data).hexdigest()
    digest = hashlib.sha256()
    with open(data, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def to_canonical_json(result: ScanResult) -> str:
    """Serialize a scan as canonical JSON: sorted keys, 2-space indent,
    non-ASCII kept as UTF-8 text, trailing newline. Findings and coverage are
    already in canonical order because ScanResult enforces it."""
    doc = result.model_dump(mode="json")
    return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


_SARIF_LEVEL = {
    Severity.info: "note",
    Severity.low: "note",
    Severity.medium: "warning",
    Severity.high: "error",
    Severity.critical: "error",
}


def _sarif_location(step: FlowStep) -> dict:
    region: dict = {"startLine": step.line, "snippet": {"text": step.snippet}}
    if step.column is not None:
        region["startColumn"] = step.column
    return {"physicalLocation": {"artifactLocation": {"uri": step.file}, "region": region}}


def _reachability(f: Finding) -> str | None:
    """A dependency CVE finding's reachability as one word, from its rule, tier and the
    note rowan2.deps wrote (tests/v2/test_deps.py checks each against deps' own
    notes): traced (untrusted input reaches the vulnerable function), called, malicious
    (a known-malicious package), no_resolved_call (the vulnerable functions are known
    and no call the resolver resolved reaches them; an unresolved call may),
    dependency_may_call (the same, but other installed packages depend on the package,
    and their calls are not resolved), function_unknown (no vulnerable function is known), or not_checked (calls were not
    resolved, the ecosystem is not checked, or anything else). None for any other
    finding."""
    if f.rule.startswith("dep-taint."):
        return "traced"
    kind = f.rule.split(".", 1)[0]  # dep-<ecosystem>-vulnerable
    if not (kind.startswith("dep-") and kind.endswith("-vulnerable")):
        return None
    note = f.sink.note or ""
    if "known malicious package" in note:
        return "malicious"
    if ": calls " in note:
        return "called"
    if "; no resolved call in the repo reaches " in note:
        return "dependency_may_call"
    if "; no resolved call reaches " in note:
        return "no_resolved_call"
    if "CVE-specific function unknown" in note:
        return "function_unknown"
    return "not_checked"


def to_sarif(result: ScanResult) -> dict:
    """Return the scan as a SARIF 2.1.0 log.

    The fingerprint goes in partialFingerprints["rowan/v2"]; evidence tier,
    assumptions and the severity derivation go in result properties. Taint-flow
    findings carry their flow as a codeFlow. Any other finding's evidence is its
    sink's note (a dependency's "calls X, a vulnerable function" or "no resolved
    call reaches X"), so it goes in the message, on the location and in
    properties.reason, where a viewer without codeFlows still shows it. A dependency
    CVE finding also has properties.reachability (_reachability), the reason as a
    word a program can read. Output order follows the ScanResult's canonical order,
    so it is deterministic too.
    """
    rule_ids = sorted({f.rule for f in result.findings})
    cwe_by_rule = {f.rule: f.cwe for f in result.findings}
    results = []
    for f in result.findings:
        res: dict = {
            "ruleId": f.rule,
            "ruleIndex": rule_ids.index(f.rule),
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [_sarif_location(f.sink)],
            "partialFingerprints": {"rowan/v2": f.id},
            "properties": {
                "severity": f.severity.value,
                "base_severity": f.base_severity.value,
                "evidence_tier": f.evidence_tier.value,
                "source_kind": f.source_kind.value if f.source_kind else None,
                "cwe": f.cwe,
                "assumptions": [a.model_dump(mode="json") for a in f.assumptions],
                "sanitizers_seen": f.sanitizers_seen,
            },
        }
        reason = f.sink.note
        if f.evidence_tier not in FLOW_TIERS and reason:
            res["message"]["text"] = f"{f.message}\n{reason}"
            res["locations"][0]["message"] = {"text": reason}
            res["properties"]["reason"] = reason
        reachability = _reachability(f)
        if reachability:
            res["properties"]["reachability"] = reachability
        if f.evidence_tier in FLOW_TIERS:
            steps = []
            for step in f.flow:
                location = _sarif_location(step)
                location["message"] = {"text": step.note or step.kind.value}
                steps.append({"location": location, "kinds": [step.kind.value]})
            res["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rowan",
                        "version": result.engine_version,
                        "rules": [
                            {"id": rid, "properties": {"tags": [cwe_by_rule[rid]]}}
                            for rid in rule_ids
                        ],
                    }
                },
                "properties": {
                    "rules_version": result.rules_version,
                    "input_hash": result.input_hash,
                    "coverage": {
                        lang: cov.model_dump(mode="json") for lang, cov in result.coverage.items()
                    },
                },
                "results": results,
            }
        ],
    }
