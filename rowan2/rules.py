"""Bug-class rule specs and the Opengrep taint rules generated from them.

The specs in specs/ are the single source of truth: sources.yaml and
sanitizers.yaml are shared, and each specs/classes/<class>.yaml names its
sinks and fixtures. `generate` emits one Opengrep taint rule per
(class, source kind) with id `<class-id>.<source_kind>`, so every result's
source kind is known from the rule that produced it. Each specs/checks/<check>.yaml
is a setting check instead: one Opengrep search rule, no source, whose results are
pattern-only findings (medium at most).
"""

import re
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from rowan2.schema import Severity, SourceKind
from rowan2.stores import Store, load_stores

RULES_DIR = Path(__file__).resolve().parent / "specs"
# Spec language -> the Opengrep languages a rule in it runs as. TypeScript specs run on
# JavaScript too: the sources and sinks are the same libraries, and Opengrep parses
# both with one grammar. (A rule listing only `typescript` is not run on .js files.)
OPENGREP_LANGUAGES = {
    "python": ("python",),
    "typescript": ("typescript", "javascript"),
    "go": ("go",),
    "java": ("java",),
    "kotlin": ("kotlin",),
}

# Calls that put a value into a container. Opengrep carries taint through an
# assignment (`d[k] = x`) but not through a method that changes its receiver, so
# `parts.append(x)` left parts clean and a flow through a list, a buffer or a dict built
# up step by step ended there. Each entry copies taint from the argument to the
# receiver, in every taint rule of the language. Left out on purpose: `.add`
# (session.add(row) would taint the database session and all that is read through it)
# and `.write` (a file handle is not its contents).
PROPAGATORS: dict[str, tuple[dict[str, str], ...]] = {
    "python": tuple(
        {"pattern": pattern, "from": "$X", "to": "$L"}
        for pattern in (
            "$L.append($X)",
            "$L.appendleft($X)",
            "$L.extend($X)",
            "$L.extendleft($X)",
            "$L.insert($I, $X)",
            "$L.setdefault($K, $X)",
            "$L.update($X)",
            "$L.update(..., $K=$X, ...)",
        )
    ),
}

# Options on every taint rule. Safe indexes: `d[k]` is tainted when `d` is, not when only
# `k` is. A key picks which stored value comes back, so a user choosing an entry of the
# operator's config (`CONF[name]["url"]`) does not choose the URL. A tainted container
# (`request.json["url"]`, `parts[0]`) and a sink on the key itself are unaffected.
TAINT_OPTIONS: dict[str, bool] = {"taint_assume_safe_indexes": True}

Text = Annotated[str, Field(min_length=1)]
Id = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]*$")]
# One entry of an Opengrep pattern list, such as {"pattern": "..."} or
# {"patterns": [...]}, copied into the generated rule verbatim.
Pattern = Annotated[dict[str, Any], Field(min_length=1)]


class _NoAliasDumper(yaml.SafeDumper):
    """Write shared patterns out in full instead of as YAML &anchors."""

    def ignore_aliases(self, data):
        return True


class _Spec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Provenance(_Spec):
    upstream: Text
    license: Literal["MIT", "Apache-2.0"]
    url: Text


class Source(_Spec):
    id: Id
    kind: SourceKind
    language: Text
    reason: Text
    opengrep: Pattern
    # What a flow from this source takes on trust about who chooses its value, when that
    # depends on how the program is run (a model name that is usually the operator's own
    # flag). Each flow from it then carries it as an assumption, one level down.
    assumes: Text | None = None
    # Byte-level regex used to prefilter Python files before running Opengrep source search.
    prefilter: Text | None = None
    provenance: list[Provenance] = []

    @field_validator("prefilter")
    @classmethod
    def _validate_prefilter(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            re.compile(value.encode("utf-8"))
        except re.error as err:
            raise ValueError(f"invalid prefilter regex: {err}") from err
        return value


class Sanitizer(_Spec):
    id: Id
    language: Text
    clears: Annotated[list[Text], Field(min_length=1)]
    reason: Text
    opengrep: Pattern
    provenance: list[Provenance] = []


class Sink(_Spec):
    id: Id
    reason: Text
    opengrep: Pattern


class Pending(_Spec):
    """A vulnerable fixture the engine is known to miss, and why."""

    path: Text
    reason: Text


class Fixtures(_Spec):
    vulnerable: Annotated[list[Text], Field(min_length=1)]
    safe: Annotated[list[Text], Field(min_length=1)]
    pending: list[Pending] = []

    def paths(self) -> list[str]:
        return [*self.vulnerable, *self.safe, *(p.path for p in self.pending)]


class BugClass(_Spec):
    id: Id
    language: Text
    cwe: Annotated[str, Field(pattern=r"^CWE-[0-9]+$")]
    base_severity: Severity
    sink_class: Id
    # The source kinds this class pairs with. A file name fetched by tainted
    # id makes sense for deserialization, not as a path traversal source.
    source_kinds: Annotated[list[SourceKind], Field(min_length=1)]
    message: Text
    sinks: Annotated[list[Sink], Field(min_length=1)]
    fixtures: Fixtures
    provenance: list[Provenance] = []


class Check(_Spec):
    """A line that is wrong whatever the input reaching it, such as TLS verification
    turned off. Its fixtures mark each expected line `# expect: check`."""

    id: Id
    language: Text
    cwe: Annotated[str, Field(pattern=r"^CWE-[0-9]+$")]
    base_severity: Severity
    reason: Text
    message: Text
    opengrep: Pattern
    fixtures: Fixtures
    # Still being measured on real code: run only with `rowan scan --more-checks`.
    opt_in: bool = False
    provenance: list[Provenance] = []


class RuleSet(_Spec):
    sources: list[Source]
    sanitizers: list[Sanitizer]
    classes: list[BugClass]
    stores: list[Store] = []
    checks: list[Check] = []

    def rules(self) -> dict[str, tuple[BugClass, SourceKind]]:
        """Generated rule id -> (class, source kind), sorted by id."""
        out = {}
        for cls in self.classes:
            available = {s.kind for s in self.sources if s.language == cls.language}
            for kind in sorted(available & set(cls.source_kinds)):
                out[f"{cls.id}.{kind.value}"] = (cls, kind)
        return dict(sorted(out.items()))


def _read_yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_rules(
    root: Path = RULES_DIR, fixtures: Path | None = None, opt_in: bool = False
) -> RuleSet:
    """Load and validate the specs under `root`. Raises ValueError (pydantic's
    ValidationError is one) on any problem. Fixtures are not shipped, so their
    files are only checked when `fixtures` names the directory holding them. Checks
    marked opt_in are left out unless `opt_in` is true (`--more-checks`)."""
    ruleset = RuleSet(
        sources=_read_yaml(root / "sources.yaml")["sources"],
        sanitizers=_read_yaml(root / "sanitizers.yaml")["sanitizers"],
        classes=[_read_yaml(p) for p in sorted((root / "classes").glob("*.yaml"))],
        stores=load_stores(root / "stores.yaml"),
        checks=[_read_yaml(p) for p in sorted((root / "checks").glob("*.yaml"))],
    )

    ids = [s.id for s in ruleset.sources] + [s.id for s in ruleset.sanitizers]
    ids += [c.id for c in ruleset.classes] + [c.id for c in ruleset.checks]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate spec ids: {dupes}")

    sink_classes = {c.sink_class for c in ruleset.classes}
    for san in ruleset.sanitizers:
        unknown = sorted(set(san.clears) - sink_classes)
        if unknown:
            raise ValueError(f"sanitizer {san.id} clears unknown sink classes {unknown}")

    for cls in [*ruleset.classes, *ruleset.checks] if fixtures else []:
        missing = [p for p in cls.fixtures.paths() if not (fixtures / p).exists()]
        if missing:
            raise ValueError(f"class {cls.id} names missing fixtures {missing}")
    if not opt_in:
        ruleset = ruleset.model_copy(update={"checks": [c for c in ruleset.checks if not c.opt_in]})
    return ruleset


def generate(ruleset: RuleSet) -> str:
    """Return the Opengrep taint rules as YAML. Same specs, same bytes."""
    rules = []
    for rule_id, (cls, kind) in ruleset.rules().items():
        sources = sorted(
            (s for s in ruleset.sources if s.language == cls.language and s.kind == kind),
            key=lambda s: s.id,
        )
        sanitizers = sorted(
            (
                s
                for s in ruleset.sanitizers
                if s.language == cls.language and cls.sink_class in s.clears
            ),
            key=lambda s: s.id,
        )
        rule: dict[str, Any] = {
            "id": rule_id,
            "mode": "taint",
            "languages": list(OPENGREP_LANGUAGES[cls.language]),
            "severity": "ERROR",
            "message": cls.message.strip(),
            "metadata": {
                "cwe": cls.cwe,
                "rowan_rule": rule_id,
                "sources": [s.id for s in sources],
                "sanitizers": [s.id for s in sanitizers],
            },
            "pattern-sources": [s.opengrep for s in sources],
            "pattern-sinks": [s.opengrep for s in sorted(cls.sinks, key=lambda s: s.id)],
            "options": dict(TAINT_OPTIONS),
        }
        if sanitizers:
            rule["pattern-sanitizers"] = [s.opengrep for s in sanitizers]
        if cls.language in PROPAGATORS:
            rule["pattern-propagators"] = [dict(p) for p in PROPAGATORS[cls.language]]
        rules.append(rule)
    for check in sorted(ruleset.checks, key=lambda c: c.id):
        rules.append(
            {
                # The patterns first, so a spec's keys cannot replace the rule's own.
                **check.opengrep,
                "id": check.id,
                "languages": list(OPENGREP_LANGUAGES[check.language]),
                "severity": "WARNING",
                "message": check.message.strip(),
                "metadata": {"cwe": check.cwe, "rowan_rule": check.id, "rowan_check": True},
            }
        )
    return yaml.dump(
        {"rules": rules}, Dumper=_NoAliasDumper, sort_keys=True, allow_unicode=True, width=1000
    )
