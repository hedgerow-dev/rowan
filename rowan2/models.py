"""Model files: v1's scanner (Hayward) behind the v2 schema.

Hayward does the analysis; nothing here reads a model's content. This module
finds model files under rowan2's discovery rules, runs Hayward on each one, and
maps what it reports onto v2 findings and a `models` coverage entry.

Evidence tier per rule (see _RULES): artifact-verified only where Hayward
resolved the dangerous thing from the file's structure and the loader reaches
it (a pickle global resolved to a denied callable, a parsed Keras Lambda layer,
an ONNX code op, a layout whose arithmetic overflows). Signature, substring and
argument-shape verdicts are pattern-only, which the schema caps at medium.
Hayward's "not fully read" results are coverage, not findings.
"""

import hashlib
import os
import re
import time
from pathlib import Path

import hayward

from rowan2 import __version__, opengrep
from rowan2.schema import (
    EvidenceTier,
    Finding,
    FlowStep,
    LanguageCoverage,
    ScanResult,
    Severity,
    StepKind,
    hash_inputs,
)

# Vendored from rowan/artifacts.py, Rowan v1 at 0.3.12 plus 59e859a and 7ae928c
# (MIT, Copyright (c) 2026 Hedgerow.dev).
# Every extension Hayward's own directory discovery reads, so a model file
# Hayward can analyse is never left out of Rowan's inventory.
# v1's tests/test_artifact_inventory.py fails if the two sets drift apart.
MODEL_ARTIFACT_EXTENSIONS: tuple[str, ...] = (
    ".pkl",
    ".pickle",
    ".pth",
    ".pt",
    ".ptl",
    ".ckpt",
    ".th",
    ".mar",
    ".nemo",
    ".safetensors",
    ".gguf",
    ".h5",
    ".hdf5",
    ".keras",
    ".onnx",
    ".pb",
    ".npy",
    ".npz",
    ".joblib",
    ".7z",
    ".tar",
    ".tflite",
    ".skops",
    ".pmml",
    ".bin",
    ".zip",
    ".json",
)


_NON_MODEL_JSON_NAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "tsconfig.json",
        "jsconfig.json",
        "composer.json",
        "deno.json",
        "turbo.json",
        "nx.json",
        "lerna.json",
        "vercel.json",
        "biome.json",
        "devcontainer.json",
        "launch.json",
        "settings.json",
        "tasks.json",
        "extensions.json",
        "manifest.json",
        "renovate.json",
        "pyrightconfig.json",
        "openapi.json",
        "swagger.json",
    }
)


def is_model_artifact(path: Path) -> bool:
    """Return whether a path suffix is accepted by model-file discovery."""

    # Preserve Path.rglob("*.ext") discovery semantics: direct scan_file()
    # accepts upper-case suffixes, but repository discovery historically did
    # not widen to them on case-sensitive filesystems.
    if path.suffix not in MODEL_ARTIFACT_EXTENSIONS:
        return False
    if path.suffix == ".json":
        lower = path.name.lower()
        if lower in _NON_MODEL_JSON_NAMES:
            return False
        if lower.startswith(("tsconfig.", "jsconfig.")) and lower.endswith(".json"):
            return False
    return True


VERIFIED = EvidenceTier.artifact_verified
PATTERN = EvidenceTier.pattern_only

# Hayward rule -> (v2 rule, evidence tier, CWE, metadata keys whose first
# non-empty value is the sink snippet). The CWE is Hayward's first one where it
# gives one.
_RULES: dict[str, tuple[str, EvidenceTier, str, tuple[str, ...]]] = {
    "MFV-PICKLE-001": ("model-pickle-denied-callable", VERIFIED, "CWE-502", ("denied_globals",)),
    "MFV-PICKLE-002": ("model-pickle-unparsed-signature", PATTERN, "CWE-502", ("signatures",)),
    "MFV-PICKLE-004": ("model-pickle-unknown-global", PATTERN, "CWE-502", ("unknown_globals",)),
    "MFV-PICKLE-005": (
        "model-pickle-suspicious-arguments",
        PATTERN,
        "CWE-502",
        ("unknown_globals",),
    ),
    "MFV-PICKLE-006": (
        "model-pickle-allowed-callable-misuse",
        PATTERN,
        "CWE-502",
        ("allowed_globals",),
    ),
    "MFV-PICKLE-007": (
        "model-pickle-memo-splice",
        PATTERN,
        "CWE-502",
        ("out_of_band_memo_indices",),
    ),
    # Tier decided per finding, see _nested_tier.
    "MFV-PICKLE-008": ("model-pickle-nested-payload", PATTERN, "CWE-502", ("nested_globals",)),
    "MFV-SKOPS-001": ("model-skops-denied-type", VERIFIED, "CWE-502", ("denied_types",)),
    "MFV-SKOPS-002": ("model-skops-loader-mismatch", VERIFIED, "CWE-502", ("inconsistencies",)),
    "MFV-SKOPS-003": (
        "model-skops-unknown-type",
        PATTERN,
        "CWE-502",
        ("unknown_types", "unknown_loaders"),
    ),
    "MFV-SKOPS-004": ("model-skops-embedded-pickle", PATTERN, "CWE-502", ("zip_member",)),
    "MFV-KERAS-001": ("model-keras-lambda-layer", VERIFIED, "CWE-502", ("lambda_layers",)),
    "MFV-KERAS-002": ("model-keras-unknown-layer", PATTERN, "CWE-502", ("unrecognized_classes",)),
    "MFV-ONNX-001": ("model-onnx-code-op", VERIFIED, "CWE-502", ("dangerous_ops",)),
    "MFV-ONNX-002": ("model-onnx-path-traversal", PATTERN, "CWE-22", ("traversal_paths",)),
    "MFV-ONNX-003": ("model-onnx-external-data-keys", VERIFIED, "CWE-502", ("unexpected_keys",)),
    "MFV-ONNX-004": ("model-onnx-remote-external-data", VERIFIED, "CWE-918", ("locations",)),
    "MFV-TF-001": ("model-tf-code-op", VERIFIED, "CWE-502", ("dangerous_ops",)),
    "MFV-GGUF-002": ("model-gguf-suspicious-metadata", PATTERN, "CWE-94", ("hits",)),
    "MFV-GGUF-003": ("model-gguf-template-injection", PATTERN, "CWE-94", ()),
    "MFV-GGUF-005": ("model-gguf-layout-overflow", VERIFIED, "CWE-787", ("layout_problems",)),
    "MFV-HF-001": ("model-hf-template-injection", PATTERN, "CWE-94", ()),
    "MFV-HF-002": ("model-hf-remote-code", PATTERN, "CWE-94", ("auto_map_targets",)),
    "MFV-ST-005": (
        "model-safetensors-suspicious-metadata",
        PATTERN,
        "CWE-94",
        ("suspicious_keys",),
    ),
    "MFV-ST-006": ("model-safetensors-layout-overflow", VERIFIED, "CWE-787", ("layout_problems",)),
    "MFV-TFLITE-001": ("model-tflite-layout-overflow", VERIFIED, "CWE-190", ("layout_problems",)),
    "MFV-TORCH-001": ("model-torch-source-present", PATTERN, "CWE-94", ("source_members",)),
    "MFV-TORCH-002": ("model-torch-package-exec", PATTERN, "CWE-94", ("source_member",)),
    "MFV-EXEC-001": ("model-embedded-executable", PATTERN, "CWE-506", ("embedded",)),
    "MFV-CONFUSE-001": ("model-format-confusion", PATTERN, "CWE-436", ("sniffed_format",)),
    "MFV-ARCHIVE-001": ("model-archive-unsafe-name", VERIFIED, "CWE-22", ("unsafe_members",)),
    "MFV-ARCHIVE-002": ("model-archive-unsafe-link", VERIFIED, "CWE-22", ("unsafe_links",)),
    "MFV-NPZ-001": ("model-npz-unsafe-container", PATTERN, "CWE-22", ("problems",)),
    "MFV-PMML-001": ("model-pmml-xxe", VERIFIED, "CWE-611", ("system_id",)),
    "MFV-PMML-002": ("model-pmml-code-function", PATTERN, "CWE-94", ("dangerous_functions",)),
}

# Results that mean the file was not fully read: corrupt, unsupported, or a cap
# stopped the walk. Hayward's own coverage set, plus its decompression caps and
# the "does not parse as this format" results, which are not findings in v2.
_COVERAGE_RULES = hayward.COVERAGE_RULE_IDS | {
    "MFV-PICKLE-003",
    "MFV-JOBLIB-002",
    "MFV-SKOPS-005",
    "MFV-ST-001",
    "MFV-ST-002",
    "MFV-ST-003",
    "MFV-ST-004",
    "MFV-GGUF-001",
}
# Hayward skip reasons that are a size, count or depth cap rather than bad input.
_BOUND_REASONS = frozenset(
    {
        "oversized",
        "oversized_archive",
        "oversized_member",
        "oversized_decompressed",
        "member_cap",
        "source_budget",
        "source_size",
        "extraction_quota",
        "archive_depth",
        "excessive_listing",
        "excessive_members",
        "pickle_walk_budget",
        "gguf_metadata_window",
    }
)
_MEMBER_KEYS = ("zip_member", "tar_member", "7z_member")
_NON_MODEL_ARCHIVE_MEMBER_EXTS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".css",
        ".scss",
        ".html",
        ".htm",
        ".xml",
        ".svg",
        ".md",
        ".txt",
        ".rst",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".sh",
        ".bash",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".h",
        ".cpp",
        ".rb",
        ".php",
        ".sql",
        ".tf",
        ".tfvars",
        ".lock",
    }
)
_SSTI_HIT = re.compile(r"construct \('(.+?)'\) inside")
_MAX_SNIPPET = 200

ENGINE_VERSION = f"rowan2 {__version__}; hayward {hayward.__version__}"
RULES_VERSION = f"hayward {hayward.__version__}"


def discover_models(target: Path) -> list[str]:
    """Sorted repo-relative paths of the model files under `target`, chosen by
    v1's classifier and skipped by the same rules as rowan2.opengrep.discover."""
    root_skip = opengrep.root_skip_dirs(target)
    files = []
    for dirpath, dirnames, filenames in os.walk(target):  # does not follow symlinks
        here = Path(dirpath)
        skip = opengrep.SKIP_DIRS | root_skip if here == target else opengrep.SKIP_DIRS
        dirnames[:] = [
            d
            for d in dirnames
            # os.path.exists: Path.exists raises on a directory it may not search
            if not (
                d.startswith(".")
                or d in skip
                or os.path.exists(here / d / "pyvenv.cfg")
                or opengrep.is_excluded((here / d).relative_to(target).as_posix())
            )
        ]
        for name in filenames:
            path = here / name
            if opengrep.is_excluded(path.relative_to(target).as_posix()):
                continue
            if name.startswith(".") or not is_model_artifact(path):
                continue
            if path.is_file() and not path.is_symlink():
                files.append(path.relative_to(target).as_posix())
    return sorted(files)


def _root_and_files(path: Path) -> tuple[Path, list[str]]:
    # A file named directly is scanned whatever its extension; Hayward decides
    # by content, as it does for any path it is handed. A symlink is not followed.
    raw = Path(path)
    if raw.is_symlink():
        return raw.parent.resolve(), []
    target = raw.resolve()
    if target.is_file():
        return target.parent, [target.name]
    return target, discover_models(target)


def _is_non_model_archive_pickle(raw: hayward.Finding) -> bool:
    if not raw.rule_id.startswith("MFV-PICKLE-"):
        return False
    for key in _MEMBER_KEYS:
        member = raw.metadata.get(key)
        if (
            isinstance(member, str)
            and Path(member).suffix.lower() in _NON_MODEL_ARCHIVE_MEMBER_EXTS
        ):
            return True
    return False


def scan_models(
    path: Path, *, deadline: float | None = None
) -> tuple[list[Finding], LanguageCoverage]:
    """Scan one model file, or every model file under a directory."""
    return _scan(*_root_and_files(path), deadline=deadline)


def _scan(
    root: Path,
    files: list[str],
    *,
    deadline: float | None = None,
) -> tuple[list[Finding], LanguageCoverage]:
    scanner = hayward.ModelFileScanner()
    findings: list[Finding] = []
    failed: dict[str, bool] = {}  # path -> a bound was hit
    for idx, rel in enumerate(files):
        if deadline is not None and time.monotonic() >= deadline:
            for remaining_rel in files[idx:]:
                failed[remaining_rel] = True
            break
        for raw in scanner.scan_file(root / rel):
            if _is_non_model_archive_pickle(raw):
                continue
            gap = _gap(raw)
            if gap is None:
                findings.append(_finding(raw, rel))
            else:
                failed[rel] = failed.get(rel, False) or gap == "bound"
    coverage = LanguageCoverage(
        files_parsed=len(files) - len(failed),
        files_failed=len(failed),
        calls_unresolved=0,
        bounds_hit=sum(failed.values()),
        failed_files=list(failed),
    )
    return findings, coverage


def check_model(path: Path) -> ScanResult:
    """A whole ScanResult for one model file (or a directory of them)."""
    root, files = _root_and_files(path)
    findings, coverage = _scan(root, files)
    return ScanResult(
        engine_version=ENGINE_VERSION,
        rules_version=RULES_VERSION,
        input_hash=hash_inputs((rel, _file_digest(root / rel)) for rel in files),
        coverage={"models": coverage},
        findings=findings,
    )


def _file_digest(path: Path) -> bytes:
    # Model files run to gigabytes, so the content is hashed in chunks and the
    # digest stands in for the bytes: still a function of the content only.
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.digest()


def _gap(raw: hayward.Finding) -> str | None:
    """None for a finding, else "bound" or "failed" for a coverage result."""
    if raw.rule_id not in _COVERAGE_RULES:
        return None
    return "bound" if raw.metadata.get("skipped_reason") in _BOUND_REASONS else "failed"


def _finding(raw: hayward.Finding, rel: str) -> Finding:
    v1 = raw.rule_id
    if v1 in _RULES:
        rule, tier, cwe, keys = _RULES[v1]
    else:
        # A rule newer than this table: reported, never with more than pattern evidence.
        rule = "model-" + v1.lower().removeprefix("mfv-")
        tier, keys = PATTERN, ()
        cwe_id = str(raw.cwe_ids[0]).removeprefix("CWE-") if raw.cwe_ids else "20"
        cwe = f"CWE-{cwe_id}"
    if v1 == "MFV-PICKLE-008":
        tier = _nested_tier(raw)
    note = f"hayward {v1}"
    member = next((raw.metadata[k] for k in _MEMBER_KEYS if raw.metadata.get(k)), None)
    if member:
        note += f"; archive member {member}"
    sink = FlowStep(file=rel, line=1, snippet=_snippet(raw, keys), kind=StepKind.sink, note=note)
    return Finding(
        rule=rule,
        cwe=cwe,
        base_severity=Severity(raw.severity.value),
        evidence_tier=tier,
        source_kind=None,
        flow=[sink],
        message=raw.message,
    )


def _nested_tier(raw: hayward.Finding) -> EvidenceTier:
    # Each entry is a denied global the inner stream resolves to, or a call
    # convicted only by its arguments, written "call(...) [reason]".
    entries = raw.metadata.get("nested_globals", [])
    return VERIFIED if any(" [" not in entry for entry in entries) else PATTERN


def _snippet(raw: hayward.Finding, keys: tuple[str, ...]) -> str:
    """The resolved callable, op or value the finding is about."""
    for key in keys:
        value = raw.metadata.get(key)
        if isinstance(value, list):
            value = ", ".join(str(v) for v in value)
        if value:
            return str(value)[:_MAX_SNIPPET]
    hit = _SSTI_HIT.search(raw.message)
    if hit:
        return hit.group(1)
    # Fall back to the message's first sentence, without the archive-member label.
    text = re.sub(r"^\[[^\]]*\] ", "", raw.message)
    return text.split(". ")[0][:_MAX_SNIPPET]
