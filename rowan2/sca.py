"""Manifest and lockfile parsers and the osv.dev client behind rowan2.deps.

Vendored from Rowan v1 at 0.3.12 plus 59e859a and 7ae928c (MIT, Copyright (c) 2026 Hedgerow.dev):
rowan/passes/sca.py cut to what rowan2.deps calls (SCAPass.extract_packages,
check_manifest, advisory, MANIFEST_LOCKFILES, MAX_DEP_FILE_BYTES, affected_for and
the parsers, file-safety checks and OSV client under them), the dependency-manifest
patterns of rowan/artifacts.py, and the Severity and Finding models of
rowan/core/findings.py cut to the fields used. Left behind: the pass framework
(run), EPSS, typosquatting, install hooks, phantom dependencies and reachability.
The code is otherwise unchanged."""

from __future__ import annotations

import io
import json
import logging
import math
import os
import re
import stat
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, ClassVar

import defusedxml
import defusedxml.ElementTree as ET  # noqa: N817 -- standard stdlib-matching alias
import httpx
import yaml

from rowan2 import cvss4
from rowan2.versions import (
    is_exact_version,
    nearest_fixed_version,
    spec_overlaps_vulnerable_intervals,
)

logger = logging.getLogger(__name__)

DEPENDENCY_MANIFEST_PATTERNS: tuple[str, ...] = (
    r"requirements.*\.txt$",
    r"pyproject\.toml$",
    r"Pipfile$",
    r"Pipfile\.lock$",
    r"poetry\.lock$",
    r"uv\.lock$",
    r"package\.json$",
    r"package-lock\.json$",
    r"npm-shrinkwrap\.json$",
    r"yarn\.lock$",
    r"pnpm-lock\.yaml$",
    r"pom\.xml$",
    r"packages\.config$",
    r"packages\.lock\.json$",
    r"[^/]+\.csproj$",
    r"build\.gradle$",
    r"build\.gradle\.kts$",
    r"libs\.versions\.toml$",
    r"go\.mod$",
    r"go\.work$",
    r"Cargo\.toml$",
    r"Cargo\.lock$",
    r"Gemfile$",
    r"Gemfile\.lock$",
    r"composer\.json$",
    r"composer\.lock$",
)

_DEPENDENCY_MANIFEST_REGEXES = tuple(
    re.compile(pattern, re.I) for pattern in DEPENDENCY_MANIFEST_PATTERNS
)


def is_dependency_manifest(path: Path) -> bool:
    """Return whether a path name is one of the supported SCA formats."""

    return any(regex.match(path.name) for regex in _DEPENDENCY_MANIFEST_REGEXES)


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    """A single vulnerability finding."""

    rule_id: str
    message: str
    severity: Severity
    file_path: str
    start_line: int
    confidence: float = 1.0
    metadata: dict[str, Any] = field(default_factory=dict)


# Batching cap for OSV.dev's querybatch endpoint -- keeps a single request
# from growing unbounded on large monorepos with many dependency files.
OSV_BATCH_CHUNK_SIZE = 1000

OSV_API = "https://api.osv.dev/v1/querybatch"
# querybatch returns only {id, modified} per vuln -- the rich fields
# (details, affected, aliases, severity) needed for advisory-derived
# reachability, EPSS aliasing, nearest-fix, range narrowing, and severity
# mapping live only on the full record, fetched per-id from this endpoint.
OSV_VULN_API = "https://api.osv.dev/v1/vulns"
OSV_MAX_RETRIES = 3
OSV_RETRY_DELAY = 2.0
OSV_HYDRATE_WORKERS = 8

# Fields that only appear on a full OSV vuln record, never on a bare
# querybatch {id, modified} entry -- their presence means an entry is already
# hydrated and needs no per-id fetch.
_OSV_RICH_FIELDS = ("details", "affected", "summary", "severity", "aliases")


def _vuln_is_hydrated(vuln: dict[str, Any]) -> bool:
    return any(vuln.get(field) for field in _OSV_RICH_FIELDS)


def affected_for(pkg: dict[str, Any], affected: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The advisory's `affected` entries for this package only (SC-09).

    One OSV advisory can list several packages (Go `foo` and `foo/v2`, or
    several ecosystems); their ranges and fixes must not apply to `pkg`.
    Falls back to the whole list when no entry names a package we can match.
    """

    def key(name: str, ecosystem: str) -> tuple[str, str]:
        name = name.lower()
        if ecosystem.lower() == "pypi":
            name = re.sub(r"[-_.]+", "-", name)
        return name, ecosystem.lower()

    wanted = key(str(pkg.get("name", "")), str(pkg.get("ecosystem", "")))
    scoped = [
        entry
        for entry in affected
        if key(
            str(entry.get("package", {}).get("name", "")),
            str(entry.get("package", {}).get("ecosystem", "")),
        )
        == wanted
    ]
    return scoped or affected


class SCAPass:
    # A dependency manifest this large is not a real lockfile; generous
    # enough to never reject a legitimate one (a large monorepo's
    # package-lock.json runs a few MB at most), but bounds the cost of a
    # planted multi-GB file (issue #227's "related, lower severity" item:
    # _read_text had no cap at all).
    MAX_DEP_FILE_BYTES = 50_000_000

    def __init__(
        self,
        osv_api_url: str = OSV_API,
        osv_vuln_url: str = OSV_VULN_API,
        scan_root: Path | None = None,
    ):
        self._osv_api_url = osv_api_url
        self._osv_vuln_url = osv_vuln_url
        self._vuln_cache: dict[str, dict[str, Any] | None] = {}
        # IDs whose rich advisory record could not be fetched.  Keep these
        # findings visible, but surface the incomplete enrichment to callers.
        self._hydration_failures: set[str] = set()
        # Upper bound for the gradle.properties walk in _gradle_properties,
        # and the boundary no file read by _read_text may leave.
        self._scan_root: Path | None = scan_root
        # Files _read_text refused to open: path -> reason.
        self._skipped_files: dict[str, str] = {}

    # Manifest -> lockfile names that pin exact resolved versions. When both
    # a manifest and one of its lockfiles are present in the same directory,
    # the manifest's loose version ranges add nothing but imprecise, often
    # already-patched duplicate findings -- the lockfile is authoritative.
    MANIFEST_LOCKFILES: ClassVar[dict[str, tuple[str, ...]]] = {
        "pyproject.toml": ("uv.lock", "poetry.lock"),
        "Pipfile": ("Pipfile.lock",),
        "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"),
        "Cargo.toml": ("Cargo.lock",),
        "Gemfile": ("Gemfile.lock",),
        "composer.json": ("composer.lock",),
        "packages.config": ("packages.lock.json",),
    }

    def workspace_members(self, lock: Path) -> set[str]:
        """The workspace members a root lockfile pins: crate names for Cargo.lock (its
        packages with no registry source), member folders for pnpm-lock.yaml
        (importers) and package-lock.json (packages). Empty for any other lockfile or
        one that does not parse."""
        content = self._read_text(lock)
        if content is None:
            return set()
        if lock.name == "Cargo.lock":
            data = self._load_toml(content) or {}
            return {
                str(p["name"])
                for p in data.get("package", [])
                if isinstance(p, dict) and "name" in p and "source" not in p
            }
        try:
            if lock.name == "pnpm-lock.yaml":
                members = (yaml.safe_load(content) or {}).get("importers")
            elif lock.name in ("package-lock.json", "npm-shrinkwrap.json"):
                members = json.loads(content).get("packages")
            else:
                return set()
        except (yaml.YAMLError, json.JSONDecodeError, AttributeError):
            return set()
        return {str(k) for k in members} if isinstance(members, dict) else set()

    def crate_name(self, manifest: Path) -> str | None:
        """[package].name of a Cargo.toml, or None."""
        content = self._read_text(manifest)
        package = (self._load_toml(content) or {}).get("package") if content else None
        return str(package["name"]) if isinstance(package, dict) and "name" in package else None

    def extract_packages(self, dep_file: Path) -> list[dict[str, str]]:
        """The packages a manifest or lockfile lists; [] when it lists none or
        does not parse."""
        return self._extract_packages(dep_file)

    def check_manifest(self, dep_file: Path) -> tuple[list[Finding], bool] | None:
        """The CVE findings for one manifest and whether every package and
        advisory was checked, or None when the manifest could not be parsed.
        Asks osv.dev about the packages it lists."""
        packages = self._extract_packages(dep_file)
        if not packages:
            content = self._read_text(dep_file)
            if content is not None and (
                not content.strip() or self._declares_no_dependencies(dep_file, content)
            ):
                return [], True
            return None
        for pkg in packages:
            pkg["source_file"] = str(dep_file)
        found, dropped = self._check_vulnerabilities(packages)
        # Advisories whose full record did not load keep their finding, with less detail.
        return found, not dropped and not self._hydration_failures

    def advisory(self, vuln_id: str) -> dict[str, Any] | None:
        """The full OSV record of an advisory check_manifest loaded, or None."""
        return self._vuln_cache.get(vuln_id)

    _BENIGN_REQ_OPTION_RE = re.compile(
        r"^(?:"
        r"(?:--(?:index-url|extra-index-url|find-links|trusted-host|only-binary|no-binary)|-[if])"
        r"(?:=|\s+)\S+"
        r"|--(?:prefer-binary|pre|no-index|require-hashes)"
        r")(?:\s+#.*)?$"
    )

    @staticmethod
    def _declares_no_dependencies(dep_file: Path, content: str | None) -> bool:
        """True when the manifest parsed cleanly and simply lists nothing to check.

        The parsers return ``[]`` for both "malformed" and "valid but empty", and
        only the former should degrade the scan. Called only after the parser
        found nothing, so a document that loads cleanly is by construction one
        with no dependencies to check. Covers the shapes seen on real repos:
        any JSON manifest that loads as an object but lists nothing (gogs'
        bare ``package.json``, bitwarden's ``packages.lock.json`` with an
        empty framework map), any TOML manifest or lockfile that parses cleanly
        with nothing extracted (config-only ``pyproject.toml``, workspace
        ``Cargo.toml``, empty ``uv.lock``/``poetry.lock``/``Cargo.lock``),
        any ``requirements*.txt`` whose non-empty lines are only comments or
        benign pip options (not includes, constraints, or editables like
        ``-r``, ``--requirement``, ``-c``, ``--constraint``, ``-e``, or
        ``--editable``), any XML
        manifest that parses but lists nothing (a BOM ``pom.xml`` with only
        ``dependencyManagement``, javalin-bom; a ``.csproj`` with only a
        ``FrameworkReference``, bitwarden), and a Gradle build file with
        no quoted ``group:artifact`` coordinate at all (ktor-samples: only
        version-catalog aliases, which are checked via libs.versions.toml).
        Other manifests and malformed files keep the conservative "unparsed"
        status.
        """
        if content is None:
            return False
        if dep_file.name in ("build.gradle", "build.gradle.kts"):
            return not SCAPass._GRADLE_COORDINATE_RE.search(content)
        if dep_file.suffix == ".toml" or dep_file.name in (
            "uv.lock",
            "poetry.lock",
            "Cargo.lock",
            "Pipfile",
        ):
            return isinstance(SCAPass._load_toml(content), dict)
        if dep_file.name.endswith(".txt") and "requirements" in dep_file.name.lower():
            return all(
                not stripped
                or stripped.startswith("#")
                or bool(SCAPass._BENIGN_REQ_OPTION_RE.match(stripped))
                for stripped in (
                    line.strip() for line in re.sub(r"\\\r?\n", " ", content).splitlines()
                )
            )
        if dep_file.suffix == ".json":
            try:
                return isinstance(json.loads(content), dict)
            except json.JSONDecodeError:
                return False
        if dep_file.suffix in (".xml", ".csproj", ".config"):
            try:
                ET.fromstring(content)
            except (ET.ParseError, defusedxml.DefusedXmlException):
                return False
            return True
        return False

    def _extract_packages(self, dep_file: Path) -> list[dict[str, str]]:
        name = dep_file.name

        if name.endswith(".txt") and "requirements" in name.lower():
            return self._parse_requirements_txt(dep_file)
        if name == "package.json":
            return self._parse_package_json(dep_file)
        if name == "pnpm-lock.yaml":
            return self._parse_pnpm_lock(dep_file)
        if name == "pyproject.toml":
            return self._parse_pyproject_toml(dep_file)
        if name == "Pipfile":
            return self._parse_pipfile(dep_file)
        if name == "Pipfile.lock":
            return self._parse_pipfile_lock(dep_file)
        if name == "poetry.lock":
            return self._parse_poetry_lock(dep_file)
        if name == "uv.lock":
            return self._parse_uv_lock(dep_file)
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            return self._parse_package_lock_json(dep_file)
        if name == "yarn.lock":
            return self._parse_yarn_lock(dep_file)
        if name == "go.mod":
            return self._parse_go_mod(dep_file)
        if name == "go.work":
            return self._parse_go_work(dep_file)
        if name == "Cargo.toml":
            return self._parse_cargo_toml(dep_file)
        if name == "Cargo.lock":
            return self._parse_cargo_lock(dep_file)
        if name in ("Gemfile", "Gemfile.lock"):
            return self._parse_gemfile(dep_file)
        if name == "pom.xml":
            return self._parse_pom_xml(dep_file)
        if name == "packages.config":
            return self._parse_packages_config(dep_file)
        if name == "packages.lock.json":
            return self._parse_packages_lock_json(dep_file)
        if name.endswith(".csproj"):
            return self._parse_csproj(dep_file)
        if name in ("build.gradle", "build.gradle.kts"):
            return self._parse_build_gradle(dep_file)
        if name == "libs.versions.toml":
            return self._parse_gradle_version_catalog(dep_file)
        if name in ("composer.json", "composer.lock"):
            return self._parse_composer(dep_file)

        logger.debug(
            "SCAPass: %s matched a dependency pattern but has no parser -- skipping", dep_file
        )
        return []

    def _parse_requirements_txt(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)  # honours MAX_DEP_FILE_BYTES (SC-11)
        if content is None:
            return packages
        try:
            # A line ending in `\` continues on the next, as pip reads it: hashed pins
            # (`--generate-hashes`) put each hash on a line of its own.
            for line in re.sub(r"\\\r?\n", " ", content).splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                # Inline comments, environment markers (`; python_version<'3.8'`)
                # and hash options (`--hash=sha256:...`) are not part of the version.
                line = line.split("#", 1)[0].split(";", 1)[0].split(" --", 1)[0].strip()
                match = re.match(r"^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*([><=!~]+.+)?$", line)
                if not match:
                    continue
                pkg_name = match.group(1).lower()
                version_spec = match.group(2)
                # Strip extras and normalize exact PEP 440 pins before they
                # reach OSV.  OSV expects `2.0`, not `==2.0`; extras are
                # distribution metadata, not part of the package identity.
                # Range specs are kept verbatim for the range-overlap check.
                version = version_spec.strip() if version_spec else "*"
                if version.startswith("=="):
                    version = version[2:].strip()
                packages.append(
                    {"name": pkg_name, "version": version, "ecosystem": "PyPI", "direct": True}
                )
        except OSError:
            pass
        return packages

    def _parse_package_json(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        try:
            content = self._read_text(file_path)  # honours MAX_DEP_FILE_BYTES (SC-11)
            data = json.loads(content) if content is not None else {}
            if not isinstance(data, dict):
                return packages
            for dep_type in ("dependencies", "devDependencies"):
                for name, version in data.get(dep_type, {}).items():
                    packages.append(
                        {"name": name, "version": str(version), "ecosystem": "npm", "direct": True}
                    )
        except (json.JSONDecodeError, OSError):
            pass
        return packages

    @staticmethod
    def _load_toml(content: str) -> dict[str, Any] | None:
        """Best-effort TOML load; returns None if no TOML library is available."""
        try:
            import tomllib
        except ImportError:
            try:
                import tomli as tomllib  # type: ignore[no-redef]
            except ImportError:
                return None
        try:
            return tomllib.loads(content)
        except Exception:
            return None

    def _read_text(self, file_path: Path) -> str | None:
        """Read one dependency file from the scanned repo, or None.

        Every file this pass opens comes through here, companion files
        included. It must be a regular file, reached without a symlink,
        inside the scan root and at most MAX_DEP_FILE_BYTES. Anything else
        is skipped and recorded in ``_skipped_files`` for the report: a FIFO
        or device hangs the read, and a symlink out of the repo (say
        gradle.properties -> ~/.gradle) would put host secrets into the
        report and the OSV query. A file that does not exist is silent.
        """
        if not os.path.lexists(file_path):
            return None
        # Check and open the same normalized path, so a ".." the check
        # resolved lexically cannot be re-resolved through a symlink.
        path = Path(os.path.abspath(file_path))
        reason = self._unsafe_path_reason(path)
        if reason is not None:
            self._skipped_files[str(file_path)] = reason
            return None
        try:
            # O_NOFOLLOW closes the race between the check above and the
            # open; O_NONBLOCK keeps a FIFO swapped in meanwhile from hanging.
            # Neither flag exists on Windows, which has no FIFOs to open.
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
        except OSError:
            self._skipped_files[str(file_path)] = "could not be opened safely"
            return None
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                self._skipped_files[str(file_path)] = "not a regular file"
                return None
            if info.st_size > self.MAX_DEP_FILE_BYTES:
                self._skipped_files[str(file_path)] = "over the size cap"
                return None
            raw = handle.read(self.MAX_DEP_FILE_BYTES + 1)
        if len(raw) > self.MAX_DEP_FILE_BYTES:
            self._skipped_files[str(file_path)] = "over the size cap"
            return None
        # Same decoding and newline handling as Path.read_text.
        return io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="ignore").read()

    def _unsafe_path_reason(self, path: Path) -> str | None:
        """Why the absolute, normalized ``path`` must not be opened, or None.

        Without a scan root (a parser called directly) only the final
        component is checked; the open itself refuses a symlink there.
        """
        if self._scan_root is None:
            return "a symlink" if path.is_symlink() else None
        root = Path(os.path.abspath(self._scan_root))
        root_real = Path(os.path.realpath(root))
        for base in (root, root_real):
            if path == base or base in path.parents:
                relative = path.relative_to(base)
                break
        else:
            return "outside the scan root"
        # Resolving changes nothing below the root only when no component
        # from the root down is a symlink (or a "..").
        if Path(os.path.realpath(path)) != root_real / relative:
            return "reached through a symlink"
        return None

    def _parse_pyproject_toml(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages

        data = self._load_toml(content)
        if data is not None:
            for dep in data.get("project", {}).get("dependencies", []):
                m = re.match(r"^([a-zA-Z0-9_.-]+)\s*(.*)$", dep)
                if m:
                    name, spec = m.group(1).lower(), m.group(2).strip()
                    packages.append(
                        {"name": name, "version": spec or "*", "ecosystem": "PyPI", "direct": True}
                    )
            # Poetry's own dependency table (`[tool.poetry.dependencies]`) is
            # a distinct, older-than-PEP-621 format most poetry projects
            # still use -- `project.dependencies` above is simply absent for
            # them, not empty as a matter of having no deps.
            for name, spec in (
                data.get("tool", {}).get("poetry", {}).get("dependencies", {}).items()
            ):
                if name.lower() == "python":
                    continue
                version = (
                    spec
                    if isinstance(spec, str)
                    else spec.get("version", "*")
                    if isinstance(spec, dict)
                    else "*"
                )
                packages.append(
                    {
                        "name": name.lower(),
                        "version": version or "*",
                        "ecosystem": "PyPI",
                        "direct": True,
                    }
                )
            return packages

        in_deps = False
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("dependencies"):
                in_deps = True
                continue
            if in_deps and stripped.startswith("["):
                break
            if in_deps:
                match = re.match(r'"([^"]+)"\s*', stripped)
                if match:
                    packages.append(
                        {
                            "name": match.group(1).lower(),
                            "version": "*",
                            "ecosystem": "PyPI",
                            "direct": True,
                        }
                    )
        return packages

    def _direct_pypi_names(self, dir_path: Path) -> set[str] | None:
        """Direct-dependency names from a companion pyproject.toml/Pipfile in
        the same directory as a Python lockfile -- returns None (unknown)
        when no companion manifest is found, so callers can fall back to
        treating every package as direct rather than mislabeling everything
        as transitive."""
        pyproject = dir_path / "pyproject.toml"
        if pyproject.exists():
            return {pkg["name"] for pkg in self._parse_pyproject_toml(pyproject)}
        pipfile = dir_path / "Pipfile"
        if pipfile.exists():
            return {pkg["name"] for pkg in self._parse_pipfile(pipfile)}
        return None

    def _parse_pipfile(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        data = self._load_toml(content)
        if data is None:
            return packages
        for section in ("packages", "dev-packages"):
            for name, spec in data.get(section, {}).items():
                version = (
                    spec
                    if isinstance(spec, str)
                    else spec.get("version", "*")
                    if isinstance(spec, dict)
                    else "*"
                )
                packages.append(
                    {
                        "name": name.lower(),
                        "version": version or "*",
                        "ecosystem": "PyPI",
                        "direct": True,
                    }
                )
        return packages

    def _parse_pipfile_lock(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return packages
        # Pipfile.lock doesn't record dependency edges, so a full transitive
        # chain isn't derivable -- but the companion Pipfile's own [packages]/
        # [dev-packages] names give an authoritative direct/transitive split.
        direct_names = self._direct_pypi_names(file_path.parent)
        for section in ("default", "develop"):
            for name, spec in data.get(section, {}).items():
                version = (
                    str(spec.get("version", "*")).lstrip("=") if isinstance(spec, dict) else "*"
                )
                direct = True if direct_names is None else name.lower() in direct_names
                packages.append(
                    {
                        "name": name.lower(),
                        "version": version or "*",
                        "ecosystem": "PyPI",
                        "direct": direct,
                    }
                )
        return packages

    def _parse_poetry_lock(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        data = self._load_toml(content)
        if data is None:
            return packages

        edges: dict[str, set[str]] = {}
        for pkg in data.get("package", []):
            name = pkg.get("name")
            if not name:
                continue
            # poetry.lock's [package.dependencies] is a {name: version_spec}
            # table -- the keys are this package's own direct dependencies.
            edges[name.lower()] = {dep.lower() for dep in pkg.get("dependencies", {})}
        # poetry.lock lists no root project; a path dependency is the repo's own code.
        own = {
            str(pkg.get("name", "")).lower()
            for pkg in data.get("package", [])
            if isinstance(pkg.get("source"), dict) and pkg["source"].get("type") == "directory"
        }
        required_by = self._required_by(edges, own)

        direct_names = self._direct_pypi_names(file_path.parent)
        chains = self._bfs_chains(direct_names, edges) if direct_names is not None else {}

        for pkg in data.get("package", []):
            name = pkg.get("name")
            if not name:
                continue
            key = name.lower()
            chain = chains.get(key)
            packages.append(
                {
                    "name": key,
                    "version": pkg.get("version", "*"),
                    "ecosystem": "PyPI",
                    "direct": True if direct_names is None else key in direct_names,
                    "chain": chain,
                    "required_by": required_by.get(key, []),
                }
            )
        return packages

    def _parse_uv_lock(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        data = self._load_toml(content)
        if data is None:
            return packages

        edges: dict[str, set[str]] = {}
        for pkg in data.get("package", []):
            name = pkg.get("name")
            if not name:
                continue
            # uv.lock's dependencies is a list of {name = "..."} tables,
            # unlike poetry.lock's {name: spec} table.
            edges[name.lower()] = {
                dep.get("name", "").lower()
                for dep in pkg.get("dependencies", [])
                if dep.get("name")
            }
        # The repo's own packages (the project, workspace members: an editable or
        # virtual source) are code Rowan scans; every other package is not.
        own = {
            str(pkg.get("name", "")).lower()
            for pkg in data.get("package", [])
            if isinstance(pkg.get("source"), dict) and {"editable", "virtual"} & set(pkg["source"])
        }
        # An extra a package was installed with is code that may call the dependency too.
        needs = {name: set(deps) for name, deps in edges.items()}
        for pkg in data.get("package", []):
            extras = pkg.get("optional-dependencies")
            if pkg.get("name") and isinstance(extras, dict):
                needs[pkg["name"].lower()].update(
                    str(dep.get("name", "")).lower()
                    for listed in extras.values()
                    if isinstance(listed, list)
                    for dep in listed
                    if isinstance(dep, dict) and dep.get("name")
                )
        required_by = self._required_by(needs, own)

        direct_names = self._direct_pypi_names(file_path.parent)
        chains = self._bfs_chains(direct_names, edges) if direct_names is not None else {}

        for pkg in data.get("package", []):
            name = pkg.get("name")
            if not name:
                continue
            key = name.lower()
            chain = chains.get(key)
            packages.append(
                {
                    "name": key,
                    "version": pkg.get("version", "*"),
                    "ecosystem": "PyPI",
                    "direct": True if direct_names is None else key in direct_names,
                    "chain": chain,
                    "required_by": required_by.get(key, []),
                }
            )
        return packages

    @staticmethod
    def _required_by(edges: dict[str, set[str]], own: set[str]) -> dict[str, list[str]]:
        """For each package, the sorted names of the lockfile's other packages that
        depend on it, leaving out the repo's own (`own`): code in those may call it
        where Rowan does not look."""
        out: dict[str, set[str]] = {}
        for name, deps in edges.items():
            if name in own:
                continue
            for dep in deps - {name}:
                out.setdefault(dep, set()).add(name)
        return {dep: sorted(names) for dep, names in out.items()}

    @staticmethod
    def _bfs_chains(
        direct_names: set[str] | None, edges: dict[str, set[str]]
    ) -> dict[str, list[str]]:
        """Shortest dependency chain from any direct dependency to each
        package reachable from it, via BFS over the lockfile's own
        declared package->dependency edges. A package this doesn't reach
        (not declared by any direct dep, transitively) is left absent --
        callers fall back to treating it as direct (best-effort per issue
        #80, rather than guessing an unfounded transitive label)."""
        from collections import deque

        if not direct_names:
            return {}
        chains: dict[str, list[str]] = {}
        queue: deque[str] = deque()
        for d in direct_names:
            if d not in chains:
                chains[d] = [d]
                queue.append(d)
        while queue:
            cur = queue.popleft()
            for nxt in edges.get(cur, ()):
                if nxt not in chains:
                    chains[nxt] = [*chains[cur], nxt]
                    queue.append(nxt)
        return chains

    def _parse_package_lock_json(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return packages

        # npm lockfile v2/v3: "packages" keyed by node_modules path (root is
        # "" -- the project itself, not a dependency). The path IS the real
        # install nesting chain: "node_modules/a/node_modules/b" means b is
        # only reachable via a, so it doubles as the dependency chain with
        # no separate graph/BFS needed.
        package_entries = data.get("packages", {})
        root_spec = package_entries.get("", {})
        direct_names = {
            name
            for section in ("dependencies", "devDependencies", "optionalDependencies")
            for name in root_spec.get(section, {})
        }
        direct_unknown = not any(
            section in root_spec
            for section in ("dependencies", "devDependencies", "optionalDependencies")
        )
        for path, spec in package_entries.items():
            if not path or not isinstance(spec, dict):
                continue
            chain = [seg.rstrip("/") for seg in path.split("node_modules/") if seg]
            name = spec.get("name") or (chain[-1] if chain else path.rsplit("node_modules/", 1)[-1])
            packages.append(
                {
                    "name": name,
                    "version": str(spec.get("version", "*")),
                    "ecosystem": "npm",
                    "direct": (len(chain) <= 1 if direct_unknown else name in direct_names),
                    "chain": chain or None,
                }
            )

        # npm lockfile v1: flat "dependencies" map -- no nesting/path info,
        # so direct/transitive can't be derived here.
        if not packages:
            package_json = file_path.parent / "package.json"
            direct_names: set[str] | None = None
            if package_json.exists():
                direct_names = {pkg["name"] for pkg in self._parse_package_json(package_json)}
            for name, spec in data.get("dependencies", {}).items():
                if isinstance(spec, dict):
                    packages.append(
                        {
                            "name": name,
                            "version": str(spec.get("version", "*")),
                            "ecosystem": "npm",
                            "direct": True if direct_names is None else name in direct_names,
                        }
                    )
        return packages

    def _parse_yarn_lock(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages

        # yarn.lock doesn't record dependency edges itself, so a full chain
        # isn't derivable here -- but the companion package.json's own
        # dependencies/devDependencies give an authoritative direct set.
        direct_names: set[str] | None = None
        package_json = file_path.parent / "package.json"
        if package_json.exists():
            direct_names = {pkg["name"] for pkg in self._parse_package_json(package_json)}

        pending_names: list[str] = []
        for line in content.splitlines():
            if line and not line[0].isspace() and line.rstrip().endswith(":"):
                # e.g. `foo@^1.0.0, foo@^1.2.0:` -- one or more selectors for
                # the same resolved package; take the first package name.
                entries = line.rstrip(":\n").split(", ")
                names = set()
                for entry in entries:
                    m = re.match(r'^"?(@?[^@"]+)@', entry)
                    if m:
                        names.add(m.group(1))
                pending_names = list(names)
            elif pending_names and line.strip().startswith("version"):
                m = re.search(r'"([^"]+)"', line)
                version = m.group(1) if m else "*"
                for name in pending_names:
                    direct = True if direct_names is None else name in direct_names
                    packages.append(
                        {"name": name, "version": version, "ecosystem": "npm", "direct": direct}
                    )
                pending_names = []
        return packages

    def _parse_pnpm_lock(self, file_path: Path) -> list[dict[str, str]]:
        """Extract resolved npm packages from pnpm lockfile v6/v9 shapes.

        pnpm stores resolved package identities under `packages` (v6) or
        `snapshots` (v9), using keys such as `/lodash@4.17.21` and
        `/@scope/pkg@1.2.3`.  Dependency edges are intentionally left to the
        lockfile's own resolver; this parser reports resolved inventory and
        marks packages direct when the companion package.json declares them.
        """
        content = self._read_text(file_path)
        if content is None:
            return []
        try:
            data = yaml.safe_load(content) or {}
        except yaml.YAMLError:
            return []
        package_json = file_path.parent / "package.json"
        direct_names = None
        if package_json.exists():
            direct_names = {p["name"] for p in self._parse_package_json(package_json)}
        packages: list[dict[str, str]] = []
        for section in ("packages", "snapshots"):
            for raw_key in data.get(section) or {}:
                key = str(raw_key).lstrip("/")
                match = re.match(r"^(@[^/]+/[^@]+|[^@/]+)@([^()]+)", key)
                if not match:
                    continue
                name, version = match.groups()
                packages.append(
                    {
                        "name": name,
                        "version": version,
                        "ecosystem": "npm",
                        "direct": True if direct_names is None else name in direct_names,
                    }
                )
            if packages:
                break
        return packages

    def _parse_go_mod(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages

        in_require_block = False
        requirements: list[tuple[str, str, bool]] = []
        replacements: dict[str, tuple[str, str | None]] = {}
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("replace ("):
                # Replacement blocks are handled below using the same syntax
                # as single-line directives; entering this block here keeps
                # the require parser from mistaking them for dependencies.
                continue
            if stripped.startswith("require ("):
                in_require_block = True
                continue
            if in_require_block and stripped == ")":
                in_require_block = False
                continue
            if in_require_block or stripped.startswith("require "):
                entry = stripped[len("require ") :] if stripped.startswith("require ") else stripped
                # go.mod marks each transitive requirement with a trailing
                # "// indirect" comment (Go's own module graph pruning
                # already resolves the full transitive set into this same
                # require block, unlike front-end lockfiles) -- an
                # authoritative direct/transitive split with no extra file
                # to cross-reference.
                is_indirect = "// indirect" in entry
                entry = entry.split("//")[0].strip()
                parts = entry.split()
                if len(parts) >= 2:
                    requirements.append((parts[0], parts[1], not is_indirect))
            if stripped.startswith("replace ") or ("=>" in stripped and not in_require_block):
                entry = stripped[len("replace ") :] if stripped.startswith("replace ") else stripped
                entry = entry.split("//")[0].strip()
                sides = [side.strip() for side in entry.split("=>", 1)]
                if len(sides) != 2:
                    continue
                old = sides[0].split()
                new = sides[1].split()
                if old and new:
                    # A local replacement (./fork or an absolute path) has
                    # no module version for OSV to query, so omit it.
                    replacements[old[0]] = (new[0], new[1] if len(new) > 1 else None)

        for name, version, direct in requirements:
            replacement = replacements.get(name)
            if replacement:
                replacement_name, replacement_version = replacement
                if replacement_name.startswith((".", "/")):
                    continue
                if replacement_version:
                    name, version = replacement_name, replacement_version
            packages.append(
                {
                    "name": name,
                    "version": version,
                    "ecosystem": "Go",
                    "direct": direct,
                }
            )
        return packages

    def _parse_go_work(self, file_path: Path) -> list[dict[str, str]]:
        """Inventory modules listed by a Go workspace file.

        ``go.work`` contains local module paths rather than registry package
        versions.  Resolve only bounded, in-tree ``go.mod`` files and reuse
        the normal module parser; arbitrary paths and nested workspace
        expansion are intentionally ignored.
        """
        content = self._read_text(file_path)
        if content is None:
            return []
        use_paths: list[str] = []
        in_use_block = False
        for raw_line in content.splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line:
                continue
            if line == "use (":
                in_use_block = True
                continue
            if in_use_block and line == ")":
                in_use_block = False
                continue
            if line.startswith("use "):
                line = line[4:].strip()
            elif not in_use_block:
                continue
            if line and not line.startswith("("):
                use_paths.append(line.split()[0])

        packages: list[dict[str, str]] = []
        workspace_root = file_path.parent.resolve()
        for raw_path in use_paths[:128]:
            module_dir = (workspace_root / raw_path).resolve()
            try:
                module_dir.relative_to(workspace_root)
            except ValueError:
                continue
            go_mod = module_dir / "go.mod"
            if not go_mod.is_file() or go_mod.is_symlink():
                continue
            packages.extend(self._parse_go_mod(go_mod))
        return packages

    def _parse_cargo_toml(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        data = self._load_toml(content)
        if data is None:
            return packages
        for section in (
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "workspace.dependencies",
        ):
            # Cargo workspaces commonly keep shared versions in the root
            # manifest.  Include those declarations when scanning the root;
            # member manifests using ``workspace = true`` remain represented
            # by their lockfile when one is available.
            section_data: Any = data
            for part in section.split("."):
                section_data = section_data.get(part, {}) if isinstance(section_data, dict) else {}
            for name, spec in section_data.items():
                version = (
                    spec
                    if isinstance(spec, str)
                    else spec.get("version", "*")
                    if isinstance(spec, dict)
                    else "*"
                )
                if isinstance(version, str) and version[:1].isdigit():
                    # Cargo reads a bare "0.23" as ^0.23, a range, not a pin of 0.23.0.
                    version = "^" + version
                packages.append(
                    {
                        "name": name.lower(),
                        "version": version or "*",
                        "ecosystem": "crates.io",
                        "direct": True,
                    }
                )
        return packages

    def _direct_crate_names(self, dir_path: Path) -> set[str] | None:
        cargo_toml = dir_path / "Cargo.toml"
        if not cargo_toml.exists():
            return None
        return {pkg["name"] for pkg in self._parse_cargo_toml(cargo_toml)}

    def _parse_cargo_lock(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        data = self._load_toml(content)
        if data is None:
            return packages

        edges: dict[str, set[str]] = {}
        for pkg in data.get("package", []):
            name = pkg.get("name")
            if not name:
                continue
            # Each entry is "name" or "name version" or "name version (source)" --
            # the bare name is always the first whitespace-separated token.
            edges[name.lower()] = {
                dep.split()[0].lower() for dep in pkg.get("dependencies", []) if dep.split()
            }

        direct_names = self._direct_crate_names(file_path.parent)
        chains = self._bfs_chains(direct_names, edges) if direct_names is not None else {}

        for pkg in data.get("package", []):
            name = pkg.get("name")
            if not name:
                continue
            key = name.lower()
            packages.append(
                {
                    "name": key,
                    "version": pkg.get("version", "*"),
                    "ecosystem": "crates.io",
                    "direct": True if direct_names is None else key in direct_names,
                    "chain": chains.get(key),
                }
            )
        return packages

    def _parse_gemfile(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages

        if file_path.name == "Gemfile.lock":
            # Bundler flattens every *resolved* gem (direct and transitive
            # alike) into 4-space-indented top-level entries under specs: --
            # the 6+-space lines beneath each are that gem's own dependency
            # *edges* (name + constraint, no version), not separate package
            # entries needing their own extraction. The DEPENDENCIES section
            # at the bottom is Bundler's own authoritative record of which
            # names were requested directly by the Gemfile.
            in_specs = False
            in_dependencies = False
            direct_names: set[str] = set()
            edges: dict[str, set[str]] = {}
            current: str | None = None
            versions: dict[str, str] = {}
            for line in content.splitlines():
                stripped = line.strip()
                if stripped == "specs:":
                    in_specs = True
                    in_dependencies = False
                    continue
                if stripped == "DEPENDENCIES":
                    in_dependencies = True
                    in_specs = False
                    continue
                if line.strip() == "":
                    in_specs = False
                    in_dependencies = False
                    continue
                if in_dependencies:
                    m = re.match(r"^\s*([\w.-]+)", line)
                    if m:
                        direct_names.add(m.group(1))
                    continue
                if not in_specs:
                    continue
                if line.startswith("    ") and not line.startswith("      "):
                    m = re.match(r"^\s{4}([\w.-]+)\s+\(([^)]+)\)", line)
                    if m:
                        current = m.group(1)
                        versions[current] = m.group(2)
                        edges.setdefault(current, set())
                elif current and line.startswith("      "):
                    m = re.match(r"^\s{6}([\w.-]+)", line)
                    if m:
                        edges[current].add(m.group(1))

            chains = self._bfs_chains(direct_names, edges)
            for name, version in versions.items():
                packages.append(
                    {
                        "name": name,
                        "version": version,
                        "ecosystem": "RubyGems",
                        "direct": name in direct_names,
                        "chain": chains.get(name),
                    }
                )
        else:
            for line in content.splitlines():
                m = re.match(
                    r"^\s*gem\s+['\"]([\w.-]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?", line.strip()
                )
                if m:
                    packages.append(
                        {
                            "name": m.group(1),
                            "version": m.group(2) or "*",
                            "ecosystem": "RubyGems",
                            "direct": True,
                        }
                    )
        return packages

    def _parse_pom_xml(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        try:
            root = ET.fromstring(content)
        except (ET.ParseError, defusedxml.DefusedXmlException):
            # A pom.xml comes from the code being *scanned* -- untrusted
            # input. defusedxml raises its own exceptions (DTDForbidden,
            # EntitiesForbidden, ExternalReferenceForbidden) for XXE/entity-
            # expansion attempts, on top of the normal malformed-XML case.
            return packages

        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"

        # `${spring.version}` is resolved from this file's <properties> and
        # its own <version> (SC-14); an undefined property stays literal.
        properties: dict[str, str] = {}
        props = root.find(f"{ns}properties")
        for prop in props if props is not None else ():
            if prop.text:
                properties[prop.tag.rsplit("}", 1)[-1]] = prop.text.strip()
        own_version = root.find(f"{ns}version")
        if own_version is not None and own_version.text:
            properties.setdefault("project.version", own_version.text.strip())
            properties.setdefault("pom.version", own_version.text.strip())

        def substitute(m: re.Match[str]) -> str:
            value = properties.get(m.group(1))
            return value if value is not None and self._is_plain_version(value) else m.group(0)

        def resolve(text: str) -> str:
            return re.sub(r"\$\{([^}]+)\}", substitute, text.strip())

        def visit(node: ET.Element, in_dependency_management: bool = False) -> None:
            section = node.tag.rsplit("}", 1)[-1]
            in_dependency_management |= section == "dependencyManagement"
            if section == "dependency" and not in_dependency_management:
                group_id = node.find(f"{ns}groupId")
                artifact_id = node.find(f"{ns}artifactId")
                version = node.find(f"{ns}version")
                if group_id is not None and artifact_id is not None:
                    name = f"{group_id.text}:{artifact_id.text}"
                    packages.append(
                        {
                            "name": name,
                            "version": resolve(version.text)
                            if version is not None and version.text
                            else "*",
                            "ecosystem": "Maven",
                            "direct": True,
                        }
                    )
            for child in node:
                visit(child, in_dependency_management)

        visit(root)
        return packages

    def _parse_packages_config(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        try:
            root = ET.fromstring(content)
        except (ET.ParseError, defusedxml.DefusedXmlException):
            return packages
        for node in root.iter():
            if node.tag.rsplit("}", 1)[-1] != "package":
                continue
            name, version = node.attrib.get("id"), node.attrib.get("version")
            if name and version:
                packages.append(
                    {
                        "name": name,
                        "version": version,
                        "ecosystem": "NuGet",
                        "direct": True,
                    }
                )
        return packages

    def _parse_packages_lock_json(self, file_path: Path) -> list[dict[str, str]]:
        """Parse NuGet ``packages.lock.json`` resolved dependencies.

        NuGet writes one dependency map per target framework.  Entries marked
        ``Direct`` are requested by the project; all other entries are
        transitive.  When the same package occurs for multiple frameworks,
        retain the first resolved version and merge its framework provenance.
        """
        content = self._read_text(file_path)
        if content is None:
            return []
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            return []
        dependencies = data.get("dependencies") if isinstance(data, dict) else None
        if not isinstance(dependencies, dict):
            return []
        packages: dict[tuple[str, str], dict[str, str]] = {}
        for framework, entries in dependencies.items():
            if not isinstance(entries, dict):
                continue
            for name, spec in entries.items():
                if not isinstance(spec, dict):
                    continue
                version = spec.get("resolved")
                if not isinstance(name, str) or not isinstance(version, str) or not version:
                    continue
                key = (name.lower(), version)
                item = packages.setdefault(
                    key,
                    {
                        "name": name,
                        "version": version,
                        "ecosystem": "NuGet",
                        "direct": str(spec.get("type", "")).lower() == "direct",
                        "frameworks": framework,
                    },
                )
                if str(spec.get("type", "")).lower() == "direct":
                    item["direct"] = True
                if framework not in item["frameworks"].split(","):
                    item["frameworks"] += "," + framework
        return list(packages.values())

    def _parse_csproj(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        try:
            root = ET.fromstring(content)
        except (ET.ParseError, defusedxml.DefusedXmlException):
            return packages
        for node in root.iter():
            if node.tag.rsplit("}", 1)[-1] != "PackageReference":
                continue
            name = node.attrib.get("Include") or node.attrib.get("Update")
            version = node.attrib.get("Version")
            if version is None:
                child = next((c for c in node if c.tag.rsplit("}", 1)[-1] == "Version"), None)
                version = child.text.strip() if child is not None and child.text else None
            if name and version:
                packages.append(
                    {
                        "name": name,
                        "version": version,
                        "ecosystem": "NuGet",
                        "direct": True,
                    }
                )
        return packages

    # A quoted Maven coordinate: "group:artifact" or "group:artifact:version".
    # The closing quote is required so a three-part string is never also
    # reported as a two-part match of its prefix, and the group must start
    # right after the quote so ":shared" project paths and "https://..." URLs
    # cannot match.
    _GRADLE_COORDINATE_RE = re.compile(
        r"""['"]([\w.-]+):([\w.-]+)(?::(\$\{?[\w.]+\}?|[\w.\[\](),+-]+))?['"]"""
    )

    # A plain version: dotted numbers with optional short qualifiers
    # ("1.2.3", "2.0.0-RC1", "5.3.20.RELEASE", "33.0.0-jre"). Property
    # interpolation only ever substitutes values of this shape, so a secret
    # in gradle.properties or a pom <properties> block cannot reach the OSV
    # query or the report by being referenced as a version.
    _PLAIN_VERSION_RE = re.compile(r"\d+(?:\.\d+)*(?:[.+-][A-Za-z0-9]+)*")

    @classmethod
    def _is_plain_version(cls, value: str) -> bool:
        return len(value) <= 64 and cls._PLAIN_VERSION_RE.fullmatch(value) is not None

    def _gradle_properties(self, file_path: Path) -> dict[str, str]:
        """Merge ``gradle.properties`` from the build file's directory up to the
        scan root (nearest file wins), so ``$logback_version`` can be resolved."""
        props: dict[str, str] = {}
        root = self._scan_root or file_path.parent.parent
        directory = file_path.parent
        while True:
            content = self._read_text(directory / "gradle.properties")
            for line in (content or "").splitlines():
                key, sep, value = line.partition("=")
                if sep and key.strip() and not key.lstrip().startswith("#"):
                    props.setdefault(key.strip(), value.strip())
            if directory == root or directory.parent == directory:
                return props
            directory = directory.parent

    def _parse_build_gradle(self, file_path: Path) -> list[dict[str, str]]:
        """Best-effort: matches the 'group:artifact[:version]' string notation
        (a missing version means it comes from a BOM or plugin; a
        ``$property`` version is looked up in gradle.properties) and the
        map-style notation. Version-catalog aliases need a real Groovy/Kotlin
        DSL parser and are covered by parsing libs.versions.toml instead."""
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        props: dict[str, str] | None = None
        for m in self._GRADLE_COORDINATE_RE.finditer(content):
            group, artifact, version = m.groups()
            if version and version.startswith("$"):
                if props is None:
                    props = self._gradle_properties(file_path)
                version = props.get(version.strip("${}"))
                if version is not None and not self._is_plain_version(version):
                    version = None
            packages.append(
                {
                    "name": f"{group}:{artifact}",
                    "version": version or "*",
                    "ecosystem": "Maven",
                    "direct": True,
                }
            )
        for m in re.finditer(
            r"group\s*:\s*['\"]([^'\"]+)['\"]\s*,\s*"
            r"name\s*:\s*['\"]([^'\"]+)['\"]\s*,\s*"
            r"version\s*:\s*['\"]([^'\"]+)['\"]",
            content,
        ):
            group, artifact, version = m.groups()
            packages.append(
                {
                    "name": f"{group}:{artifact}",
                    "version": version,
                    "ecosystem": "Maven",
                    "direct": True,
                }
            )
        return packages

    def _parse_gradle_version_catalog(self, file_path: Path) -> list[dict[str, str]]:
        """Parse resolved library entries from a Gradle version catalog.

        Catalog aliases are declarations rather than resolved dependencies, but
        a concrete ``module`` plus a literal version (or ``version.ref``) is
        sufficient for an OSV inventory.  Bundles and plugin aliases are
        intentionally ignored because they do not identify Maven components.
        """
        content = self._read_text(file_path)
        if content is None:
            return []
        data = self._load_toml(content)
        if not data:
            return []
        versions = data.get("versions", {})
        libraries = data.get("libraries", {})
        packages: list[dict[str, str]] = []
        for entry in libraries.values():
            if not isinstance(entry, dict):
                continue
            module = entry.get("module")
            if not isinstance(module, str) or module.count(":") != 1:
                continue
            version = entry.get("version")
            if isinstance(version, dict):
                ref = version.get("ref")
                version = versions.get(ref) if isinstance(ref, str) else None
            if not isinstance(version, (str, int, float)):
                continue
            packages.append(
                {
                    "name": module,
                    "version": str(version),
                    "ecosystem": "Maven",
                    "direct": True,
                }
            )
        return packages

    def _parse_composer(self, file_path: Path) -> list[dict[str, str]]:
        packages: list[dict[str, str]] = []
        content = self._read_text(file_path)
        if content is None:
            return packages
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return packages

        if file_path.name == "composer.lock":
            edges: dict[str, set[str]] = {}
            for pkg in data.get("packages", []) + data.get("packages-dev", []):
                name = pkg.get("name")
                if not name:
                    continue
                edges[name] = {
                    dep
                    for dep in pkg.get("require", {})
                    if dep != "php" and not dep.startswith("ext-")
                }

            composer_json = file_path.parent / "composer.json"
            direct_names: set[str] | None = None
            if composer_json.exists():
                direct_names = {pkg["name"] for pkg in self._parse_composer(composer_json)}
            chains = self._bfs_chains(direct_names, edges) if direct_names is not None else {}

            for pkg in data.get("packages", []):
                name = pkg.get("name")
                if not name:
                    continue
                packages.append(
                    {
                        "name": name,
                        "version": pkg.get("version", "*"),
                        "ecosystem": "Packagist",
                        "direct": True if direct_names is None else name in direct_names,
                        "chain": chains.get(name),
                    }
                )
        else:
            for section in ("require", "require-dev"):
                for name, version in data.get(section, {}).items():
                    if name == "php" or name.startswith("ext-"):
                        continue
                    packages.append(
                        {
                            "name": name,
                            "version": str(version),
                            "ecosystem": "Packagist",
                            "direct": True,
                        }
                    )
        return packages

    def _query_osv_batch(self, packages: list[dict[str, str]]) -> list[dict[str, Any]] | None:
        """POST one chunk of packages to OSV's querybatch endpoint, with retries.

        Returns None (not []) on exhausted retries, so the caller can tell
        "queried, no vulns" apart from "this chunk's results are missing" --
        conflating the two would misalign the positional pairing with
        packages for every later chunk.
        """
        query_entries: list[dict[str, Any]] = []
        for pkg in packages:
            entry: dict[str, Any] = {
                "package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]},
            }
            version = pkg.get("version", "*")
            # OSV's querybatch checks a single exact version against each
            # vuln's affected ranges -- it isn't a range solver. Sending it
            # a raw range spec ("*", ">=1.0", "^2.0.0") as `version` doesn't
            # do anything meaningful, so omit the field entirely for
            # anything that isn't an exact pin; the caller applies its own
            # range-overlap check against the (broader) results this
            # returns instead (see _filter_range_spec_vulns).
            if version and is_exact_version(version):
                exact = version[2:].strip() if version.startswith("==") else version
                # OSV records Go and Packagist versions without the `v` prefix.
                entry["version"] = exact[1:] if exact.startswith("v") else exact
            query_entries.append(entry)

        for attempt in range(OSV_MAX_RETRIES):
            try:
                response = httpx.post(
                    self._osv_api_url, json={"queries": query_entries}, timeout=30
                )
                response.raise_for_status()
                body = response.json()
                results = body.get("results")
                if not isinstance(results, list) or len(results) != len(packages):
                    raise ValueError(
                        f"OSV returned {len(results) if isinstance(results, list) else 'invalid'} "
                        f"results for {len(packages)} queries"
                    )

                if not all(isinstance(item, dict) for item in results):
                    raise ValueError("OSV returned a non-object query result")

                # querybatch paginates individual query results. Preserve the
                # original positional result contract, but send subsequent
                # requests only for queries which actually returned a token.
                # Re-sending completed queries would re-fetch page one and
                # can duplicate findings indefinitely while another package
                # continues paginating.
                pending = [
                    (index, token)
                    for index, item in enumerate(results)
                    if (token := item.get("next_page_token"))
                ]
                seen_tokens = set(pending)
                while pending:
                    next_entries = []
                    for index, token in pending:
                        next_entry = dict(query_entries[index])
                        next_entry["page_token"] = token
                        next_entries.append(next_entry)
                    page_response = httpx.post(
                        self._osv_api_url,
                        json={"queries": next_entries},
                        timeout=30,
                    )
                    page_response.raise_for_status()
                    page_body = page_response.json()
                    page_results = page_body.get("results")
                    if not isinstance(page_results, list) or len(page_results) != len(pending):
                        raise ValueError("OSV pagination returned an invalid result shape")
                    if not all(isinstance(item, dict) for item in page_results):
                        raise ValueError("OSV pagination returned a non-object query result")

                    next_pending: list[tuple[int, str]] = []
                    for (index, _token), page_item in zip(pending, page_results, strict=True):
                        item = results[index]
                        existing_ids = {
                            vuln.get("id")
                            for vuln in item.get("vulns", [])
                            if isinstance(vuln, dict) and vuln.get("id")
                        }
                        for vuln in page_item.get("vulns", []):
                            if not isinstance(vuln, dict) or vuln.get("id") not in existing_ids:
                                item.setdefault("vulns", []).append(vuln)
                                if isinstance(vuln, dict) and vuln.get("id"):
                                    existing_ids.add(vuln["id"])

                        token = page_item.get("next_page_token")
                        if token:
                            key = (index, token)
                            if key in seen_tokens:
                                raise ValueError("OSV pagination repeated a page token")
                            seen_tokens.add(key)
                            next_pending.append(key)
                        else:
                            item.pop("next_page_token", None)
                    pending = next_pending
                return results
            except (httpx.HTTPError, json.JSONDecodeError, ValueError, TypeError) as e:
                logger.warning("OSV API error (attempt %d/%d): %s", attempt + 1, OSV_MAX_RETRIES, e)
                if attempt < OSV_MAX_RETRIES - 1:
                    time.sleep(OSV_RETRY_DELAY * (attempt + 1))
        return None

    def _fetch_one_vuln(self, vuln_id: str) -> dict[str, Any] | None:
        """Fetch a single full OSV vuln record, or None on any error."""
        try:
            response = httpx.get(f"{self._osv_vuln_url}/{vuln_id}", timeout=15)
            response.raise_for_status()
            data = response.json()
            return data if isinstance(data, dict) else None
        except (httpx.HTTPError, json.JSONDecodeError):
            return None

    def _hydrate_vuln_details(self, vuln_ids: set[str]) -> set[str]:
        """Populate ``self._vuln_cache`` with full records for each id.

        querybatch only returns ``{id, modified}``; the fields the rest of
        the pass relies on (details, affected, aliases, severity) live only on
        the full record. Fetched once per unique id (cached across dep files),
        in parallel, and best-effort -- an id that fails to hydrate falls back
        to the minimal record downstream rather than dropping the finding.
        """
        from concurrent.futures import ThreadPoolExecutor

        to_fetch = sorted(v for v in vuln_ids if v and v not in self._vuln_cache)
        if not to_fetch:
            return {v for v in vuln_ids if v and self._vuln_cache.get(v) is None}
        workers = min(OSV_HYDRATE_WORKERS, len(to_fetch))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for vid, full in zip(
                to_fetch, executor.map(self._fetch_one_vuln, to_fetch), strict=True
            ):
                self._vuln_cache[vid] = full
        return {vid for vid in to_fetch if self._vuln_cache.get(vid) is None}

    def _check_vulnerabilities(self, packages: list[dict[str, str]]) -> tuple[list[Finding], int]:
        findings: list[Finding] = []
        self._hydration_failures = set()
        if not packages:
            return findings, 0

        # Chunk to stay under OSV's querybatch size limit -- a single large
        # lockfile (package-lock.json, poetry.lock) can easily list thousands
        # of transitive packages.
        dropped_packages = 0
        paired: list[tuple[dict[str, str], dict[str, Any]]] = []
        for i in range(0, len(packages), OSV_BATCH_CHUNK_SIZE):
            chunk = packages[i : i + OSV_BATCH_CHUNK_SIZE]
            results = self._query_osv_batch(chunk)
            if results is None:
                dropped_packages += len(chunk)
                continue
            paired.extend(zip(chunk, results, strict=False))

        # querybatch gives only {id, modified} per vuln; hydrate each unique id
        # to its full record so severity/affected/details/aliases are available.
        # Only "thin" entries (no rich fields already present) need fetching --
        # this skips anything a future OSV response, or a test, already
        # provided in full.
        self._hydration_failures = self._hydrate_vuln_details(
            {
                v.get("id", "")
                for _, item in paired
                for v in item.get("vulns", [])
                if not _vuln_is_hydrated(v)
            }
        )

        # OSV's querybatch response does not echo the queried package back in
        # each result -- results[i] corresponds positionally to queries[i],
        # and thus to packages[i]. Without this pairing, item.get("package")
        # is always empty, which silently breaks both the CVE message
        # ("CVE in ?: ...") and reachability matching (metadata["package"]
        # would be "", so get_vulnerable_functions("") always returns []).
        for pkg, item in paired:
            vulns = item.get("vulns", [])
            if not vulns:
                continue

            version = pkg.get("version", "*")
            exact = bool(version and is_exact_version(version))
            is_transitive = pkg.get("direct") is False
            chain = pkg.get("chain")

            for vuln in vulns:
                # Prefer the hydrated full record (details/affected/aliases/
                # severity); fall back to the minimal querybatch entry if
                # hydration failed for this id.
                full = self._vuln_cache.get(vuln.get("id", "")) or vuln
                affected = affected_for(pkg, full.get("affected", []))

                confidence = 0.8
                indeterminate = False
                if not exact:
                    # We queried without a version (see _query_osv_batch), so
                    # OSV returned every known vuln for this package name --
                    # narrow it down by checking whether our declared range
                    # could actually select an affected version.
                    overlap = spec_overlaps_vulnerable_intervals(version, affected)
                    if overlap is False:
                        continue  # spec provably can't reach a vulnerable version
                    if overlap is None:
                        indeterminate = True
                        confidence = 0.5

                # OSV surfaces known-malicious packages as advisories with a
                # `MAL-` id (its malicious-packages feed). These are not
                # ordinary CVEs -- the package itself is the threat -- so they
                # get CRITICAL severity, a distinct label, and are exempted
                # from the reachability downgrade downstream (installing it at
                # all is the risk, regardless of which function is called).
                vuln_id = full.get("id", "") or vuln.get("id", "")
                is_malicious = vuln_id.upper().startswith("MAL-")

                if is_malicious:
                    message = f"Malicious package {pkg['name']}: {full.get('summary', '')}"
                else:
                    message = f"CVE in {pkg['name']}: {full.get('summary', '')}"

                fixed_version = nearest_fixed_version(version, affected)
                if fixed_version and not is_malicious:
                    message += f" (fix: upgrade to >= {fixed_version})"

                metadata: dict[str, Any] = {
                    "cve_id": vuln_id,
                    "package": pkg["name"],
                    "version": version,
                    "ecosystem": pkg["ecosystem"],
                    "details": full.get("details", ""),
                    "direct": not is_transitive,
                }
                if is_malicious:
                    metadata["malicious"] = True
                if fixed_version:
                    metadata["fixed_version"] = fixed_version
                # OSV's primary id is often a GHSA; EPSS keys on CVE ids, so
                # keep any CVE alias for the EPSS lookup below.
                aliases = full.get("aliases", [])
                if aliases:
                    metadata["aliases"] = aliases
                if vuln_id in self._hydration_failures:
                    metadata["advisory_hydration_failed"] = True
                if is_transitive and chain:
                    metadata["dependency_chain"] = chain
                if pkg.get("required_by"):
                    metadata["required_by"] = pkg["required_by"]
                if pkg.get("source_file"):
                    metadata["source_file"] = pkg["source_file"]
                if indeterminate:
                    metadata["version_indeterminate"] = True

                findings.append(
                    Finding(
                        rule_id=f"SCA-{vuln_id or 'UNKNOWN'}",
                        message=message,
                        severity=Severity.CRITICAL
                        if is_malicious
                        else self._map_osv_severity(full),
                        # Dependency findings have no source-code line, but the
                        # manifest/lockfile is still the actionable location
                        # for remediation. Keep it in the canonical finding
                        # location as well as metadata so every reporter and
                        # deduplication path can identify the occurrence.
                        file_path=pkg.get("source_file", ""),
                        start_line=0,
                        confidence=0.9 if is_malicious else confidence,
                        metadata=metadata,
                    )
                )

        return findings, dropped_packages

    def _map_osv_severity(self, vuln: dict[str, Any]) -> Severity:
        # OSV's structured severity[] gives a CVSS vector string, not a bare
        # score -- pull the base score out of it (works for both 3.x's
        # ".../S:U/C:H/..." style and the numeric-suffix v2 form) rather than
        # trying to hand-roll a full CVSS parser.
        # A CVSS 4.0 vector only fills in when no other entry scores, so an
        # advisory that also carries 3.x keeps the severity it had (SC-15).
        entries = sorted(
            vuln.get("severity", []),
            key=lambda entry: str(entry.get("score", "")).startswith("CVSS:4"),
        )
        for entry in entries:
            score = self._cvss_base_score(str(entry.get("score", "")))
            if score is not None:
                if score >= 9.0:
                    return Severity.CRITICAL
                if score >= 7.0:
                    return Severity.HIGH
                if score >= 4.0:
                    return Severity.MEDIUM
                return Severity.LOW
        severity_str = vuln.get("database_specific", {}).get("severity", "")
        if "CRITICAL" in str(severity_str).upper():
            return Severity.CRITICAL
        if "HIGH" in str(severity_str).upper():
            return Severity.HIGH
        return Severity.MEDIUM

    _CVSS3_AV: ClassVar[dict[str, float]] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    _CVSS3_AC: ClassVar[dict[str, float]] = {"L": 0.77, "H": 0.44}
    _CVSS3_PR_U: ClassVar[dict[str, float]] = {"N": 0.85, "L": 0.62, "H": 0.27}  # scope unchanged
    _CVSS3_PR_C: ClassVar[dict[str, float]] = {"N": 0.85, "L": 0.68, "H": 0.5}  # scope changed
    _CVSS3_UI: ClassVar[dict[str, float]] = {"N": 0.85, "R": 0.62}
    _CVSS3_CIA: ClassVar[dict[str, float]] = {"H": 0.56, "L": 0.22, "N": 0.0}

    @classmethod
    def _cvss_base_score(cls, score: str) -> float | None:
        """Extract a numeric base score from an OSV severity[].score value.

        Handles a bare numeric score ("9.8") as well as OSV/GHSA's usual
        CVSS v3.x vector string form ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/
        C:H/I:H/A:H"), computing the official base-score formula from the
        vector's metrics. Returns None for anything else (e.g. a CVSS v2
        vector, which uses a different metric set) rather than guessing.
        """
        try:
            return float(score)
        except ValueError:
            pass
        if score.startswith("CVSS:4"):
            # FIRST's reference algorithm, ported in rowan2.cvss4 (SC-15).
            return cvss4.base_score(score)
        if not score.startswith("CVSS:3"):
            return None
        metrics = dict(part.split(":", 1) for part in score.split("/")[1:] if ":" in part)
        try:
            av = cls._CVSS3_AV[metrics["AV"]]
            ac = cls._CVSS3_AC[metrics["AC"]]
            ui = cls._CVSS3_UI[metrics["UI"]]
            scope_changed = metrics["S"] == "C"
            pr = (cls._CVSS3_PR_C if scope_changed else cls._CVSS3_PR_U)[metrics["PR"]]
            c = cls._CVSS3_CIA[metrics["C"]]
            i = cls._CVSS3_CIA[metrics["I"]]
            a = cls._CVSS3_CIA[metrics["A"]]
        except KeyError:
            return None

        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        if impact <= 0:
            return 0.0
        exploitability = 8.22 * av * ac * pr * ui
        raw = (impact + exploitability) * (1.08 if scope_changed else 1)
        return math.ceil(min(raw, 10.0) * 10) / 10
