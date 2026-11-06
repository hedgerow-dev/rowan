"""The vulnerable functions of dependency advisories, from the offline data pack
rowan2/data/vuln_symbols.json (built by scripts/build_vuln_symbols.py, which records
its sources, their licences and its method in the file's header).

Nothing here touches the network: an advisory the pack does not know has no symbols.
"""

import functools
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

_DATA = Path(__file__).parent / "data" / "vuln_symbols.json"


@dataclass(frozen=True)
class VulnSymbol:
    advisory_id: str  # canonical CVE id when one exists, else the OSV id
    qualname: str  # importable dotted name, e.g. "yaml.load"
    source: str  # "osv" | "fix-commit" | "curated" | "callgraph" | "dependency"
    confidence: str  # "high" | "low"
    # sources "callgraph" and "dependency" (a function of another installed library,
    # rowan2.summaries): the calls from qualname down to the advisory's vulnerable
    # function, which is the last name
    via: tuple[str, ...] = ()


@functools.lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def snapshot() -> str:
    """When the OSV export the pack was built from was taken (RFC 3339): an advisory
    published after it cannot be in the pack."""
    return str(_load()["header"]["osv_snapshot"])


def symbols(ecosystem: str, package: str, advisory_ids: Iterable[str]) -> list[VulnSymbol]:
    """The known vulnerable functions of `package` for these advisories (any of an
    advisory's ids or aliases), sorted; [] when none are known."""
    if isinstance(advisory_ids, str):
        advisory_ids = [advisory_ids]
    data = _load()
    name = re.sub(r"[-_.]+", "-", package).lower()
    known = data["symbols"].get(ecosystem.lower(), {}).get(name, {})
    wanted = {data["aliases"].get(i, i) for i in advisory_ids}
    found = {
        VulnSymbol(advisory, **{**entry, "via": tuple(entry.get("via", ()))})
        for advisory in wanted
        for entry in known.get(advisory, [])
    }
    return sorted(found, key=lambda s: (s.advisory_id, s.qualname, s.source, s.confidence, s.via))
