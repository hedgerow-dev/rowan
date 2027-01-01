"""Tests for the frozen v2 finding and evidence schema (rowan2.schema)."""

import json
import random
import re

import jsonschema
import pytest
from pydantic import ValidationError

from rowan2 import export_schema
from rowan2.schema import (
    Assumption,
    EvidenceTier,
    Finding,
    FlowStep,
    LanguageCoverage,
    ScanResult,
    Severity,
    SourceKind,
    StepKind,
    derive_severity,
    fingerprint,
    hash_inputs,
    to_canonical_json,
    to_sarif,
)

TAINT = EvidenceTier.taint_flow
ARTIFACT = EvidenceTier.artifact_verified
PATTERN = EvidenceTier.pattern_only
S = Severity


def make_finding(
    *,
    rule="py.cmd-injection",
    file="app/tools.py",
    line=42,
    snippet="subprocess.run(cmd, shell=True)",
    source_kind=SourceKind.tool_param,
    tier=TAINT,
    base=S.critical,
    n_assumptions=0,
    **extra,
):
    flow = [
        FlowStep(file="app/server.py", line=10, snippet="def run(cmd):", kind=StepKind.source),
        FlowStep(file=file, line=line, column=5, snippet=snippet, kind=StepKind.sink),
    ]
    assumptions = [
        Assumption(kind="name-match-call", file="app/server.py", line=11 + i, detail=f"call {i}")
        for i in range(n_assumptions)
    ]
    fields = {
        "rule": rule,
        "cwe": "CWE-78",
        "base_severity": base,
        "evidence_tier": tier,
        "source_kind": source_kind,
        "flow": flow,
        "assumptions": assumptions,
        "message": "Tool parameter reaches a shell command.",
    }
    return Finding(**{**fields, **extra})


def make_result(findings, coverage=None):
    if coverage is None:
        coverage = {
            "python": LanguageCoverage(
                files_parsed=3,
                files_failed=1,
                calls_unresolved=2,
                bounds_hit=0,
                failed_files=["b/broken.py"],
            ),
            "javascript": LanguageCoverage(
                files_parsed=1, files_failed=0, calls_unresolved=0, bounds_hit=0
            ),
        }
    return ScanResult(
        engine_version="2.0.0.dev0",
        rules_version="r1",
        input_hash=hash_inputs([("app/tools.py", b"x")]),
        coverage=coverage,
        findings=findings,
    )


def mixed_findings():
    return [
        make_finding(),
        make_finding(line=7, rule="py.ssrf", snippet="httpx.get(url)"),
        make_finding(file="app/a.py", line=3, tier=PATTERN, source_kind=None),
        make_finding(file="app/a.py", line=3, rule="py.eval", snippet="eval(x)", n_assumptions=1),
        make_finding(line=90),  # duplicate fingerprint of the first, lower in the file
        make_finding(
            file="config/agent.yaml",
            line=1,
            tier=ARTIFACT,
            source_kind=None,
            snippet="allow_dangerous: true",
            rule="cfg.dangerous",
        ),
    ]


# --- severity ---------------------------------------------------------------


def test_severity_is_ordered():
    assert S.info < S.low < S.medium < S.high < S.critical
    assert S.critical > S.high >= S.high
    assert sorted([S.critical, S.info, S.high, S.low, S.medium]) == list(S)


@pytest.mark.parametrize(
    ("base", "tier", "n", "expected"),
    [
        (S.critical, TAINT, 0, S.critical),
        (S.critical, TAINT, 1, S.high),
        (S.critical, TAINT, 2, S.medium),
        (S.high, TAINT, 0, S.high),
        (S.high, TAINT, 1, S.medium),
        (S.medium, TAINT, 0, S.medium),
        (S.low, TAINT, 5, S.info),
        (S.info, TAINT, 0, S.info),
        (S.critical, ARTIFACT, 0, S.critical),
        (S.high, ARTIFACT, 0, S.high),
        (S.high, ARTIFACT, 1, S.medium),
        (S.critical, PATTERN, 0, S.medium),
        (S.high, PATTERN, 0, S.medium),
        (S.critical, PATTERN, 1, S.medium),
        (S.critical, PATTERN, 3, S.low),
        (S.medium, PATTERN, 0, S.medium),
        (S.medium, PATTERN, 1, S.low),
        (S.low, PATTERN, 0, S.low),
    ],
)
def test_severity_table(base, tier, n, expected):
    assert derive_severity(base, tier, n) == expected


def test_severity_invariants_hold_for_every_combination():
    for base in S:
        for tier in EvidenceTier:
            for n in range(6):
                sev = derive_severity(base, tier, n)
                assert sev <= base
                if tier == PATTERN:
                    assert sev <= S.medium
                if sev >= S.high:
                    assert tier != PATTERN


def _flow_in(*files, base=S.critical, tier=TAINT):
    """A finding whose flow runs through `files`, the last one holding the sink."""
    steps = [
        FlowStep(file=f, line=i + 1, snippet="x", kind=StepKind.propagate)
        for i, f in enumerate(files[:-1])
    ]
    steps.append(FlowStep(file=files[-1], line=9, snippet="run(x)", kind=StepKind.sink))
    return Finding(
        rule="py.cmd-injection",
        cwe="CWE-78",
        base_severity=base,
        evidence_tier=tier,
        source_kind=SourceKind.tool_param,
        flow=steps,
        message="m",
    )


@pytest.mark.parametrize(
    "path",
    [
        "tests/test_app.py",
        "pkg/tests/helpers.py",
        "test/browser/proxy.mjs",
        "src/__tests__/api.ts",
        "e2e/login.ts",
        "examples/server.py",
        "packages/sample-app/sample_app/chat.py",
        "demo_server/main.go",
        "docs/content/server.py",
        "scripts/release.js",
        "benchmarks/load.py",
        "app/test_views.py",
        "app/views_test.py",
        "pkg/handler_test.go",
        "web/api.test.ts",
        "web/api.spec.tsx",
        "src/test/java/com/app/FooTest.java",
        "src/test/java/com/app/FooIT.java",
        "src/main/kotlin/com/app/FooTest.kt",
        "conftest.py",
    ],
)
def test_a_flow_wholly_in_test_example_script_or_docs_code_is_capped_at_low(path):
    f = _flow_in(path)
    assert f.in_unshipped_code
    assert f.severity == S.low
    assert f.base_severity == S.critical  # the rule's own rating is kept


@pytest.mark.parametrize(
    "path",
    [
        "app/server.py",
        "src/testing_utils_prod.py",  # a file, not a folder, named like one
        "latest/handler.go",
        "contest/app.py",
        "docsgpt/api/upload.py",
        "src/specs/routes.ts",
        "pkg/attest.go",
        "app/test.py",
        "src/main/java/com/app/Contest.java",
        "src/main/java/com/app/AUDIT.java",
        "src/main/kotlin/com/app/QuerySpec.kt",
    ],
)
def test_shipped_paths_keep_their_severity(path):
    f = _flow_in(path)
    assert not f.in_unshipped_code
    assert f.severity == S.critical


def test_one_shipped_file_on_the_flow_keeps_the_severity():
    """Test code that reaches a sink in the shipped package is still the package's bug."""
    assert _flow_in("tests/test_app.py", "app/server.py").severity == S.critical
    assert _flow_in("app/server.py", "tests/conftest.py").severity == S.critical
    assert _flow_in("tests/test_app.py", "examples/demo.py").severity == S.low


def test_the_cap_only_lowers():
    assert _flow_in("tests/a.py", base=S.info).severity == S.info
    assert _flow_in("tests/a.py", base=S.medium, tier=PATTERN).severity == S.low


def test_the_cap_holds_for_a_confirmed_exploit():
    """A live run proves the path exists, not that anything ships it."""
    data = _flow_in("examples/app.py").model_dump()
    data.update(evidence_tier=CONFIRMED, validation=confirmed_by())
    assert Finding(**data).severity == S.low


def test_severity_rejects_negative_assumptions():
    with pytest.raises(ValueError):
        derive_severity(S.high, TAINT, -1)


def test_finding_severity_is_derived_and_caller_value_is_ignored():
    f = make_finding(base=S.high, tier=PATTERN, severity=S.critical)
    assert f.severity == S.medium
    f = make_finding(base=S.critical, n_assumptions=1, severity="info")
    assert f.severity == S.high


def test_finding_is_immutable():
    f = make_finding()
    with pytest.raises(ValidationError):
        f.severity = S.critical


# --- fingerprint ------------------------------------------------------------


def test_fingerprint_shape():
    fp = fingerprint("r", "a.py", "x()", SourceKind.file)
    assert re.fullmatch(r"[0-9a-f]{16}", fp)


def test_fingerprint_survives_line_shift():
    assert make_finding(line=42).id == make_finding(line=400).id


def test_fingerprint_ignores_whitespace_changes_in_snippet():
    a = make_finding(snippet="subprocess.run(cmd,  shell=True)")
    b = make_finding(snippet="  subprocess.run(cmd,\n\tshell=True) ")
    assert a.id == b.id


@pytest.mark.parametrize(
    "change",
    [
        {"rule": "py.other"},
        {"file": "app/other.py"},
        {"snippet": "subprocess.run(other, shell=True)"},
        {"source_kind": SourceKind.llm_output},
        {"source_kind": None, "tier": ARTIFACT},
    ],
)
def test_fingerprint_changes_with_identity_fields(change):
    assert make_finding(**change).id != make_finding().id


def test_caller_cannot_set_id():
    assert make_finding(id="mine").id == make_finding().id


def test_duplicate_fingerprints_get_stable_occurrence_suffixes():
    low, high = make_finding(line=90), make_finding(line=12)
    base = low.id
    for order in ([low, high], [high, low]):
        result = make_result(order)
        ids = {f.flow[-1].line: f.id for f in result.findings}
        assert ids == {12: base, 90: f"{base}-1"}
    assert len({f.id for f in make_result(mixed_findings()).findings}) == len(mixed_findings())


# --- path and shape validation ----------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "C:/repo/a.py",
        "C:\\repo\\a.py",
        "\\\\srv\\share\\a.py",
        "app\\a.py",
        "../a.py",
        "a/../../b.py",
        "",
    ],
)
def test_absolute_or_non_posix_paths_are_rejected(path):
    with pytest.raises(ValidationError):
        FlowStep(file=path, line=1, snippet="x", kind=StepKind.sink)
    with pytest.raises(ValidationError):
        Assumption(kind="k", file=path, line=1, detail="d")
    with pytest.raises(ValidationError):
        LanguageCoverage(
            files_parsed=0, files_failed=1, calls_unresolved=0, bounds_hit=0, failed_files=[path]
        )
    with pytest.raises(ValueError):
        hash_inputs([(path, b"")])


def test_flow_must_end_at_sink():
    with pytest.raises(ValidationError):
        Finding(
            rule="r",
            cwe="CWE-78",
            base_severity=S.high,
            evidence_tier=TAINT,
            source_kind=SourceKind.http_input,
            flow=[FlowStep(file="a.py", line=1, snippet="x", kind=StepKind.source)],
            message="m",
        )


def test_taint_flow_requires_source_kind():
    with pytest.raises(ValidationError):
        make_finding(source_kind=None)


def test_cwe_format_is_enforced():
    with pytest.raises(ValidationError):
        make_finding(cwe="78")


def test_scan_result_has_no_timestamp_or_path_fields():
    assert set(ScanResult.model_fields) == {
        "engine_version",
        "rules_version",
        "input_hash",
        "coverage",
        "findings",
        "guarded_sinks",
    }


# --- determinism ------------------------------------------------------------


def test_hash_inputs_is_order_independent_and_content_sensitive():
    pairs = [("a.py", b"1"), ("b/c.py", b"2")]
    h = hash_inputs(pairs)
    assert re.fullmatch(r"[0-9a-f]{64}", h)
    assert hash_inputs(list(reversed(pairs))) == h
    assert hash_inputs([("a.py", b"1"), ("b/c.py", b"3")]) != h
    assert hash_inputs([("a.py", b"1"), ("b/d.py", b"2")]) != h


def test_canonical_json_and_sarif_are_byte_identical_under_shuffle():
    findings = mixed_findings()
    expected = make_result(findings)
    expected_json = to_canonical_json(expected)
    expected_sarif = json.dumps(to_sarif(expected), sort_keys=True)
    rng = random.Random(7)
    for _ in range(10):
        shuffled = findings[:]
        rng.shuffle(shuffled)
        coverage = dict(reversed(list(expected.coverage.items())))
        result = make_result(shuffled, coverage=coverage)
        assert to_canonical_json(result) == expected_json
        assert json.dumps(to_sarif(result), sort_keys=True) == expected_sarif
    assert to_canonical_json(expected) == expected_json


def test_canonical_json_format():
    text = to_canonical_json(make_result(mixed_findings()))
    assert text.endswith("}\n")
    doc = json.loads(text)
    assert text == json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    keys = [
        (f["flow"][-1]["file"], f["flow"][-1]["line"], f["rule"], f["id"]) for f in doc["findings"]
    ]
    assert keys == sorted(keys)


def test_canonical_json_round_trips():
    text = to_canonical_json(make_result(mixed_findings()))
    assert to_canonical_json(ScanResult.model_validate_json(text)) == text


def test_canonical_json_keeps_non_ascii_as_utf8():
    text = to_canonical_json(make_result([make_finding(message="caf\u00e9")]))
    assert "caf\u00e9" in text


# --- JSON Schema export -----------------------------------------------------


def test_exported_schema_validates_canonical_json():
    schema = export_schema.build_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    doc = json.loads(to_canonical_json(make_result(mixed_findings())))
    jsonschema.Draft202012Validator(schema).validate(doc)
    doc["findings"][0]["evidence_tier"] = "vibes"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(schema).validate(doc)


def test_committed_schema_file_is_up_to_date():
    assert export_schema.SCHEMA_PATH.read_text(encoding="utf-8") == export_schema.render()


# --- SARIF ------------------------------------------------------------------


def test_sarif_shape():
    result = make_result(mixed_findings())
    sarif = to_sarif(result)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "rowan"
    results = run["results"]
    assert len(results) == len(result.findings)
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == sorted(set(rule_ids))
    for finding, res in zip(result.findings, results, strict=True):
        assert res["ruleId"] == finding.rule
        assert rule_ids[res["ruleIndex"]] == finding.rule
        assert res["partialFingerprints"]["rowan/v2"] == finding.id
        assert res["properties"]["evidence_tier"] == finding.evidence_tier.value
        assert len(res["properties"]["assumptions"]) == len(finding.assumptions)
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == finding.flow[-1].file
        assert loc["region"]["startLine"] == finding.flow[-1].line
        if finding.evidence_tier == TAINT:
            steps = res["codeFlows"][0]["threadFlows"][0]["locations"]
            assert len(steps) == len(finding.flow)
            assert steps[-1]["kinds"] == ["sink"]
        else:
            assert "codeFlows" not in res


def test_hash_inputs_reads_a_path_in_chunks_to_the_same_hash(tmp_path):
    data = bytes(range(256)) * 9000  # over one chunk
    (tmp_path / "a.py").write_bytes(data)
    assert hash_inputs([("a.py", tmp_path / "a.py")]) == hash_inputs([("a.py", data)])


def test_sarif_keeps_the_reason_of_a_finding_without_a_code_flow():
    # A dependency finding's evidence (why it is or is not reachable) is its sink's note.
    reason = "GHSA-x (CVE-2099-1); no resolved call reaches yaml.load"
    dep = Finding(
        rule="dep-pypi-vulnerable.CVE-2099-1",
        cwe="CWE-502",
        base_severity=Severity.high,
        evidence_tier=PATTERN,
        source_kind=None,
        flow=[
            FlowStep(
                file="requirements.txt",
                line=2,
                snippet="pyyaml==5.3.1",
                kind=StepKind.sink,
                note=reason,
            )
        ],
        message="CVE in pyyaml",
    )
    (res,) = to_sarif(make_result([dep]))["runs"][0]["results"]
    assert res["message"]["text"] == f"CVE in pyyaml\n{reason}"
    assert res["locations"][0]["message"]["text"] == reason
    assert res["properties"]["reason"] == reason
    assert res["properties"]["reachability"] == "no_resolved_call"


def test_sarif_reachability_is_only_for_dependency_cve_rules():
    # A lock-drift finding for a package whose name holds "-vulnerable." is no CVE.
    step = FlowStep(
        file="pyproject.toml", line=3, snippet="my-vulnerable.pkg", kind=StepKind.sink, note="x"
    )
    drift = Finding(
        rule="dep-pypi-unlocked.my-vulnerable.pkg",
        cwe="CWE-1357",
        base_severity=Severity.low,
        evidence_tier=PATTERN,
        flow=[step],
        message="unlocked",
    )
    (res,) = to_sarif(make_result([drift]))["runs"][0]["results"]
    assert "reachability" not in res["properties"]


# --- exploit-confirmed: a finding a validator (ai-red) proved live -------------

CONFIRMED = EvidenceTier.exploit_confirmed


def confirmed_by(verdict="confirmed"):
    return [
        {
            "verdict": verdict,
            "level": "agent",
            "route": "agent:read_file",
            "model": "qwen3.5:9b",
            "reason": "path predicate fired in a read_file call",
        }
    ]


def test_exploit_confirmed_needs_a_confirmed_validation():
    make_finding(tier=CONFIRMED, validation=confirmed_by())
    with pytest.raises(ValidationError, match="confirmed validation"):
        make_finding(tier=CONFIRMED)
    with pytest.raises(ValidationError, match="confirmed validation"):
        make_finding(tier=CONFIRMED, validation=confirmed_by("confirmed_unattributed"))


def test_exploit_confirmed_needs_a_source_kind():
    with pytest.raises(ValidationError):
        make_finding(tier=CONFIRMED, source_kind=None, validation=confirmed_by())


def test_a_live_exploit_proves_the_assumptions():
    """Confirmed live, the path the assumptions guessed at is shown to exist: full base severity."""
    f = make_finding(tier=CONFIRMED, base=S.critical, n_assumptions=2, validation=confirmed_by())
    assert f.severity == S.critical
    assert derive_severity(S.high, CONFIRMED, 3) == S.high


def test_validation_records_are_allowed_on_any_tier_and_left_out_when_empty():
    f = make_finding(validation=confirmed_by("unconfirmed"))
    assert f.validation[0].verdict == "unconfirmed"
    plain = json.loads(to_canonical_json(make_result([make_finding()])))
    assert "validation" not in plain["findings"][0]  # a plain scan's output is unchanged


def test_an_annotated_report_validates_against_the_schema():
    """The shape ai-red's `validate --annotate` writes."""
    doc = json.loads(to_canonical_json(make_result(mixed_findings())))
    i = next(n for n, f in enumerate(doc["findings"]) if f["evidence_tier"] == "taint-flow")
    doc["findings"][i]["evidence_tier"] = (
        "exploit-confirmed"  # only taint-flow findings are upgraded
    )
    doc["findings"][i]["validation"] = confirmed_by()
    jsonschema.Draft202012Validator(export_schema.build_schema()).validate(doc)
    reloaded = ScanResult.model_validate(doc)
    assert reloaded.findings[i].evidence_tier == CONFIRMED


def test_sarif_keeps_the_code_flow_of_an_exploit_confirmed_finding():
    f = make_finding(tier=CONFIRMED, validation=confirmed_by())
    (res,) = to_sarif(make_result([f]))["runs"][0]["results"]
    assert res["properties"]["evidence_tier"] == "exploit-confirmed"
    assert "codeFlows" in res


def test_entry_supports_agent_kind_and_sorted_required_fields():
    from rowan2.schema import Entry

    http = Entry(
        kind="http",
        framework="fastapi",
        methods=["POST"],
        path="/update",
        field="code",
        location="json",
        required_fields={"z_id": "uuid", "a_code": "str"},
    )
    dumped = http.model_dump(mode="json")
    assert list(dumped["required_fields"].items()) == [("a_code", "str"), ("z_id", "uuid")]
    copied = http.model_copy(update={"required_fields": {"z_id": "uuid", "a_code": "str"}})
    assert list(copied.model_dump(mode="json")["required_fields"].items()) == [
        ("a_code", "str"),
        ("z_id", "uuid"),
    ]

    plain = Entry(kind="http", framework="flask", methods=["GET"], path="/x", location="query")
    assert "required_fields" not in plain.model_dump(mode="json")

    agent = Entry(
        kind="agent", framework="langchain", tool="calc", field="expr", location="arguments"
    )
    assert agent.model_dump(mode="json")["kind"] == "agent"
    assert "required_fields" not in agent.model_dump(mode="json")

    doc = json.loads(to_canonical_json(make_result([make_finding(entries=[http, agent])])))
    jsonschema.Draft202012Validator(export_schema.build_schema()).validate(doc)


def test_guarded_sinks_canonical_merge_and_omit_when_empty():
    from rowan2.schema import Entry, GuardedSink

    plain = json.loads(to_canonical_json(make_result([make_finding()])))
    assert "guarded_sinks" not in plain

    e_http = Entry(
        kind="http", framework="fastapi", methods=["GET"], path="/fetch", location="query"
    )
    e_mcp = Entry(
        kind="mcp", framework="fastmcp", tool="fetch_url", field="url", location="arguments"
    )
    sink = FlowStep(file="app/net.py", line=12, snippet="requests.get(url)", kind=StepKind.sink)

    g1 = GuardedSink(
        rule="py-ssrf.http_input",
        cwe="CWE-918",
        source_kind=SourceKind.http_input,
        sink=sink,
        guard_file="app/net.py",
        guard_line=9,
        guard_kind="membership",
        entries=[e_mcp],
    )
    g2 = GuardedSink(
        rule="py-ssrf.http_input",
        cwe="CWE-918",
        source_kind=SourceKind.http_input,
        sink=sink,
        guard_file="app/net.py",
        guard_line=9,
        guard_kind="membership",
        entries=[e_http, e_mcp],
    )
    g_other = GuardedSink(
        rule="py-ssrf.http_input",
        cwe="CWE-918",
        source_kind=SourceKind.http_input,
        sink=sink,
        guard_file="app/net.py",
        guard_line=10,
        guard_kind="prefix",
    )

    res1 = ScanResult(
        engine_version="2.0.0.dev0",
        rules_version="r1",
        input_hash=hash_inputs([("app/net.py", b"x")]),
        guarded_sinks=[g_other, g2, g1],
    )
    res2 = ScanResult(
        engine_version="2.0.0.dev0",
        rules_version="r1",
        input_hash=hash_inputs([("app/net.py", b"x")]),
        guarded_sinks=[g1, g_other, g2],
    )
    j1 = to_canonical_json(res1)
    assert j1 == to_canonical_json(res2)

    doc = json.loads(j1)
    jsonschema.Draft202012Validator(export_schema.build_schema()).validate(doc)
    assert export_schema.SCHEMA_PATH.read_text(encoding="utf-8") == export_schema.render()

    assert len(doc["guarded_sinks"]) == 2
    first, second = doc["guarded_sinks"]
    assert first["guard_line"] == 9
    assert {e["kind"] for e in first["entries"]} == {"http", "mcp"}
    assert second["guard_line"] == 10
    assert "entries" not in second
    assert second["id"] == f"{first['id']}-1"

    # Dedup ignores sink.column and stays order-independent when sink.note differs.
    sink_col = FlowStep(
        file="app/net.py", line=12, column=5, snippet="requests.get(url)", kind=StepKind.sink
    )
    g_col = GuardedSink(
        rule="py-ssrf.http_input",
        cwe="CWE-918",
        source_kind=SourceKind.http_input,
        sink=sink_col,
        guard_file="app/net.py",
        guard_line=9,
        guard_kind="membership",
    )
    merged_col = ScanResult(
        engine_version="2.0.0.dev0",
        rules_version="r1",
        input_hash=hash_inputs([("app/net.py", b"x")]),
        guarded_sinks=[g1, g_col],
    )
    merged_col_rev = ScanResult(
        engine_version="2.0.0.dev0",
        rules_version="r1",
        input_hash=hash_inputs([("app/net.py", b"x")]),
        guarded_sinks=[g_col, g1],
    )
    assert len(merged_col.guarded_sinks) == 1
    assert [e.kind for e in merged_col.guarded_sinks[0].entries] == ["mcp"]
    assert to_canonical_json(merged_col) == to_canonical_json(merged_col_rev)

    g_note_a = GuardedSink(
        rule="py-ssrf.http_input",
        cwe="CWE-918",
        source_kind=SourceKind.http_input,
        sink=FlowStep(
            file="app/net.py", line=12, snippet="requests.get(url)", kind=StepKind.sink, note="a"
        ),
        guard_file="app/net.py",
        guard_line=9,
        guard_kind="membership",
    )
    g_note_b = GuardedSink(
        rule="py-ssrf.http_input",
        cwe="CWE-918",
        source_kind=SourceKind.http_input,
        sink=FlowStep(
            file="app/net.py", line=12, snippet="requests.get(url)", kind=StepKind.sink, note="b"
        ),
        guard_file="app/net.py",
        guard_line=9,
        guard_kind="membership",
    )
    r_ab = ScanResult(
        engine_version="2.0.0.dev0",
        rules_version="r1",
        input_hash=hash_inputs([("app/net.py", b"x")]),
        guarded_sinks=[g_note_a, g_note_b],
    )
    r_ba = ScanResult(
        engine_version="2.0.0.dev0",
        rules_version="r1",
        input_hash=hash_inputs([("app/net.py", b"x")]),
        guarded_sinks=[g_note_b, g_note_a],
    )
    assert to_canonical_json(r_ab) == to_canonical_json(r_ba)
    assert len(r_ab.guarded_sinks) == 2


def test_language_coverage_skipped_reason_round_trips_and_omits_when_none():
    default_cov = LanguageCoverage(files_parsed=1, files_failed=0, calls_unresolved=0, bounds_hit=0)
    assert "skipped_reason" not in default_cov.model_dump(mode="json")

    skipped_cov = LanguageCoverage(
        files_parsed=0,
        files_failed=0,
        calls_unresolved=0,
        bounds_hit=0,
        failed_files=[],
        skipped_reason="offline_network_disabled",
    )
    result = make_result([], coverage={"dependencies": skipped_cov})
    text = to_canonical_json(result)
    doc = json.loads(text)
    jsonschema.Draft202012Validator(export_schema.build_schema()).validate(doc)
    assert doc["coverage"]["dependencies"]["skipped_reason"] == "offline_network_disabled"
    assert to_canonical_json(ScanResult.model_validate_json(text)) == text

    sarif = to_sarif(result)
    sarif_cov = sarif["runs"][0]["properties"]["coverage"]["dependencies"]
    assert sarif_cov["skipped_reason"] == "offline_network_disabled"
    assert sarif_cov["files_failed"] == 0
    assert sarif_cov["failed_files"] == []
