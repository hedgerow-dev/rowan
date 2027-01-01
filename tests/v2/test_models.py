"""Tests for the model-file adapter (rowan2.models) over Hayward, v1's scanner.

Fixtures are built in code, the way v1's and Hayward's own MFV tests build them,
so no binary model file is committed."""

import collections
import io
import json
import os
import pickle
import struct
import sys
import zipfile
from pathlib import Path

import hayward
import pytest
from click.testing import CliRunner

from rowan2 import models
from rowan2.cli import main
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import EvidenceTier, Severity

# Protocol 0's old-style instantiation opcodes. INST names the class inline
# (`i module\nname\n`); OBJ takes it from the stack after a MARK.
INST_PAYLOAD = b"(S'echo pwned'\nios\nsystem\n."
OBJ_PAYLOAD = b"(cos\nsystem\nS'echo pwned'\no."


class _Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def _gguf(chat_template: bytes) -> bytes:
    def string(s: bytes) -> bytes:
        return struct.pack("<Q", len(s)) + s

    key = string(b"tokenizer.chat_template")
    return (
        b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + key + struct.pack("<I", 8) + string(chat_template)
    )


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        low, n = n & 0x7F, n >> 7
        out.append(low | 0x80 if n else low)
        if not n:
            return bytes(out)


def _pb(num: int, data: bytes) -> bytes:
    return _varint((num << 3) | 2) + _varint(len(data)) + data


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _safetensors() -> bytes:
    header = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    return struct.pack("<Q", len(header)) + header + b"\0\0\0\0"


def _write(root: Path, rel: str, data: bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _only(findings):
    assert len(findings) == 1, [(f.rule, f.message) for f in findings]
    return findings[0]


def test_protocol0_inst_is_resolved_to_the_denied_callable(tmp_path):
    _write(tmp_path, "inst.pkl", INST_PAYLOAD)
    findings, _ = models.scan_models(tmp_path)
    f = _only(findings)
    assert f.rule == "model-pickle-denied-callable"
    assert f.cwe == "CWE-502"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert f.severity == Severity.critical
    assert f.source_kind is None
    assert (f.sink.file, f.sink.line, f.sink.snippet) == ("inst.pkl", 1, "os.system")


def test_protocol0_obj_is_resolved_to_the_denied_callable(tmp_path):
    _write(tmp_path, "obj.pkl", OBJ_PAYLOAD)
    f = _only(models.scan_models(tmp_path)[0])
    assert f.rule == "model-pickle-denied-callable"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert f.sink.snippet == "os.system"


def test_benign_pickle_and_safetensors_are_clean(tmp_path):
    _write(tmp_path, "state.pkl", pickle.dumps(collections.OrderedDict(w=1), protocol=2))
    _write(tmp_path, "model.safetensors", _safetensors())
    findings, coverage = models.scan_models(tmp_path)
    assert findings == []
    assert (coverage.files_parsed, coverage.files_failed, coverage.bounds_hit) == (2, 0, 0)


def test_zip_member_is_named_in_the_note(tmp_path):
    _write(tmp_path, "model.pt", _zip({"archive/data.pkl": pickle.dumps(_Evil(), protocol=2)}))
    f = _only(models.scan_models(tmp_path)[0])
    assert f.rule == "model-pickle-denied-callable"
    assert f.sink.file == "model.pt"
    assert "archive/data.pkl" in f.sink.note


def test_gguf_ssti_template_is_found_and_an_ordinary_template_is_not(tmp_path):
    _write(tmp_path, "evil.gguf", _gguf(b"{{ self.__init__.__globals__ }}"))
    ordinary = b"{% for m in messages %}{{ m['role'] }}: {{ m['content'] }}{% endfor %}"
    _write(tmp_path, "ordinary.gguf", _gguf(ordinary))
    f = _only(models.scan_models(tmp_path)[0])
    assert f.rule == "model-gguf-template-injection"
    assert f.sink.file == "evil.gguf"
    assert f.sink.snippet == "__globals__"
    # A signature match in the template text is pattern evidence: capped at medium.
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.medium


def test_onnx_python_op_is_artifact_verified(tmp_path):
    _write(tmp_path, "evil.onnx", _pb(7, _pb(1, _pb(4, b"PyOp"))))
    _write(tmp_path, "ok.onnx", _pb(7, _pb(1, _pb(4, b"Conv"))))
    f = _only(models.scan_models(tmp_path)[0])
    assert (f.rule, f.sink.file, f.sink.snippet) == ("model-onnx-code-op", "evil.onnx", "PyOp")
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert f.severity == Severity.high


def test_keras_lambda_layer_is_artifact_verified(tmp_path):
    layers = [{"class_name": "Lambda", "config": {"name": "lam", "function": "x"}}]
    config = {"class_name": "Sequential", "config": {"layers": layers}}
    _write(tmp_path, "evil.keras", _zip({"config.json": json.dumps(config).encode()}))
    f = _only(models.scan_models(tmp_path)[0])
    assert f.rule == "model-keras-lambda-layer"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert f.severity == Severity.high


def test_corrupt_file_is_a_coverage_gap_not_a_finding(tmp_path):
    _write(tmp_path, "broken.safetensors", b"\xff\xff\xff\xff")
    _write(tmp_path, "ok.safetensors", _safetensors())
    findings, coverage = models.scan_models(tmp_path)
    assert findings == []
    assert (coverage.files_parsed, coverage.files_failed, coverage.bounds_hit) == (1, 1, 0)
    assert coverage.failed_files == ["broken.safetensors"]


def test_zip_bomb_cap_is_a_bound_hit(tmp_path, monkeypatch):
    monkeypatch.setattr(hayward.ModelFileScanner, "MAX_ZIP_MEMBER_BYTES", 1000)
    big = pickle.dumps(collections.OrderedDict(w="x" * 5000), protocol=2)
    _write(tmp_path, "bomb.pt", _zip({"archive/data.pkl": big}))
    findings, coverage = models.scan_models(tmp_path)
    assert findings == []
    assert (coverage.files_failed, coverage.bounds_hit) == (1, 1)
    assert coverage.failed_files == ["bomb.pt"]


def test_unparseable_pickle_signature_is_pattern_only_and_capped(tmp_path):
    _write(tmp_path, "odd.pkl", b"\xff\xfe__reduce__ eval( garbage")
    f = _only(models.scan_models(tmp_path)[0])
    assert f.rule == "model-pickle-unparsed-signature"
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.base_severity == Severity.high
    assert f.severity == Severity.medium


def test_discovery_follows_rowan2_skip_rules(tmp_path):
    for rel in [
        "keep/a.pkl",
        "pkg/build/nested.pkl",  # build is skipped at the top level only
        "build/out.pkl",
        "dist/out.pkl",
        "node_modules/x/m.pkl",
        "lib/site-packages/m.pkl",
        ".hidden/m.pkl",
        "env/m.pkl",
        "notes.txt",
    ]:
        _write(tmp_path, rel, INST_PAYLOAD)
    (tmp_path / "env" / "pyvenv.cfg").write_text("home = /usr\n")
    (tmp_path / "link.pkl").symlink_to(tmp_path / "keep" / "a.pkl")
    assert models.discover_models(tmp_path) == ["keep/a.pkl", "pkg/build/nested.pkl"]


def test_check_model_json_is_byte_identical_across_runs(tmp_path):
    evil = _write(tmp_path, "inst.pkl", INST_PAYLOAD)
    first = CliRunner().invoke(main, ["check-model", str(evil), "-f", "json"])
    second = CliRunner().invoke(main, ["check-model", str(evil), "-f", "json"])
    assert first.exit_code == 0, first.output
    assert first.stdout_bytes == second.stdout_bytes
    doc = json.loads(first.stdout)
    assert doc["coverage"]["models"]["files_parsed"] == 1
    assert [f["rule"] for f in doc["findings"]] == ["model-pickle-denied-callable"]


def test_directory_scan_is_deterministic(tmp_path):
    _write(tmp_path, "b/inst.pkl", INST_PAYLOAD)
    _write(tmp_path, "a/obj.pkl", OBJ_PAYLOAD)
    _write(tmp_path, "evil.gguf", _gguf(b"{{ x.os.popen('id').read() }}"))
    assert models.scan_models(tmp_path) == models.scan_models(tmp_path)


def test_check_model_fail_on_and_formats(tmp_path):
    evil = _write(tmp_path, "inst.pkl", INST_PAYLOAD)
    benign = _write(tmp_path, "ok.safetensors", _safetensors())
    runner = CliRunner()
    assert runner.invoke(main, ["check-model", str(evil), "--fail-on", "high"]).exit_code == 1
    assert runner.invoke(main, ["check-model", str(benign), "--fail-on", "low"]).exit_code == 0
    sarif = runner.invoke(main, ["check-model", str(evil), "-f", "sarif"])
    assert json.loads(sarif.stdout)["version"] == "2.1.0"
    text = runner.invoke(main, ["check-model", str(evil)])
    assert text.exit_code == 0, text.output
    assert "CRITICAL  inst.pkl:1  model-pickle-denied-callable" in text.stdout
    assert "models: 1 parsed" in text.stdout


def test_directory_scan_includes_model_findings(tmp_path):
    _write(tmp_path, "weights/inst.pkl", INST_PAYLOAD)
    _write(tmp_path, "app.py", b"print('hello')\n")
    result = scan(tmp_path, load_rules(), cache=False)
    assert [f.rule for f in result.findings] == ["model-pickle-denied-callable"]
    assert result.coverage["models"].files_parsed == 1
    assert "hayward" in result.engine_version


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs file modes")
def test_an_unreadable_directory_does_not_stop_model_discovery(tmp_path):
    # Path.exists raises on a directory it may not search; the other discoveries
    # already use os.path.exists for the virtualenv check.
    (tmp_path / "model.pkl").write_bytes(pickle.dumps({"a": 1}))
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        assert models.discover_models(tmp_path) == ["model.pkl"]
    finally:
        locked.chmod(0o755)


def test_zip_with_js_member_does_not_trigger_pickle_fp(tmp_path):
    import zipfile

    zip_path = tmp_path / "lambda_function_payload.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("index.js", 'exports.handler = async () => { console.log("Hello.World"); };\n')
    findings, coverage = models.scan_models(tmp_path)
    assert findings == []
    assert coverage.files_parsed == 1


def test_scan_models_respects_deadline(tmp_path):
    import time

    _write(tmp_path, "a.pkl", INST_PAYLOAD)
    findings, coverage = models.scan_models(tmp_path, deadline=time.monotonic() - 1.0)
    assert findings == []
    assert coverage.bounds_hit >= 1


def test_discovery_skips_non_model_tooling_json_files(tmp_path):
    for rel in [
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "tsconfig.test.json",
        "jsconfig.build.json",
        "pyrightconfig.json",
        "openapi.json",
        "config.json",
        "tokenizer_config.json",
        "chat_template.json",
        "custom_model.json",
    ]:
        _write(tmp_path, rel, b"{}")
    assert models.discover_models(tmp_path) == [
        "chat_template.json",
        "config.json",
        "custom_model.json",
        "tokenizer_config.json",
    ]
