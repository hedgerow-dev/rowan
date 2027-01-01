"""Focused end-to-end tests for Java and Kotlin guards (Wave 8)."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent

from rowan2 import scan as scan_mod
from rowan2.rules import load_rules


def _write(repo: Path, rel: str, code: str) -> Path:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(code), encoding="utf-8")
    return path


def _scan(repo: Path):
    return scan_mod.scan(repo, load_rules())


def _path_findings(result) -> list:
    return [f for f in result.findings if f.cwe == "CWE-22"]


def _ssrf_findings(result) -> list:
    return [f for f in result.findings if f.cwe == "CWE-918"]


def test_java_path_resolve_normalize_startswith_safe(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "FileController.java",
        """
        import java.io.FileInputStream;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.nio.file.Paths;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class FileController {
            private final Path rootPath = Paths.get("/var/app/data");

            @GetMapping("/read")
            byte[] read(@RequestParam String path) throws Exception {
                var outputPath = rootPath.resolve(path).normalize();
                if (!outputPath.startsWith(rootPath)) {
                    throw new SecurityException("outside root");
                }
                return Files.readAllBytes(outputPath);
            }

            @GetMapping("/stream")
            FileInputStream stream(@RequestParam String path) throws Exception {
                var outputPath = rootPath.resolve(path).normalize();
                if (!outputPath.startsWith(rootPath)) {
                    throw new SecurityException("outside root");
                }
                return new FileInputStream(outputPath.toFile());
            }
        }
        """,
    )
    res = _scan(tmp_path)
    assert _path_findings(res) == []


def test_java_path_resolve_without_normalize_kept(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "UnsafeController.java",
        """
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.nio.file.Paths;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class UnsafeController {
            private final Path rootPath = Paths.get("/var/app/data");

            @GetMapping("/read")
            byte[] read(@RequestParam String path) throws Exception {
                var outputPath = rootPath.resolve(path);
                if (!outputPath.startsWith(rootPath)) {
                    throw new SecurityException("outside root");
                }
                return Files.readAllBytes(outputPath);
            }
        }
        """,
    )
    res = _scan(tmp_path)
    assert len(_path_findings(res)) == 1


def test_java_path_bare_root_and_tainted_root_kept(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "BadRootController.java",
        """
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.nio.file.Paths;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class BadRootController {
            @GetMapping("/root")
            byte[] root(@RequestParam String path) throws Exception {
                Path out = Paths.get("/").resolve(path).normalize();
                if (!out.startsWith(Paths.get("/"))) {
                    throw new SecurityException("bad");
                }
                return Files.readAllBytes(out);
            }

            @GetMapping("/tainted")
            byte[] tainted(@RequestParam String base, @RequestParam String path) throws Exception {
                Path rootPath = Paths.get(base);
                Path out = rootPath.resolve(path).normalize();
                if (!out.startsWith(rootPath)) {
                    throw new SecurityException("bad");
                }
                return Files.readAllBytes(out);
            }
        }
        """,
    )
    res = _scan(tmp_path)
    assert len(_path_findings(res)) == 2


def test_java_string_startswith_requires_separator(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "CanonicalController.java",
        """
        import java.io.File;
        import java.io.FileInputStream;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class CanonicalController {
            private final File root = new File("/var/app/data");

            @GetMapping("/unsafe")
            FileInputStream unsafe(@RequestParam String name) throws Exception {
                String base = root.getCanonicalPath();
                String target = new File(root, name).getCanonicalPath();
                if (!target.startsWith(base)) {
                    throw new SecurityException("outside");
                }
                return new FileInputStream(target);
            }

            @GetMapping("/safe")
            FileInputStream safe(@RequestParam String name) throws Exception {
                String base = root.getCanonicalPath();
                String target = new File(root, name).getCanonicalPath();
                if (!target.startsWith(base + File.separator)) {
                    throw new SecurityException("outside");
                }
                return new FileInputStream(target);
            }
        }
        """,
    )
    res = _scan(tmp_path)
    findings = _path_findings(res)
    assert len(findings) == 1
    assert any(
        "startsWith" in (s.note or "") or "separator" in (s.note or "") for s in findings[0].flow
    )


def test_java_allowlist_regex_separator_and_ssrf(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "GuardsController.java",
        """
        import java.io.FileInputStream;
        import java.net.URI;
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        import java.util.Set;
        import java.util.regex.Pattern;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class GuardsController {
            private static final Set<String> ALLOWED = Set.of("report.pdf", "summary.pdf");
            private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com");
            private static final Pattern SAFE_NAME = Pattern.compile("[a-z0-9]+");

            @GetMapping("/allow")
            FileInputStream allow(@RequestParam String name) throws Exception {
                if (!ALLOWED.contains(name)) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }

            @GetMapping("/regex-safe")
            FileInputStream regexSafe(@RequestParam String name) throws Exception {
                if (!SAFE_NAME.matcher(name).matches()) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }

            @GetMapping("/regex-unsafe")
            FileInputStream regexUnsafe(@RequestParam String name) throws Exception {
                if (!SAFE_NAME.matcher(name).find()) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }

            @GetMapping("/sep")
            FileInputStream sep(@RequestParam String name) throws Exception {
                if (name.contains("..") || name.contains("/") || name.contains("\\\\")) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }

            @GetMapping("/ssrf-safe")
            String ssrfSafe(@RequestParam String url) throws Exception {
                URI uri = new URI(url);
                if (!ALLOWED_HOSTS.contains(uri.getHost())) {
                    throw new IllegalArgumentException();
                }
                return HttpClient.newHttpClient()
                    .send(HttpRequest.newBuilder(uri).build(), HttpResponse.BodyHandlers.ofString())
                    .body();
            }
        }
        """,
    )
    res = _scan(tmp_path)
    pfindings = _path_findings(res)
    assert len(pfindings) == 1
    assert pfindings[0].sink.line == 40
    assert _ssrf_findings(res) == []


def test_kotlin_path_allowlist_and_regex_guards(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "FilesController.kt",
        """
        import java.nio.file.Files
        import java.nio.file.Path
        import java.nio.file.Paths
        import org.springframework.web.bind.annotation.GetMapping
        import org.springframework.web.bind.annotation.RequestParam
        import org.springframework.web.bind.annotation.RestController

        private val ALLOWED = setOf("a.txt", "b.txt")
        private val SAFE_NAME = Regex("[a-z]+")

        @RestController
        class FilesController {
            private val root: Path = Paths.get("/var/app/data")

            @GetMapping("/safe")
            fun safe(@RequestParam path: String): ByteArray {
                val out = root.resolve(path).normalize()
                if (!out.startsWith(root)) throw SecurityException("outside")
                return Files.readAllBytes(out)
            }

            @GetMapping("/unsafe")
            fun unsafe(@RequestParam path: String): ByteArray {
                val out = root.resolve(path)
                if (!out.startsWith(root)) throw SecurityException("outside")
                return Files.readAllBytes(out)
            }

            @GetMapping("/allow")
            fun allow(@RequestParam path: String): ByteArray {
                if (path !in ALLOWED) throw IllegalArgumentException()
                return Files.readAllBytes(Paths.get(path))
            }

            @GetMapping("/regex")
            fun regex(@RequestParam path: String): ByteArray {
                if (!SAFE_NAME.matches(path)) throw IllegalArgumentException()
                return Files.readAllBytes(Paths.get(path))
            }
        }
        """,
    )
    res = _scan(tmp_path)
    pfindings = _path_findings(res)
    assert len(pfindings) == 1
    assert pfindings[0].sink.line == 27


def test_java_crossfile_helper_guard(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "PathValidator.java",
        """
        import java.nio.file.Path;

        class PathValidator {
            static boolean isSafe(Path candidate, Path root) {
                Path norm = candidate.normalize();
                return norm.startsWith(root);
            }
        }
        """,
    )
    _write(
        tmp_path,
        "HelperController.java",
        """
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.nio.file.Paths;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class HelperController {
            private final Path root = Paths.get("/var/app/data");

            @GetMapping("/safe")
            byte[] safe(@RequestParam String path) throws Exception {
                Path out = root.resolve(path);
                if (!PathValidator.isSafe(out, root)) {
                    throw new SecurityException("outside");
                }
                return Files.readAllBytes(out);
            }

            @GetMapping("/tainted")
            byte[] tainted(@RequestParam String base, @RequestParam String path) throws Exception {
                Path dynRoot = Paths.get(base);
                Path out = dynRoot.resolve(path);
                if (!PathValidator.isSafe(out, dynRoot)) {
                    throw new SecurityException("outside");
                }
                return Files.readAllBytes(out);
            }
        }
        """,
    )
    res = _scan(tmp_path)
    pfindings = _path_findings(res)
    assert len(pfindings) == 1
    assert pfindings[0].sink.line == 29


def test_java_and_kotlin_wave10_soundness_regressions(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "Soundness.java",
        """
        import java.io.File;
        import java.io.FileInputStream;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.nio.file.Paths;
        import java.util.Set;
        import java.util.HashSet;
        import java.util.regex.Pattern;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class Soundness {
            private final Path root = Paths.get("/var/app");
            private static final Set<String> DUP = Set.of("ok");
            private static final Pattern NUM_FLAG = Pattern.compile("^[a-z]+$", 8);
            private static final Pattern DOLLAR_PAT = Pattern.compile("^[a-z]+$");
            private static final Pattern STRICT_PAT = Pattern.compile("\\\\A[a-z]+\\\\z");
            private String next;

            @GetMapping("/shadow-field")
            byte[] shadowField(@RequestParam String u) throws Exception {
                String root = new File(u).getCanonicalPath();
                if (!root.startsWith("/var/app")) {
                    throw new SecurityException();
                }
                return Files.readAllBytes(Path.of(root));
            }

            @GetMapping("/fallback-shadow")
            String fallbackShadow(@RequestParam String u) {
                this.next = u;
                if (!"ok".equals(next)) {
                    String next = "default";
                }
                return next;
            }

            @GetMapping("/bare-var")
            byte[] bareVar(@RequestParam String p) throws Exception {
                String base = "/";
                Path out = Path.of(base).resolve(p).normalize();
                if (!out.startsWith(Path.of(base))) {
                    throw new SecurityException();
                }
                return Files.readAllBytes(out);
            }

            @GetMapping("/bare-multi")
            byte[] bareMulti(@RequestParam String p) throws Exception {
                Path base = Path.of("/", "");
                Path out = base.resolve(p).normalize();
                if (!out.startsWith(base)) {
                    throw new SecurityException();
                }
                return Files.readAllBytes(out);
            }

            @GetMapping("/bare-dotdot")
            byte[] bareDotDot(@RequestParam String p) throws Exception {
                Path base = Path.of("/app", "..");
                Path out = base.resolve(p).normalize();
                if (!out.startsWith(base)) {
                    throw new SecurityException();
                }
                return Files.readAllBytes(out);
            }

            @GetMapping("/bare-norm")
            byte[] bareNorm(@RequestParam String p) throws Exception {
                Path out = Paths.get("/").normalize().resolve(p).normalize();
                if (!out.startsWith(Paths.get("/").normalize())) {
                    throw new SecurityException();
                }
                return Files.readAllBytes(out);
            }

            @GetMapping("/num-flag")
            FileInputStream numFlag(@RequestParam String name) throws Exception {
                if (!NUM_FLAG.matcher(name).find()) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }

            @GetMapping("/dollar-find")
            FileInputStream dollarFind(@RequestParam String name) throws Exception {
                if (!DOLLAR_PAT.matcher(name).find()) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }

            @GetMapping("/strict-find")
            FileInputStream strictFind(@RequestParam String name) throws Exception {
                if (!STRICT_PAT.matcher(name).find()) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }
        }

        class OtherClass {
            private static Set<String> DUP = new HashSet<>();

            FileInputStream dupAllow(String name) throws Exception {
                if (!DUP.contains(name)) {
                    throw new IllegalArgumentException();
                }
                return new FileInputStream(name);
            }
        }
        """,
    )
    _write(
        tmp_path,
        "SoundnessKt.kt",
        """
        import java.io.File
        import java.nio.file.Files
        import java.nio.file.Path
        import org.springframework.web.bind.annotation.GetMapping
        import org.springframework.web.bind.annotation.RequestParam
        import org.springframework.web.bind.annotation.RestController

        @RestController
        class SoundnessKt {
            val root: Path = Path.of("/var/app")

            @GetMapping("/kt-shadow")
            fun shadow(@RequestParam u: String): ByteArray {
                val root = File(u).canonicalPath
                if (!root.startsWith("/var/app")) throw SecurityException()
                return Files.readAllBytes(Path.of(root))
            }

            @GetMapping("/kt-reassign")
            fun reassign(@RequestParam u: String): ByteArray {
                var x = Path.of("/var/app")
                x = File(u).canonicalPath
                if (!x.startsWith("/var/app")) throw SecurityException()
                return Files.readAllBytes(Path.of(x))
            }

            @GetMapping("/kt-fallback-shadow")
            fun fallbackShadow(@RequestParam name: String): ByteArray {
                if (name != "ok") {
                    val name = "default"
                }
                return Files.readAllBytes(Path.of(name))
            }
        }
        """,
    )
    _write(
        tmp_path,
        "CustomUri.java",
        """
        import java.net.http.HttpClient;
        import java.net.http.HttpRequest;
        import java.net.http.HttpResponse;
        import java.util.Set;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        class CustomUri {
            private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com");

            static class URI {
                private final String h;
                URI(String s) { this.h = s; }
                String getHost() { return "api.example.com"; }
            }

            @GetMapping("/custom-uri")
            String fetch(@RequestParam String url) throws Exception {
                URI uri = new URI(url);
                if (!ALLOWED_HOSTS.contains(uri.getHost())) {
                    throw new IllegalArgumentException();
                }
                return HttpClient.newHttpClient()
                    .send(HttpRequest.newBuilder(java.net.URI.create(url)).build(), HttpResponse.BodyHandlers.ofString())
                    .body();
            }
        }
        """,
    )
    from rowan2.guards import _Foreign
    from rowan2.guards_jvm import jvm_facts
    from rowan2.schema import EvidenceTier, Finding, FlowStep, Severity, SourceKind, StepKind

    def _check(rel: str, src_line: int, src_snip: str, sink_line: int, sink_snip: str, cwe: str):
        f = Finding(
            id=f"{rel}:{sink_line}",
            rule="test",
            cwe=cwe,
            base_severity=Severity.high,
            severity=Severity.high,
            evidence_tier=EvidenceTier.taint_flow,
            source_kind=SourceKind.http_input,
            flow=[
                FlowStep(file=rel, line=src_line, column=1, snippet=src_snip, kind=StepKind.source),
                FlowStep(file=rel, line=sink_line, column=1, snippet=sink_snip, kind=StepKind.sink),
            ],
            message="m",
        )
        facts = jvm_facts(tmp_path / rel, tmp_path)
        assert facts is not None
        from rowan2.guards import _ir_check

        return _ir_check(facts, f, _Foreign(tmp_path, [f], []))[0]

    # Java regressions: all unsafe cases must return None; strictFind must be guarded.
    assert _check("Soundness.java", 24, "u", 29, "root", "CWE-22") is None
    assert _check("Soundness.java", 33, "u", 38, "next", "CWE-22") is None
    assert _check("Soundness.java", 42, "p", 48, "out", "CWE-22") is None
    assert _check("Soundness.java", 52, "p", 58, "out", "CWE-22") is None
    assert _check("Soundness.java", 62, "p", 68, "out", "CWE-22") is None
    assert _check("Soundness.java", 72, "p", 77, "out", "CWE-22") is None
    assert _check("Soundness.java", 81, "name", 85, "name", "CWE-22") is None
    assert _check("Soundness.java", 89, "name", 93, "name", "CWE-22") is None
    assert _check("Soundness.java", 97, "name", 101, "name", "CWE-22") == "regex"
    assert _check("Soundness.java", 108, "name", 112, "name", "CWE-22") is None

    # Kotlin regressions: all unsafe cases must return None.
    assert _check("SoundnessKt.kt", 13, "u", 16, "root", "CWE-22") is None
    assert _check("SoundnessKt.kt", 20, "u", 24, "x", "CWE-22") is None
    assert _check("SoundnessKt.kt", 28, "name", 32, "name", "CWE-22") is None

    # Custom URI class without java.net.URI import must not be trusted.
    assert _check("CustomUri.java", 20, "url", 26, "url", "CWE-918") is None
