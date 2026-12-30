"""v1's SCA unit tests, ported to rowan2.sca (vendored from rowan/passes/sca.py).

From tests/test_sca_parsers.py, test_sca_requirements_parser.py, test_sca_pom.py,
test_sca_size_cap.py, test_sca_transitive_deps.py, test_sca_affected_filtering.py,
test_sca_companion_files.py and test_cvss4.py. Tests of the parts left behind (run(),
its lockfile preference and degraded report, the shared network budget, reachability)
are not ported; the run() tests of what check_manifest also decides are rewritten
against check_manifest at the end."""

from __future__ import annotations

import json
import os
import signal
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from rowan2.cvss4 import base_score
from rowan2.sca import OSV_BATCH_CHUNK_SIZE, SCAPass, Severity, affected_for
from rowan2.versions import (
    is_exact_version,
    nearest_fixed_version,
    spec_overlaps_vulnerable_intervals,
)


def _write(tmp_path, name: str, content: str):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


class TestPipfile:
    def test_parses_packages_and_dev_packages(self, tmp_path):
        p = _write(
            tmp_path,
            "Pipfile",
            ('[packages]\nrequests = "*"\nflask = ">=2.0"\n\n[dev-packages]\npytest = "*"\n'),
        )
        pkgs = SCAPass()._extract_packages(p)
        names = {pk["name"] for pk in pkgs}
        assert names == {"requests", "flask", "pytest"}
        assert all(pk["ecosystem"] == "PyPI" for pk in pkgs)


class TestFindingProvenance:
    def test_dependency_finding_uses_manifest_as_file_location(self, tmp_path):
        manifest = _write(tmp_path, "requirements.txt", "requests==2.31.0\n")
        sca = SCAPass()
        package = {
            "name": "requests",
            "version": "2.31.0",
            "ecosystem": "PyPI",
            "direct": True,
            "source_file": str(manifest),
        }
        advisory = {
            "id": "CVE-2024-9999",
            "summary": "test advisory",
            "affected": [],
            "severity": [
                {
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }
            ],
        }
        with (
            patch.object(sca, "_query_osv_batch", return_value=[{"vulns": [advisory]}]),
            patch.object(sca, "_hydrate_vuln_details"),
        ):
            findings, dropped = sca._check_vulnerabilities([package])

        assert dropped == 0
        assert len(findings) == 1
        assert findings[0].file_path == str(manifest)
        assert findings[0].start_line == 0
        assert findings[0].metadata["source_file"] == str(manifest)


class TestPipfileLock:
    def test_parses_default_and_develop(self, tmp_path):
        p = _write(
            tmp_path,
            "Pipfile.lock",
            (
                '{"default": {"requests": {"version": "==2.28.0"}}, '
                '"develop": {"pytest": {"version": "==7.0.0"}}}'
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["requests"]["version"] == "2.28.0"
        assert by_name["pytest"]["ecosystem"] == "PyPI"


class TestPoetryLock:
    def test_parses_package_entries(self, tmp_path):
        p = _write(
            tmp_path,
            "poetry.lock",
            (
                '[[package]]\nname = "requests"\nversion = "2.28.0"\n\n'
                '[[package]]\nname = "flask"\nversion = "2.2.0"\n'
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        names = {pk["name"] for pk in pkgs}
        assert names == {"requests", "flask"}


class TestUvLock:
    def test_parses_package_entries(self, tmp_path):
        p = _write(
            tmp_path,
            "uv.lock",
            (
                '[[package]]\nname = "requests"\nversion = "2.28.0"\n\n'
                '[[package]]\nname = "flask"\nversion = "2.2.0"\n'
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        names = {pk["name"] for pk in pkgs}
        assert names == {"requests", "flask"}
        assert all(pk["ecosystem"] == "PyPI" for pk in pkgs)


class TestPackageLockJson:
    def test_parses_v2_packages_key(self, tmp_path):
        p = _write(
            tmp_path,
            "package-lock.json",
            ('{"packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}}}'),
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["lodash"]["version"] == "4.17.21"
        assert by_name["lodash"]["ecosystem"] == "npm"
        assert by_name["lodash"]["direct"] is True

    def test_parses_v1_dependencies_key(self, tmp_path):
        p = _write(
            tmp_path, "package-lock.json", ('{"dependencies": {"lodash": {"version": "4.17.21"}}}')
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["lodash"]["version"] == "4.17.21"
        assert by_name["lodash"]["ecosystem"] == "npm"

    def test_v1_uses_package_json_to_classify_transitives(self, tmp_path):
        _write(tmp_path, "package.json", '{"dependencies": {"express": "4.18.0"}}')
        p = _write(
            tmp_path,
            "package-lock.json",
            ('{"dependencies": {"express": {"version": "4.18.0"}, "qs": {"version": "6.5.0"}}}'),
        )
        by_name = {pk["name"]: pk for pk in SCAPass()._extract_packages(p)}
        assert by_name["express"]["direct"] is True
        assert by_name["qs"]["direct"] is False

    def test_parses_npm_shrinkwrap_with_same_lockfile_rules(self, tmp_path):
        p = _write(
            tmp_path,
            "npm-shrinkwrap.json",
            (
                '{"packages": {"": {"dependencies": {"lodash": "4.17.21"}}, '
                '"node_modules/lodash": {"version": "4.17.21"}}}'
            ),
        )
        by_name = {pk["name"]: pk for pk in SCAPass()._extract_packages(p)}
        assert by_name["lodash"]["version"] == "4.17.21"


class TestYarnLock:
    def test_parses_version_after_selector(self, tmp_path):
        p = _write(
            tmp_path,
            "yarn.lock",
            (
                'lodash@^4.17.0:\n  version "4.17.21"\n  resolved "https://x"\n\n'
                'left-pad@^1.0.0, left-pad@^1.3.0:\n  version "1.3.0"\n'
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["lodash"]["version"] == "4.17.21"
        assert by_name["left-pad"]["version"] == "1.3.0"


class TestPnpmLock:
    def test_parses_v6_packages_and_direct_names(self, tmp_path):
        _write(tmp_path, "package.json", '{"dependencies": {"express": "4.18.0"}}')
        p = _write(
            tmp_path,
            "pnpm-lock.yaml",
            (
                "lockfileVersion: '6.0'\n"
                "packages:\n"
                "  /express@4.18.0:\n"
                "    resolution: {integrity: sha512-x}\n"
                "  /qs@6.5.0:\n"
                "    resolution: {integrity: sha512-y}\n"
            ),
        )
        by_name = {pkg["name"]: pkg for pkg in SCAPass()._extract_packages(p)}
        assert by_name["express"]["version"] == "4.18.0"
        assert by_name["express"]["direct"] is True
        assert by_name["qs"]["direct"] is False


class TestGradleKotlin:
    def test_parses_common_coordinate_notation(self, tmp_path):
        p = _write(
            tmp_path,
            "build.gradle.kts",
            ('dependencies { implementation("org.example:widget:1.2.3") }\n'),
        )
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == [
            {
                "name": "org.example:widget",
                "version": "1.2.3",
                "ecosystem": "Maven",
                "direct": True,
            }
        ]

    def test_parses_gradle_map_notation(self, tmp_path):
        p = _write(
            tmp_path,
            "build.gradle",
            (
                "dependencies { implementation group: 'org.example', "
                "name: 'widget', version: '1.2.3' }\n"
            ),
        )
        assert SCAPass()._extract_packages(p)[0]["name"] == "org.example:widget"

    def test_two_part_coordinate_is_unpinned(self, tmp_path):
        """ktor-samples: version comes from a BOM or the Ktor plugin."""
        p = _write(
            tmp_path,
            "build.gradle.kts",
            (
                'plugins { id("org.jetbrains.kotlin.jvm") version "2.4.10" }\n'
                'repositories { maven { url = uri("https://maven.pkg.jetbrains.space/x") } }\n'
                "dependencies {\n"
                '    implementation("io.ktor:ktor-server-core-jvm")\n'
                '    implementation("org.example:widget:1.2.3")\n'
                "}\n"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == [
            {
                "name": "io.ktor:ktor-server-core-jvm",
                "version": "*",
                "ecosystem": "Maven",
                "direct": True,
            },
            {
                "name": "org.example:widget",
                "version": "1.2.3",
                "ecosystem": "Maven",
                "direct": True,
            },
        ]

    def test_property_version_resolved_from_gradle_properties(self, tmp_path):
        _write(tmp_path, "gradle.properties", "kotlin_version=2.4.10\nlogback_version=1.5.21\n")
        sub = tmp_path / "app"
        sub.mkdir()
        p = _write(
            sub,
            "build.gradle.kts",
            (
                "dependencies {\n"
                '    implementation("ch.qos.logback:logback-classic:$logback_version")\n'
                '    testImplementation("org.jetbrains.kotlin:kotlin-test-junit:${kotlin_version}")\n'
                '    implementation("org.example:widget:$missing_version")\n'
                "}\n"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk["version"] for pk in pkgs}
        assert by_name == {
            "ch.qos.logback:logback-classic": "1.5.21",
            "org.jetbrains.kotlin:kotlin-test-junit": "2.4.10",
            "org.example:widget": "*",
        }


class TestGradleVersionCatalog:
    def test_parses_literal_and_referenced_library_versions(self, tmp_path):
        p = _write(
            tmp_path,
            "libs.versions.toml",
            (
                '[versions]\nktor = "2.3.0"\n'
                "[libraries]\n"
                'ktor-core = { module = "io.ktor:ktor-client-core", version.ref = "ktor" }\n'
                'slf4j = { module = "org.slf4j:slf4j-api", version = "2.0.9" }\n'
                'bundle-only = { name = "ignored" }\n'
            ),
        )
        by_name = {pkg["name"]: pkg for pkg in SCAPass()._extract_packages(p)}
        assert by_name["io.ktor:ktor-client-core"]["version"] == "2.3.0"
        assert by_name["org.slf4j:slf4j-api"]["version"] == "2.0.9"
        assert "bundle-only" not in by_name

    def test_skips_unresolved_or_malformed_library_entries(self, tmp_path):
        p = _write(
            tmp_path,
            "libs.versions.toml",
            (
                "[libraries]\n"
                'missing-version = { module = "a:b" }\n'
                'invalid-module = { module = "a:b:c", version = "1" }\n'
            ),
        )
        assert SCAPass()._extract_packages(p) == []


class TestNuGetPackagesConfig:
    def test_parses_packages_config(self, tmp_path):
        p = _write(
            tmp_path,
            "packages.config",
            ('<packages><package id="Newtonsoft.Json" version="13.0.1" /></packages>'),
        )
        assert SCAPass()._extract_packages(p) == [
            {
                "name": "Newtonsoft.Json",
                "version": "13.0.1",
                "ecosystem": "NuGet",
                "direct": True,
            }
        ]

    def test_parses_csproj_package_references(self, tmp_path):
        p = _write(
            tmp_path,
            "app.csproj",
            (
                "<Project><ItemGroup>"
                '<PackageReference Include="Newtonsoft.Json" Version="13.0.1" />'
                '<PackageReference Include="Serilog"><Version>3.0.0</Version></PackageReference>'
                "</ItemGroup></Project>"
            ),
        )
        by_name = {pkg["name"]: pkg for pkg in SCAPass()._extract_packages(p)}
        assert by_name["Newtonsoft.Json"]["version"] == "13.0.1"
        assert by_name["Serilog"]["version"] == "3.0.0"

    def test_parses_packages_lock_json_direct_and_transitive(self, tmp_path):
        p = _write(
            tmp_path,
            "packages.lock.json",
            (
                '{"version": 1, "dependencies": {"net8.0": {'
                '"Newtonsoft.Json": {"type": "Direct", "requested": "[13, 14)", "resolved": "13.0.3"},'
                '"System.Text.Json": {"type": "Transitive", "resolved": "8.0.4"}'
                "}}}"
            ),
        )
        by_name = {pkg["name"]: pkg for pkg in SCAPass()._extract_packages(p)}
        assert by_name["Newtonsoft.Json"]["direct"] is True
        assert by_name["System.Text.Json"]["direct"] is False
        assert by_name["System.Text.Json"]["version"] == "8.0.4"

    def test_merges_packages_lock_frameworks(self, tmp_path):
        p = _write(
            tmp_path,
            "packages.lock.json",
            (
                '{"dependencies": {"net8.0": {"Example": {"resolved": "1.2.3"}}, '
                '"netstandard2.0": {"Example": {"type": "Direct", "resolved": "1.2.3"}}}}'
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        assert len(pkgs) == 1
        assert pkgs[0]["direct"] is True
        assert "net8.0" in pkgs[0]["frameworks"] and "netstandard2.0" in pkgs[0]["frameworks"]


class TestComposerDevDependencies:
    def test_parses_require_dev(self, tmp_path):
        p = _write(
            tmp_path,
            "composer.json",
            (
                '{"require": {"monolog/monolog": "^2.0"}, '
                '"require-dev": {"phpunit/phpunit": "^10.0"}}'
            ),
        )
        names = {pkg["name"] for pkg in SCAPass()._extract_packages(p)}
        assert names == {"monolog/monolog", "phpunit/phpunit"}


class TestMavenPom:
    def test_excludes_dependency_management_catalog(self, tmp_path):
        p = _write(
            tmp_path,
            "pom.xml",
            (
                "<project><dependencyManagement><dependencies>"
                "<dependency><groupId>org.example</groupId><artifactId>managed</artifactId>"
                "<version>1.0.0</version></dependency></dependencies></dependencyManagement>"
                "<dependencies><dependency><groupId>org.example</groupId>"
                "<artifactId>runtime</artifactId><version>2.0.0</version></dependency>"
                "</dependencies></project>"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        assert [pkg["name"] for pkg in pkgs] == ["org.example:runtime"]


class TestGoMod:
    def test_parses_require_block(self, tmp_path):
        p = _write(
            tmp_path,
            "go.mod",
            (
                "module example.com/foo\n\ngo 1.21\n\n"
                "require (\n"
                "\tgithub.com/pkg/errors v0.9.1\n"
                "\tgolang.org/x/text v0.3.7 // indirect\n"
                ")\n"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["github.com/pkg/errors"]["version"] == "v0.9.1"
        assert by_name["golang.org/x/text"]["ecosystem"] == "Go"

    def test_parses_single_line_require(self, tmp_path):
        p = _write(tmp_path, "go.mod", "module foo\n\nrequire github.com/pkg/errors v0.9.1\n")
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == [
            {
                "name": "github.com/pkg/errors",
                "version": "v0.9.1",
                "ecosystem": "Go",
                "direct": True,
            }
        ]

    def test_applies_remote_replace_version(self, tmp_path):
        p = _write(
            tmp_path,
            "go.mod",
            (
                "module example.com/foo\n\n"
                "require github.com/old/module v1.2.0\n"
                "replace github.com/old/module => github.com/new/module v1.3.0\n"
            ),
        )
        assert SCAPass()._extract_packages(p) == [
            {
                "name": "github.com/new/module",
                "version": "v1.3.0",
                "ecosystem": "Go",
                "direct": True,
            }
        ]

    def test_omits_local_replace(self, tmp_path):
        p = _write(
            tmp_path,
            "go.mod",
            (
                "module example.com/foo\n\n"
                "require github.com/old/module v1.2.0\n"
                "replace github.com/old/module => ../local-module\n"
            ),
        )
        assert SCAPass()._extract_packages(p) == []

    def test_go_work_inventories_bounded_local_modules(self, tmp_path):
        module = tmp_path / "services" / "api"
        module.mkdir(parents=True)
        _write(module, "go.mod", ("module example.com/api\n\nrequire golang.org/x/text v0.3.7\n"))
        p = _write(tmp_path, "go.work", "go 1.21\n\nuse (\n ./services/api\n)\n")
        assert SCAPass()._extract_packages(p) == [
            {
                "name": "golang.org/x/text",
                "version": "v0.3.7",
                "ecosystem": "Go",
                "direct": True,
            }
        ]

    def test_go_work_ignores_paths_outside_workspace(self, tmp_path):
        p = _write(tmp_path, "go.work", "go 1.21\nuse ../outside\n")
        assert SCAPass()._extract_packages(p) == []


class TestCargo:
    def test_cargo_workspace_dependencies_are_inventoried(self, tmp_path):
        p = _write(
            tmp_path,
            "Cargo.toml",
            (
                '[workspace]\nmembers = ["crates/app"]\n\n'
                '[workspace.dependencies]\nserde = { version = "1.0", features = ["derive"] }\n'
                'tokio = "1.36"\n'
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pkg["name"]: pkg for pkg in pkgs}
        assert by_name["serde"]["version"] == "^1.0"
        assert by_name["tokio"]["version"] == "^1.36"
        assert all(pkg["direct"] for pkg in pkgs)

    def test_cargo_toml_parses_dependencies(self, tmp_path):
        p = _write(
            tmp_path,
            "Cargo.toml",
            ('[dependencies]\nserde = "1.0"\ntokio = { version = "1", features = ["full"] }\n'),
        )
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["serde"]["version"] == "^1.0"
        assert by_name["tokio"]["version"] == "^1"
        assert by_name["serde"]["ecosystem"] == "crates.io"

    def test_cargo_bare_version_is_a_caret_range_not_a_pin(self, tmp_path):
        # In Cargo "0.23" means ^0.23: the lockfile may hold 0.23.46, not 0.23.0.
        p = _write(
            tmp_path,
            "Cargo.toml",
            '[dependencies]\nrustls = "0.23"\nring = ">=0.17, <0.18"\nrand = "~0.8"\n',
        )
        by_name = {pk["name"]: pk for pk in SCAPass()._extract_packages(p)}
        assert by_name["rustls"]["version"] == "^0.23"
        assert not is_exact_version(by_name["rustls"]["version"])
        assert by_name["ring"]["version"] == ">=0.17, <0.18"
        assert by_name["rand"]["version"] == "~0.8"

    def test_cargo_lock_parses_packages(self, tmp_path):
        p = _write(tmp_path, "Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.150"\n')
        pkgs = SCAPass()._extract_packages(p)
        assert len(pkgs) == 1
        assert pkgs[0]["name"] == "serde"
        assert pkgs[0]["version"] == "1.0.150"
        assert pkgs[0]["ecosystem"] == "crates.io"


class TestGemfile:
    def test_gemfile_parses_gem_declarations(self, tmp_path):
        p = _write(tmp_path, "Gemfile", "gem 'rails', '~> 7.0'\ngem \"rack\"\n")
        pkgs = SCAPass()._extract_packages(p)
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["rails"]["version"] == "~> 7.0"
        assert by_name["rack"]["version"] == "*"

    def test_gemfile_lock_parses_top_level_specs_only(self, tmp_path):
        p = _write(
            tmp_path,
            "Gemfile.lock",
            (
                "GEM\n  remote: https://rubygems.org/\n  specs:\n"
                "    actionpack (7.0.4)\n"
                "      actionview (= 7.0.4)\n"
                "    actionview (7.0.4)\n"
                "\nPLATFORMS\n  ruby\n"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        names = {pk["name"] for pk in pkgs}
        # Only the 4-space-indented top-level specs, not their nested deps.
        assert names == {"actionpack", "actionview"}
        by_name = {pk["name"]: pk for pk in pkgs}
        assert by_name["actionpack"]["version"] == "7.0.4"
        assert by_name["actionpack"]["ecosystem"] == "RubyGems"


class TestPomXml:
    def test_parses_dependency_elements(self, tmp_path):
        p = _write(
            tmp_path,
            "pom.xml",
            (
                "<project>\n<dependencies>\n<dependency>\n"
                "<groupId>com.fasterxml.jackson.core</groupId>\n"
                "<artifactId>jackson-databind</artifactId>\n"
                "<version>2.13.0</version>\n"
                "</dependency>\n</dependencies>\n</project>\n"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == [
            {
                "name": "com.fasterxml.jackson.core:jackson-databind",
                "version": "2.13.0",
                "ecosystem": "Maven",
                "direct": True,
            }
        ]

    def test_malformed_xml_returns_empty_not_raises(self, tmp_path):
        p = _write(tmp_path, "pom.xml", "<project><unterminated>\n")
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == []

    def test_xxe_billion_laughs_is_rejected_not_expanded(self, tmp_path):
        """defusedxml must reject entity-expansion attacks from a scanned
        (untrusted) pom.xml instead of expanding them."""
        p = _write(
            tmp_path,
            "pom.xml",
            (
                '<?xml version="1.0"?>\n'
                "<!DOCTYPE lolz [\n"
                '  <!ENTITY lol "lol">\n'
                '  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
                "]>\n"
                "<project><dependencies><dependency>"
                "<groupId>&lol2;</groupId><artifactId>x</artifactId><version>1</version>"
                "</dependency></dependencies></project>\n"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == []


class TestBuildGradle:
    def test_parses_string_notation_dependencies(self, tmp_path):
        p = _write(
            tmp_path,
            "build.gradle",
            (
                "dependencies {\n"
                "    implementation 'com.squareup.okhttp3:okhttp:4.10.0'\n"
                '    testImplementation "junit:junit:4.13.2"\n'
                "}\n"
            ),
        )
        pkgs = SCAPass()._extract_packages(p)
        names = {pk["name"] for pk in pkgs}
        assert "com.squareup.okhttp3:okhttp" in names
        assert "junit:junit" in names


class TestComposer:
    def test_composer_json_parses_require(self, tmp_path):
        p = _write(
            tmp_path, "composer.json", '{"require": {"monolog/monolog": "^2.0", "php": ">=8.0"}}'
        )
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == [
            {
                "name": "monolog/monolog",
                "version": "^2.0",
                "ecosystem": "Packagist",
                "direct": True,
            }
        ]

    def test_composer_lock_parses_packages(self, tmp_path):
        p = _write(
            tmp_path,
            "composer.lock",
            '{"packages": [{"name": "monolog/monolog", "version": "2.8.0"}]}',
        )
        pkgs = SCAPass()._extract_packages(p)
        assert len(pkgs) == 1
        assert pkgs[0]["name"] == "monolog/monolog"
        assert pkgs[0]["version"] == "2.8.0"
        assert pkgs[0]["ecosystem"] == "Packagist"
        assert pkgs[0]["direct"] is True  # no companion composer.json in this fixture dir


class TestUnknownDetectedFileHasNoParser:
    def test_returns_empty_list_not_error(self, tmp_path):
        # Simulates a detected-but-genuinely-unparseable manifest shape.
        p = _write(tmp_path, "unexpected.lock", "garbage")
        # _extract_packages dispatches purely on filename; an unrecognized
        # name (one that wouldn't even match REQUIREMENT_PATTERNS in
        # practice) must not raise.
        pkgs = SCAPass()._extract_packages(p)
        assert pkgs == []


class TestOsvBatchChunking:
    def test_pagination_only_requeries_active_packages(self):
        sca = SCAPass()
        packages = [
            {"name": "paginated", "version": "1.0", "ecosystem": "PyPI"},
            {"name": "complete", "version": "1.0", "ecosystem": "PyPI"},
        ]
        responses = iter(
            [
                {
                    "results": [
                        {"vulns": [{"id": "VULN-1"}], "next_page_token": "page-2"},
                        {"vulns": [{"id": "VULN-2"}]},
                    ]
                },
                {"results": [{"vulns": [{"id": "VULN-3"}], "next_page_token": "page-3"}]},
                {"results": [{"vulns": [{"id": "VULN-4"}]}]},
            ]
        )

        def fake_post(*_args, **_kwargs):
            response = MagicMock()
            response.raise_for_status.return_value = None
            response.json.return_value = next(responses)
            return response

        with patch("httpx.post", side_effect=fake_post) as mock_post:
            results = sca._query_osv_batch(packages)

        assert results is not None
        assert [v["id"] for v in results[0]["vulns"]] == ["VULN-1", "VULN-3", "VULN-4"]
        assert [v["id"] for v in results[1]["vulns"]] == ["VULN-2"]
        assert [len(call.kwargs["json"]["queries"]) for call in mock_post.call_args_list] == [
            2,
            1,
            1,
        ]
        assert [
            query.get("page_token")
            for query in mock_post.call_args_list[1].kwargs["json"]["queries"]
        ] == ["page-2"]

    def test_pagination_repeated_token_marks_chunk_unchecked(self):
        sca = SCAPass()
        package = [{"name": "stuck", "version": "1.0", "ecosystem": "PyPI"}]

        def fake_post(*_args, **_kwargs):
            response = MagicMock()
            response.raise_for_status.return_value = None
            response.json.return_value = {
                "results": [{"vulns": [], "next_page_token": "same-token"}]
            }
            return response

        with patch("httpx.post", side_effect=fake_post), patch("time.sleep"):
            assert sca._query_osv_batch(package) is None

    def test_large_package_list_is_split_into_chunks(self):
        sca = SCAPass()
        packages = [
            {"name": f"pkg{i}", "version": "1.0", "ecosystem": "PyPI"}
            for i in range(OSV_BATCH_CHUNK_SIZE + 50)
        ]

        def fake_post(*_args, json, **_kwargs):
            response = MagicMock()
            response.raise_for_status.return_value = None
            response.json.return_value = {"results": [{"vulns": []} for _ in json["queries"]]}
            return response

        with patch("httpx.post", side_effect=fake_post) as mock_post:
            _, dropped = sca._check_vulnerabilities(packages)

        assert dropped == 0
        assert mock_post.call_count == 2
        first_call_queries = mock_post.call_args_list[0].kwargs["json"]["queries"]
        second_call_queries = mock_post.call_args_list[1].kwargs["json"]["queries"]
        assert len(first_call_queries) == OSV_BATCH_CHUNK_SIZE
        assert len(second_call_queries) == 50

    def test_small_package_list_is_a_single_request(self):
        sca = SCAPass()
        packages = [{"name": "requests", "version": "2.0", "ecosystem": "PyPI"}]

        fake_response = MagicMock()
        fake_response.raise_for_status.return_value = None
        fake_response.json.return_value = {"results": [{"vulns": []}]}

        with patch("httpx.post", return_value=fake_response) as mock_post:
            _, dropped = sca._check_vulnerabilities(packages)

        assert dropped == 0
        assert mock_post.call_count == 1

    def test_one_chunk_failing_does_not_misalign_another_chunks_results(self):
        """If chunk 1 fails after retries, chunk 2's results must still pair
        with chunk 2's packages, not get shifted."""
        sca = SCAPass()
        chunk_size = OSV_BATCH_CHUNK_SIZE
        packages = [
            {"name": f"bad{i}", "version": "1.0", "ecosystem": "PyPI"} for i in range(chunk_size)
        ] + [{"name": "vulnerable-pkg", "version": "1.0", "ecosystem": "PyPI"}]

        call_count = 0

        def fake_post(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            queries = kwargs["json"]["queries"]
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            if len(queries) == chunk_size:
                raise __import__("httpx").ConnectError("boom")
            resp.json.return_value = {
                "results": [{"vulns": [{"id": "CVE-2099-0001", "summary": "test vuln"}]}]
            }
            return resp

        with patch("httpx.post", side_effect=fake_post), patch("time.sleep"):
            findings, dropped = sca._check_vulnerabilities(packages)

        assert len(findings) == 1
        assert findings[0].metadata["package"] == "vulnerable-pkg"
        assert dropped == chunk_size


class TestVulnFunctionLookupNormalization:
    """#111: underscored package names (huggingface_hub) must still resolve
    to their vulnerable-function list -- the lookup key strips '_' but the
    map keys didn't, so the lookup could never match."""

    def test_underscored_package_name_matches(self):
        from rowan2.versions import get_vulnerable_functions

        assert get_vulnerable_functions("huggingface_hub") != []

    def test_hyphenated_package_name_matches(self):
        from rowan2.versions import get_vulnerable_functions

        assert get_vulnerable_functions("huggingface-hub") != []

    def test_underscored_and_hyphenated_forms_agree(self):
        from rowan2.versions import get_vulnerable_functions

        assert get_vulnerable_functions("huggingface_hub") == get_vulnerable_functions(
            "huggingface-hub"
        )


class TestCvssSeverityMapping:
    """#114: the old alias-scans-for-'CRITICAL' check was dead code (aliases
    are CVE/GHSA ids, never containing that word); severity should come from
    OSV's structured severity[] CVSS data instead."""

    def test_cvss_v3_vector_critical(self):
        sca = SCAPass()
        vuln = {
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
            ]
        }
        assert sca._map_osv_severity(vuln).value == "critical"

    def test_cvss_v3_vector_medium(self):
        sca = SCAPass()
        vuln = {
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}
            ]
        }
        assert sca._map_osv_severity(vuln).value == "low"

    def test_bare_numeric_score(self):
        sca = SCAPass()
        vuln = {"severity": [{"type": "CVSS_V3", "score": "9.8"}]}
        assert sca._map_osv_severity(vuln).value == "critical"

    def test_alias_containing_the_word_critical_is_not_used(self):
        """Regression guard for the removed dead check: an alias that
        happens to contain 'CRITICAL' must not influence severity."""
        sca = SCAPass()
        vuln = {"aliases": ["GHSA-CRITICAL-XYZW"], "database_specific": {"severity": "LOW"}}
        assert sca._map_osv_severity(vuln).value != "critical"

    def test_falls_back_to_database_specific_severity(self):
        sca = SCAPass()
        vuln = {"database_specific": {"severity": "HIGH"}}
        assert sca._map_osv_severity(vuln).value == "high"


class TestReadTextSizeCap:
    """Issue #227 (related item): _read_text had no size cap at all, so a
    planted multi-GB dependency manifest would OOM the process."""

    def test_oversized_file_is_not_read(self, tmp_path):
        p = tmp_path / "requirements.txt"
        with open(p, "wb") as f:
            f.seek(SCAPass.MAX_DEP_FILE_BYTES + 1)
            f.write(b"x")
        assert p.stat().st_size > SCAPass.MAX_DEP_FILE_BYTES

        assert SCAPass()._read_text(p) is None

    def test_normal_sized_file_still_read(self, tmp_path):
        p = tmp_path / "requirements.txt"
        p.write_text("requests==2.31.0\n")

        assert SCAPass()._read_text(p) == "requests==2.31.0\n"


def _parse(tmp_path, content: str):
    p = tmp_path / "requirements.txt"
    p.write_text(content, encoding="utf-8")
    return SCAPass()._parse_requirements_txt(p)


def _by_name(packages):
    return {p["name"]: p["version"] for p in packages}


def test_ranged_requirements_kept(tmp_path):
    # SC-01: only the `==` pin survived; the three ranged deps vanished.
    got = _by_name(_parse(tmp_path, "requests>=2.25.0\nflask~=2.0\nurllib3<1.26\ndjango==3.2.0\n"))
    assert got == {
        "requests": ">=2.25.0",
        "flask": "~=2.0",
        "urllib3": "<1.26",
        "django": "3.2.0",
    }


def test_hashed_pins_continued_over_lines_are_exact(tmp_path):
    # pip-compile / uv pip compile --generate-hashes writes each pin with a `\`
    # continuation and its hashes on the next lines; the `\` stayed in the version, so
    # every pin read as not pinned (111 false alarms on hayward-verify, 2026-11-03).
    got = _by_name(
        _parse(
            tmp_path,
            "annotated-types==0.8.0 \\\n"
            "    --hash=sha256:13b2 \\\n"
            "    --hash=sha256:f072\n"
            "    # via pydantic\n"
            "cffi==2.1.1 \\\r\n"
            "    --hash=sha256:046b\n"
            "requests[socks]>=2.31 \\\n"
            "    ; python_version >= '3.8'\n",
        )
    )
    assert got == {"annotated-types": "0.8.0", "cffi": "2.1.1", "requests": ">=2.31"}


def test_url_requirement_does_not_crash_or_duplicate(tmp_path):
    # SC-02: a first non-matching line raised UnboundLocalError; a later one
    # re-appended the previous package under stale locals.
    got = _parse(
        tmp_path, "mypkg @ https://example.invalid/x.whl\nrequests==2.0\nother @ git+https://x/y\n"
    )
    assert [p["name"] for p in got] == ["requests"]


def test_markers_and_hashes_stripped(tmp_path):
    # SC-03: markers and hashes were folded into the version string.
    got = _by_name(
        _parse(
            tmp_path,
            "requests==2.0 ; python_version<'3.8'\n"
            "numpy==1.0 --hash=sha256:abc\n"
            "flask>=2.0; sys_platform == 'linux'\n"
            "click[extra]==8.1  # pinned\n",
        )
    )
    assert got == {"requests": "2.0", "numpy": "1.0", "flask": ">=2.0", "click": "8.1"}


def test_bare_name_is_unpinned(tmp_path):
    got = _by_name(_parse(tmp_path, "requests\n"))
    assert got == {"requests": "*"}


def test_osv_query_strips_v_prefix():
    # SC-07: go.mod `v1.2.3` is an exact pin, sent to OSV as `1.2.3`.
    from unittest.mock import MagicMock, patch

    sca = SCAPass()
    resp = MagicMock(status_code=200)
    resp.json.return_value = {"results": [{"vulns": []}]}
    resp.raise_for_status.return_value = None
    with patch("rowan2.sca.httpx.post", return_value=resp) as post:
        sca._query_osv_batch(
            [{"name": "golang.org/x/net", "version": "v0.30.0", "ecosystem": "Go"}]
        )
    body = post.call_args.kwargs["json"]
    assert body["queries"][0]["version"] == "0.30.0"


_POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.4.2</version>
  <properties>
    <spring.version>5.3.0</spring.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>${spring.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>shared</artifactId>
      <version>${project.version}</version>
    </dependency>
    <dependency>
      <groupId>org.x</groupId>
      <artifactId>unknown</artifactId>
      <version>${not.defined}</version>
    </dependency>
  </dependencies>
</project>
"""


def test_property_versions_resolved(tmp_path):
    (tmp_path / "pom.xml").write_text(_POM)
    versions = {p["name"]: p["version"] for p in SCAPass()._parse_pom_xml(tmp_path / "pom.xml")}
    assert versions["org.springframework:spring-core"] == "5.3.0"
    assert is_exact_version(versions["org.springframework:spring-core"])
    assert versions["com.example:shared"] == "1.4.2"
    assert versions["org.x:unknown"] == "${not.defined}"  # unresolved stays literal


def test_requirements_and_package_json_respect_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(SCAPass, "MAX_DEP_FILE_BYTES", 1)
    (tmp_path / "requirements.txt").write_text("django==3.2.0\n")
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.20"}}')
    scanner = SCAPass()
    assert scanner._extract_packages(tmp_path / "requirements.txt") == []
    assert scanner._extract_packages(tmp_path / "package.json") == []


def test_package_json_that_is_not_an_object_is_ignored(tmp_path):
    (tmp_path / "package.json").write_text("[]")
    assert SCAPass()._extract_packages(tmp_path / "package.json") == []


class TestPoetryLockChainAttribution:
    def test_transitive_package_gets_chain_via_direct_dependency(self, tmp_path):
        _write(
            tmp_path,
            "pyproject.toml",
            ('[tool.poetry.dependencies]\npython = "^3.10"\nrequests = "^2.28.0"\n'),
        )
        _write(
            tmp_path,
            "poetry.lock",
            (
                '[[package]]\nname = "requests"\nversion = "2.28.0"\n'
                "[package.dependencies]\n"
                'urllib3 = ">=1.21.1,<3"\n\n'
                '[[package]]\nname = "urllib3"\nversion = "1.26.5"\n'
            ),
        )
        pkgs = SCAPass()._extract_packages(tmp_path / "poetry.lock")
        by_name = {pk["name"]: pk for pk in pkgs}

        assert by_name["requests"]["direct"] is True
        assert by_name["requests"]["chain"] == ["requests"]

        assert by_name["urllib3"]["direct"] is False
        assert by_name["urllib3"]["chain"] == ["requests", "urllib3"]

    def test_no_companion_manifest_defaults_everything_direct(self, tmp_path):
        """Best-effort per issue #80: without a manifest to cross-reference,
        don't guess at transitivity -- treat every package as direct rather
        than mislabeling something we can't actually determine."""
        _write(tmp_path, "poetry.lock", ('[[package]]\nname = "requests"\nversion = "2.28.0"\n'))
        pkgs = SCAPass()._extract_packages(tmp_path / "poetry.lock")
        assert pkgs[0]["direct"] is True
        assert pkgs[0]["chain"] is None


class TestLockfileRequiredBy:
    """Which other installed packages need a package: the repo's own (an editable or
    virtual uv source, a poetry path dependency) and the package itself do not count."""

    def test_uv_lock(self, tmp_path):
        _write(
            tmp_path,
            "uv.lock",
            (
                'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n'
                'source = { editable = "." }\n'
                'dependencies = [{ name = "anyio" }, { name = "httpx" }]\n\n'
                '[[package]]\nname = "member"\nversion = "0.1.0"\n'
                'source = { virtual = "packages/member" }\ndependencies = [{ name = "anyio" }]\n\n'
                '[[package]]\nname = "httpx"\nversion = "0.28.1"\n'
                'dependencies = [{ name = "anyio" }, { name = "httpx" }]\n\n'
                '[[package]]\nname = "anyio"\nversion = "4.14.0"\n\n'
                '[[package]]\nname = "uvicorn"\nversion = "0.30.0"\n\n'
                '[package.optional-dependencies]\nstandard = [{ name = "anyio" }]\n'
            ),
        )
        by_name = {pk["name"]: pk for pk in SCAPass()._extract_packages(tmp_path / "uv.lock")}
        # uvicorn needs anyio only through an extra: still code that may call it
        assert by_name["anyio"]["required_by"] == ["httpx", "uvicorn"]
        assert by_name["httpx"]["required_by"] == []

    def test_poetry_lock(self, tmp_path):
        _write(
            tmp_path,
            "poetry.lock",
            (
                '[[package]]\nname = "requests"\nversion = "2.28.0"\n'
                '[package.dependencies]\nurllib3 = ">=1.21.1,<3"\n\n'
                '[[package]]\nname = "local"\nversion = "0.1.0"\n'
                '[package.source]\ntype = "directory"\nurl = "libs/local"\n'
                '[package.dependencies]\nurllib3 = "*"\n\n'
                '[[package]]\nname = "urllib3"\nversion = "1.26.5"\n'
            ),
        )
        by_name = {pk["name"]: pk for pk in SCAPass()._extract_packages(tmp_path / "poetry.lock")}
        assert by_name["urllib3"]["required_by"] == ["requests"]


class TestNpmLockChainFromInstallPath:
    def test_transitive_package_chain_derived_from_nesting_path(self, tmp_path):
        data = {
            "packages": {
                "": {},
                "node_modules/express": {"version": "4.18.0"},
                "node_modules/express/node_modules/qs": {"version": "6.5.0"},
            }
        }
        _write(tmp_path, "package-lock.json", json.dumps(data))
        pkgs = SCAPass()._extract_packages(tmp_path / "package-lock.json")
        by_name = {pk["name"]: pk for pk in pkgs}

        assert by_name["express"]["direct"] is True
        assert by_name["express"]["chain"] == ["express"]

        assert by_name["qs"]["direct"] is False
        assert by_name["qs"]["chain"] == ["express", "qs"]

    def test_hoisted_transitive_package_uses_root_dependencies(self, tmp_path):
        data = {
            "packages": {
                "": {"dependencies": {"express": "4.18.0"}},
                "node_modules/express": {"version": "4.18.0"},
                "node_modules/qs": {"version": "6.5.0"},
            }
        }
        _write(tmp_path, "package-lock.json", json.dumps(data))
        by_name = {
            p["name"]: p for p in SCAPass()._extract_packages(tmp_path / "package-lock.json")
        }
        assert by_name["express"]["direct"] is True
        assert by_name["qs"]["direct"] is False


class TestAcceptanceCleanDirectVulnerableTransitive:
    """Issue #80's acceptance criterion: a project with a clean direct
    dependency but a vulnerable transitive dependency must report the CVE,
    labeled transitive, with the dependency chain."""

    def test_transitive_cve_reported_with_chain(self, tmp_path):
        _write(
            tmp_path,
            "pyproject.toml",
            ('[tool.poetry.dependencies]\npython = "^3.10"\nrequests = "^2.28.0"\n'),
        )
        _write(
            tmp_path,
            "poetry.lock",
            (
                '[[package]]\nname = "requests"\nversion = "2.28.0"\n'
                "[package.dependencies]\n"
                'urllib3 = ">=1.21.1,<3"\n\n'
                '[[package]]\nname = "urllib3"\nversion = "1.26.5"\n'
            ),
        )
        sca = SCAPass()
        packages = sca._extract_packages(tmp_path / "poetry.lock")

        def fake_post(url, json, timeout):
            results = []
            for q in json["queries"]:
                if q["package"]["name"] == "urllib3":
                    results.append({"vulns": [{"id": "GHSA-urllib3", "summary": "CRLF injection"}]})
                else:
                    results.append({"vulns": []})
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {"results": results}
            return resp

        with patch("httpx.post", side_effect=fake_post):
            findings, dropped = sca._check_vulnerabilities(packages)

        assert dropped == 0
        assert len(findings) == 1
        f = findings[0]
        assert f.metadata["package"] == "urllib3"
        assert f.metadata["direct"] is False
        assert f.metadata["dependency_chain"] == ["requests", "urllib3"]


class TestVersionRangeMatching:
    """Manifest-only range specs (no lockfile pin) must be resolved against
    OSV's affected ranges rather than sent verbatim as an exact version."""

    def _vuln_response(self, fixed: str):
        return {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-test",
                            "summary": "test vuln",
                            "affected": [
                                {
                                    "ranges": [
                                        {
                                            "type": "ECOSYSTEM",
                                            "events": [
                                                {"introduced": "0"},
                                                {"fixed": fixed},
                                            ],
                                        }
                                    ]
                                }
                            ],
                        }
                    ],
                }
            ],
        }

    def test_pip_range_spec_overlapping_vulnerable_range_is_reported(self):
        sca = SCAPass()
        packages = [{"name": "django", "version": ">=1.0,<2.0", "ecosystem": "PyPI"}]

        captured = {}

        def fake_post(url, json, timeout):
            captured["query"] = json
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = self._vuln_response(fixed="1.5.0")
            return resp

        with patch("httpx.post", side_effect=fake_post):
            findings, dropped = sca._check_vulnerabilities(packages)

        # No exact version sent -- OSV can't solve a range, only check one.
        assert "version" not in captured["query"]["queries"][0]
        assert dropped == 0
        assert len(findings) == 1
        assert findings[0].metadata.get("version_indeterminate") is not True

    def test_pip_range_spec_entirely_above_fixed_version_is_not_reported(self):
        """>=2.0 can never select a version below the 1.5.0 fix -- no overlap."""
        sca = SCAPass()
        packages = [{"name": "django", "version": ">=2.0", "ecosystem": "PyPI"}]

        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = self._vuln_response(fixed="1.5.0")
            return resp

        with patch("httpx.post", side_effect=fake_post):
            findings, dropped = sca._check_vulnerabilities(packages)

        assert dropped == 0
        assert findings == []

    def test_npm_caret_range_overlapping_vulnerable_range_is_reported(self):
        sca = SCAPass()
        packages = [{"name": "lodash", "version": "^3.0.0", "ecosystem": "npm"}]

        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = self._vuln_response(fixed="4.0.0")
            return resp

        with patch("httpx.post", side_effect=fake_post):
            findings, dropped = sca._check_vulnerabilities(packages)

        assert dropped == 0
        assert len(findings) == 1

    def test_npm_caret_range_above_fixed_version_is_not_reported(self):
        sca = SCAPass()
        packages = [{"name": "lodash", "version": "^5.0.0", "ecosystem": "npm"}]

        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = self._vuln_response(fixed="4.0.0")
            return resp

        with patch("httpx.post", side_effect=fake_post):
            findings, dropped = sca._check_vulnerabilities(packages)

        assert dropped == 0
        assert findings == []

    def test_unparseable_range_is_kept_and_flagged_indeterminate(self):
        """An OR-combined npm range ("||") isn't solved by this module --
        must not silently drop a possible vulnerability; keep it, flagged."""
        sca = SCAPass()
        packages = [{"name": "lodash", "version": "^3.0.0 || ^4.5.0", "ecosystem": "npm"}]

        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = self._vuln_response(fixed="4.0.0")
            return resp

        with patch("httpx.post", side_effect=fake_post):
            findings, dropped = sca._check_vulnerabilities(packages)

        assert dropped == 0
        assert len(findings) == 1
        assert findings[0].metadata["version_indeterminate"] is True
        assert findings[0].confidence < 0.8

    def test_exact_pinned_version_still_sent_directly_to_osv(self):
        """A lockfile-resolved exact version must still be queried the old
        way (version field sent directly) -- no behavior change there."""
        sca = SCAPass()
        packages = [{"name": "django", "version": "1.2.3", "ecosystem": "PyPI"}]

        captured = {}

        def fake_post(url, json, timeout):
            captured["query"] = json
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {"results": [{"vulns": []}]}
            return resp

        with patch("httpx.post", side_effect=fake_post):
            sca._check_vulnerabilities(packages)

        assert captured["query"]["queries"][0]["version"] == "1.2.3"


class TestVulnHydration:
    """OSV querybatch returns only {id, modified} per vuln; the rich fields
    (summary/affected/aliases/severity) must be fetched per-id from
    /v1/vulns/{id}. Without this, severity, range-filtering, EPSS aliasing,
    nearest-fix, and advisory reachability all silently no-op on real scans."""

    def test_thin_querybatch_entry_is_hydrated(self):
        sca = SCAPass()
        packages = [{"name": "django", "version": "2.0.0", "ecosystem": "PyPI"}]

        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            # thin: only id + modified, exactly like the real endpoint
            resp.json.return_value = {
                "results": [
                    {
                        "vulns": [
                            {"id": "GHSA-thin-1234", "modified": "2024-01-01T00:00:00Z"},
                        ]
                    }
                ]
            }
            return resp

        def fake_get(url, timeout):
            assert url.endswith("/GHSA-thin-1234")  # hydration hit the vuln endpoint
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {
                "id": "GHSA-thin-1234",
                "summary": "SQL injection in django",
                "aliases": ["CVE-2099-0001"],
                "affected": [
                    {
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "2.5.0"},
                                ],
                            }
                        ]
                    }
                ],
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ],
            }
            return resp

        with patch("httpx.post", side_effect=fake_post), patch("httpx.get", side_effect=fake_get):
            findings, _ = sca._check_vulnerabilities(packages)

        assert len(findings) == 1
        f = findings[0]
        # rich fields from the hydrated record flowed through:
        assert "SQL injection" in f.message
        assert f.metadata["aliases"] == ["CVE-2099-0001"]
        assert f.metadata["fixed_version"] == "2.5.0"  # from affected.fixed
        assert f.severity.value == "critical"  # from the CVSS vector

    def test_hydration_failure_falls_back_to_minimal_entry(self):
        sca = SCAPass()
        packages = [{"name": "django", "version": "2.0.0", "ecosystem": "PyPI"}]

        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {
                "results": [
                    {
                        "vulns": [
                            {"id": "GHSA-fail-1", "modified": "2024-01-01T00:00:00Z"},
                        ]
                    }
                ]
            }
            return resp

        import httpx

        # hydration 404s -> finding still emitted from the minimal entry
        with (
            patch("httpx.post", side_effect=fake_post),
            patch("httpx.get", side_effect=httpx.HTTPError("404")),
        ):
            findings, _ = sca._check_vulnerabilities(packages)
        assert len(findings) == 1
        assert findings[0].metadata["cve_id"] == "GHSA-fail-1"

    def test_hydration_failure_is_marked_on_retained_finding(self):
        sca = SCAPass()
        packages = [{"name": "django", "version": "2.0.0", "ecosystem": "PyPI"}]

        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {
                "results": [{"vulns": [{"id": "GHSA-fail-mark", "modified": "2024-01-01"}]}]
            }
            return resp

        import httpx

        with (
            patch("httpx.post", side_effect=fake_post),
            patch("httpx.get", side_effect=httpx.HTTPError("503")),
        ):
            findings, _ = sca._check_vulnerabilities(packages)

        assert len(findings) == 1
        assert findings[0].metadata["advisory_hydration_failed"] is True
        assert sca._hydration_failures == {"GHSA-fail-mark"}


class TestRemediationFixVersion:
    """Each SCA finding should surface the nearest safe version to upgrade to,
    extracted from OSV's own `fixed` events -- the actionable 'upgrade to X'
    signal commercial SCA tools provide."""

    def _fake_post(self, fixed: str):
        def fake_post(url, json, timeout):
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-fix",
                                "summary": "vuln",
                                "affected": [
                                    {
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": fixed},
                                                ],
                                            }
                                        ]
                                    }
                                ],
                            }
                        ]
                    }
                ]
            }
            return resp

        return fake_post

    def test_fix_version_in_metadata_and_message(self):
        sca = SCAPass()
        packages = [{"name": "django", "version": "1.2.3", "ecosystem": "PyPI"}]
        with patch("httpx.post", side_effect=self._fake_post("1.5.0")):
            findings, _ = sca._check_vulnerabilities(packages)
        assert len(findings) == 1
        assert findings[0].metadata["fixed_version"] == "1.5.0"
        assert "upgrade to >= 1.5.0" in findings[0].message

    def test_no_fix_version_when_current_already_patched(self):
        sca = SCAPass()
        packages = [{"name": "django", "version": "1.5.0", "ecosystem": "PyPI"}]
        # OSV would not normally return a vuln for a patched exact version,
        # but if it does, we must not advise a downgrade/no-op upgrade.
        with patch("httpx.post", side_effect=self._fake_post("1.5.0")):
            findings, _ = sca._check_vulnerabilities(packages)
        assert len(findings) == 1
        assert "fixed_version" not in findings[0].metadata
        assert "upgrade to" not in findings[0].message


_ADVISORY = [
    {
        "package": {"name": "example.com/foo", "ecosystem": "Go"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.4.0"}]}],
    },
    {
        "package": {"name": "example.com/foo/v2", "ecosystem": "Go"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.1.0"}]}],
    },
]


def test_multi_package_advisory_scoped():
    affected = affected_for({"name": "example.com/foo", "ecosystem": "Go"}, _ADVISORY)
    assert spec_overlaps_vulnerable_intervals(">=1.5.0", affected) is False
    assert nearest_fixed_version("1.3.0", affected) == "1.4.0"
    assert nearest_fixed_version("1.5.0", affected) != "2.1.0"


def test_pypi_names_normalise_and_unknown_package_falls_back():
    entry = {"package": {"name": "Zope.Interface", "ecosystem": "PyPI"}, "ranges": []}
    assert affected_for({"name": "zope-interface", "ecosystem": "PyPI"}, [entry]) == [entry]
    bare = [{"ranges": []}]  # no package field: keep the old behaviour
    assert affected_for({"name": "x", "ecosystem": "npm"}, bare) == bare


_FIXTURE = Path(__file__).parent / "fixtures" / "cvss4_reference_scores.json"


def test_matches_reference_calculator():
    scores = json.loads(_FIXTURE.read_text(encoding="utf-8"))["scores"]
    mismatches = {v: (ref, base_score(v)) for v, ref in scores.items() if base_score(v) != ref}
    assert len(scores) > 1000
    assert mismatches == {}


def test_invalid_vectors_are_not_scored():
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is None
    assert base_score("CVSS:4.0/AV:N/AC:L") is None  # missing base metrics
    assert base_score("CVSS:4.0/AV:Q/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N") is None


def test_cvss4_critical_mapped():
    """SC-15: a CVSS-4-only critical advisory was MEDIUM by default."""
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert SCAPass._cvss_base_score(vector) == 9.3
    advisory = {"severity": [{"type": "CVSS_V4", "score": vector}]}
    assert SCAPass()._map_osv_severity(advisory) == Severity.CRITICAL


def test_cvss3_entry_still_wins_when_both_are_present():
    advisory = {
        "severity": [
            {
                "type": "CVSS_V4",
                "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            },
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"},
        ]
    }
    assert SCAPass()._map_osv_severity(advisory) == Severity.LOW


SECRET = "S3CRET-hunter2"


class _Hung(BaseException):
    """Not an OSError, so SCA's own error handling cannot swallow it."""


@contextmanager
def _deadline(seconds: int):
    def expire(signum, frame):
        raise _Hung("SCA read did not return")

    previous = signal.signal(signal.SIGALRM, expire)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_pom_non_version_property_stays_literal(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text(
        "<project><properties>"
        f"<secret.value>{SECRET}</secret.value><spring.version>5.3.20.RELEASE</spring.version>"
        "</properties><dependencies>"
        "<dependency><groupId>a</groupId><artifactId>b</artifactId><version>${secret.value}</version></dependency>"
        "<dependency><groupId>c</groupId><artifactId>d</artifactId><version>${spring.version}</version></dependency>"
        "</dependencies></project>"
    )
    versions = {p["name"]: p["version"] for p in SCAPass()._extract_packages(pom)}
    assert versions == {"a:b": "${secret.value}", "c:d": "5.3.20.RELEASE"}


def test_in_repo_symlink_to_regular_file_is_skipped(tmp_path):
    (tmp_path / "real.txt").write_text("django==3.2.0\n")
    link = tmp_path / "requirements.txt"
    link.symlink_to(tmp_path / "real.txt")
    sca = SCAPass()
    sca._scan_root = tmp_path
    assert sca._read_text(link) is None
    assert str(link) in sca._skipped_files


@pytest.mark.parametrize(
    "version", ["1.2.3", "2.0.0-RC1", "5.3.20.RELEASE", "1.0.0.Final", "33.0.0-jre", "7"]
)
def test_plain_versions_still_resolve(version):
    assert SCAPass._is_plain_version(version)


@pytest.mark.parametrize(
    "value", [SECRET, "hunter2", "abc", "9fK2xq", "1.2.3 secret", "https://x/y", "1" * 80]
)
def test_non_versions_are_rejected(value):
    assert not SCAPass._is_plain_version(value)


# --- Rewritten against check_manifest: v1 tested these through run(), which is not vendored.


def _check(root, manifest):
    """check_manifest on root/manifest with OSV mocked out: (pass, result, queried)."""
    queried: list[dict] = []

    def fake_query(packages):
        queried.extend(packages)
        return [{} for _ in packages]

    sca = SCAPass(scan_root=root)
    with patch.object(sca, "_query_osv_batch", side_effect=fake_query):
        got = sca.check_manifest(root / manifest)
    return sca, got, queried


def _skipped(sca, name):
    return any(Path(path).name == name for path in sca._skipped_files)


def test_gradle_properties_symlink_out_of_repo_is_not_read(tmp_path):
    outside = tmp_path / "home"
    outside.mkdir()
    (outside / "gradle.properties").write_text(f"signingPassword={SECRET}\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "build.gradle").write_text(
        'dependencies {\n  implementation "org.apache.logging.log4j:log4j-core:$signingPassword"\n}\n'
    )
    (repo / "gradle.properties").symlink_to(outside / "gradle.properties")

    sca, got, queried = _check(repo, "build.gradle")

    assert SECRET not in repr(queried)
    assert SECRET not in repr(got)
    assert _skipped(sca, "gradle.properties")


def test_non_version_property_is_never_interpolated(tmp_path):
    (tmp_path / "gradle.properties").write_text(
        f"signingPassword={SECRET}\nlogback_version=1.5.21\n"
    )
    (tmp_path / "build.gradle").write_text(
        "dependencies {\n"
        '  implementation "org.example:leak:$signingPassword"\n'
        '  implementation "ch.qos.logback:logback-classic:${logback_version}"\n'
        "}\n"
    )

    _, got, queried = _check(tmp_path, "build.gradle")

    assert SECRET not in repr(queried)
    assert SECRET not in repr(got)
    versions = {p["name"]: p["version"] for p in queried}
    assert versions == {"org.example:leak": "*", "ch.qos.logback:logback-classic": "1.5.21"}


def test_fifo_companion_does_not_hang_the_check(tmp_path):
    (tmp_path / "Pipfile.lock").write_text('{"default": {"requests": {"version": "==2.31.0"}}}')
    os.mkfifo(tmp_path / "pyproject.toml")

    with _deadline(5):
        sca, _, queried = _check(tmp_path, "Pipfile.lock")

    assert [p["name"] for p in queried] == ["requests"]
    assert _skipped(sca, "pyproject.toml")


def test_device_symlink_inside_repo_is_not_read(tmp_path):
    (tmp_path / "package-lock.json").write_text(
        '{"dependencies": {"lodash": {"version": "4.17.20"}}}'
    )
    (tmp_path / "package.json").symlink_to("/dev/zero")

    with _deadline(5):
        sca, _, queried = _check(tmp_path, "package-lock.json")

    assert [p["name"] for p in queried] == ["lodash"]
    assert _skipped(sca, "package.json")


def test_missing_companion_is_silent(tmp_path):
    (tmp_path / "requirements.txt").write_text("django==3.2.0\n")
    sca, got, queried = _check(tmp_path, "requirements.txt")
    assert [p["name"] for p in queried] == ["django"]
    assert got == ([], True)
    assert sca._skipped_files == {}


def test_malformed_dependency_file_is_not_parsed(tmp_path):
    p = _write(tmp_path, "package.json", "{not-json")
    assert SCAPass(scan_root=tmp_path).check_manifest(p) is None


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("pyproject.toml", '[project\nname = "broken"'),
        ("Cargo.toml", "[workspace\nmembers = []"),
        ("uv.lock", "version = [\n"),
        ("requirements.txt", "not a valid requirement $$$\n"),
        ("requirements.txt", "-r base.txt\n"),
        ("requirements.txt", "--requirement=base.txt\n"),
        ("requirements.txt", "-c constraints.txt\n"),
        ("requirements.txt", "--constraint constraints.txt\n"),
        ("requirements.txt", "-e git+https://example.com/repo.git#egg=pkg\n"),
        ("requirements.txt", "--editable .\n"),
        ("requirements.txt", "--index-url https://pypi.org/simple -r base.txt\n"),
    ],
)
def test_malformed_toml_and_requirements_still_fail(tmp_path, name, content):
    p = _write(tmp_path, name, content)
    assert SCAPass(scan_root=tmp_path).check_manifest(p) is None


@pytest.mark.parametrize(
    ("name", "content"),
    [
        # gogs: valid JSON with nothing to check is not a parse failure
        ("package.json", '{"name": "gogs", "private": true}'),
        # config-only TOML manifests and empty/workspace lockfiles
        ("pyproject.toml", '[tool.ruff]\nline-length = 100\n[project]\nname = "demo"\n'),
        ("Cargo.toml", '[workspace]\nmembers = ["crates/a"]\n'),
        ("uv.lock", 'version = 1\nrequires-python = ">=3.11"\n'),
        ("poetry.lock", '[metadata]\nlock-version = "2.0"\n'),
        ("Cargo.lock", "version = 3\n"),
        ("Pipfile", '[source]\nurl = "https://pypi.org/simple"\n'),
        # comment and benign pip-option-only requirements files
        (
            "requirements.txt",
            "# base requirements\n"
            "--index-url https://pypi.org/simple\n"
            "--extra-index-url=https://example.com/simple\n"
            "--find-links ./wheels\n"
            "--trusted-host example.com\n"
            "--only-binary :all:\n"
            "--no-binary foo\n"
            "--prefer-binary\n"
            "--pre\n"
            "--no-index # offline\n"
            "--require-hashes\n"
            "-i https://pypi.org/simple\n"
            "-f ./wheels\n",
        ),
        (
            "requirements-dev.txt",
            "--index-url \\\n  https://pypi.org/simple\n# comment\n",
        ),
        # bitwarden/server: packages.lock.json with an empty framework map
        ("packages.lock.json", '{"version": 1, "dependencies": {"net10.0": {}}}'),
        # bitwarden/server: a csproj with only a FrameworkReference
        (
            "HttpExtensions.csproj",
            '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
            '<FrameworkReference Include="Microsoft.AspNetCore.App" />'
            "</ItemGroup></Project>",
        ),
        # javalin-bom/pom.xml only has dependencyManagement
        (
            "pom.xml",
            '<project xmlns="http://maven.apache.org/POM/4.0.0">'
            "<groupId>io.javalin</groupId><artifactId>javalin-bom</artifactId>"
            "<dependencyManagement><dependencies><dependency>"
            "<groupId>io.javalin</groupId><artifactId>javalin</artifactId>"
            "<version>6.0.0</version></dependency></dependencies></dependencyManagement>"
            "</project>",
        ),
        # ktor-samples: only version-catalog aliases
        (
            "build.gradle.kts",
            "plugins { alias(libs.plugins.kotlin.jvm) }\n"
            "dependencies {\n"
            "    implementation(libs.ktor.server.core)\n"
            '    implementation(project(":shared"))\n'
            "}\n",
        ),
    ],
)
def test_manifest_without_dependencies_is_checked_and_complete(tmp_path, name, content):
    p = _write(tmp_path, name, content)
    with patch.object(SCAPass, "_query_osv_batch") as query:
        assert SCAPass(scan_root=tmp_path).check_manifest(p) == ([], True)
    query.assert_not_called()


@pytest.mark.parametrize(("dropped", "complete"), [(3, False), (0, True)])
def test_dropped_osv_chunk_marks_the_check_incomplete(tmp_path, dropped, complete):
    p = _write(tmp_path, "requirements.txt", "requests==2.0\n")
    sca = SCAPass(scan_root=tmp_path)
    with patch.object(sca, "_check_vulnerabilities", return_value=([], dropped)):
        assert sca.check_manifest(p) == ([], complete)
