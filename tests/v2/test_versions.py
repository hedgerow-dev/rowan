"""v1's unit tests for the version ranges and package-name helpers, ported to
rowan2.versions: tests/test_version_ranges.py and tests/test_advisory_functions.py."""

from __future__ import annotations

from rowan2.versions import (
    extract_vulnerable_symbols,
    import_roots_for_distribution,
    is_exact_version,
    nearest_fixed_version,
    osv_affected_intervals,
    parse_spec_bounds,
    parse_version_tuple,
    range_could_include,
    spec_overlaps_vulnerable_intervals,
)


def _affected(*fixed_versions: str) -> list[dict]:
    events = [{"introduced": "0"}] + [{"fixed": v} for v in fixed_versions]
    return [{"ranges": [{"type": "ECOSYSTEM", "events": events}]}]


class TestNearestFixedVersion:
    def test_returns_lowest_fix_above_current_exact(self):
        assert nearest_fixed_version("1.2.0", _affected("1.5.0", "2.0.0")) == "1.5.0"

    def test_skips_fixes_at_or_below_current(self):
        # Already past the 1.5.0 fix -> next relevant fix is 2.0.0.
        assert nearest_fixed_version("1.6.0", _affected("1.5.0", "2.0.0")) == "2.0.0"

    def test_none_when_current_at_or_above_all_fixes(self):
        assert nearest_fixed_version("2.0.0", _affected("1.5.0", "2.0.0")) is None

    def test_non_exact_current_returns_lowest_fix(self):
        assert nearest_fixed_version("^1.0.0", _affected("2.0.0", "1.5.0")) == "1.5.0"

    def test_none_when_no_fixed_event(self):
        affected = [
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"last_affected": "1.9.0"},
                        ],
                    }
                ]
            }
        ]
        assert nearest_fixed_version("1.0.0", affected) is None

    def test_none_on_empty_affected(self):
        assert nearest_fixed_version("1.0.0", []) is None


class TestIsExactVersion:
    def test_bare_version_is_exact(self):
        assert is_exact_version("1.2.3") is True

    def test_equals_operator_is_exact(self):
        assert is_exact_version("==1.2.3") is True

    def test_wildcard_is_not_exact(self):
        assert is_exact_version("*") is False

    def test_gte_is_not_exact(self):
        assert is_exact_version(">=1.2.3") is False

    def test_caret_is_not_exact(self):
        assert is_exact_version("^1.2.3") is False

    def test_comma_combined_is_not_exact(self):
        assert is_exact_version(">=1.0,<2.0") is False

    def test_empty_is_not_exact(self):
        assert is_exact_version("") is False


class TestRangeCouldInclude:
    def test_gte_includes_higher_version(self):
        assert range_could_include(">=1.0.0", "2.0.0") is True

    def test_gte_excludes_lower_version(self):
        assert range_could_include(">=2.0.0", "1.0.0") is False

    def test_combined_range_includes_middle_version(self):
        assert range_could_include(">=1.0.0,<2.0.0", "1.5.0") is True

    def test_combined_range_excludes_boundary_version(self):
        assert range_could_include(">=1.0.0,<2.0.0", "2.0.0") is False

    def test_caret_range(self):
        assert range_could_include("^1.2.0", "1.9.9") is True
        assert range_could_include("^1.2.0", "2.0.0") is False

    def test_tilde_range(self):
        assert range_could_include("~1.2.0", "1.2.9") is True
        assert range_could_include("~1.2.0", "1.3.0") is False

    def test_compatible_release_of_a_pre_release_keeps_its_release_prefix(self):
        # ~=1.4.2rc1 is >=1.4.2rc1, ==1.4.*
        assert range_could_include("~=1.4.2rc1", "1.4.3") is True
        assert range_could_include("~=1.4.2rc1", "1.5.0") is False
        assert parse_spec_bounds("~=1.4.2rc1") == ((1, 4, 2, -1), (1, 5))

    def test_caret_on_a_bare_zero_major(self):
        # ^0 is >=0.0.0 <1.0.0 (npm and Poetry); ^0.0 stays <0.1.0
        assert range_could_include("^0", "0.5.0") is True
        assert range_could_include("^0", "1.0.0") is False
        assert range_could_include("^0.0", "0.1.0") is False
        assert parse_spec_bounds("^0") == ((0,), (1,))

    def test_tilde_on_a_pre_release(self):
        assert range_could_include("~1-beta", "1.5.0") is True
        assert parse_spec_bounds("~1-beta") == ((1, -1), (2,))


class TestOsvAffectedIntervals:
    def test_single_introduced_fixed_pair(self):
        affected = [
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.5.0"},
                        ],
                    }
                ]
            }
        ]
        intervals = osv_affected_intervals(affected)
        assert intervals is not None
        assert len(intervals) == 1

    def test_unbounded_upper_when_no_fixed_event(self):
        affected = [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}]}]}]
        intervals = osv_affected_intervals(affected)
        assert intervals is not None
        assert len(intervals) == 1

    def test_git_range_type_ignored(self):
        affected = [{"ranges": [{"type": "GIT", "events": [{"introduced": "abcd"}]}]}]
        assert osv_affected_intervals(affected) is None


class TestSpecOverlapsVulnerableIntervals:
    def test_range_past_every_listed_version_returns_false(self):
        # OSV's malicious-package feed lists exact versions and no ranges.
        affected = [{"versions": ["5.11.3", "5.13.3", "4.18.1"]}]
        assert spec_overlaps_vulnerable_intervals("^5.61.1", affected) is False

    def test_range_holding_a_listed_version_returns_true(self):
        affected = [{"versions": ["7.73.0"]}]
        assert spec_overlaps_vulnerable_intervals("^7.72.0", affected) is True

    def test_unparseable_listed_version_is_indeterminate(self):
        affected = [{"versions": ["5.11.3", "not-a-version"]}]
        assert spec_overlaps_vulnerable_intervals("^5.61.1", affected) is None

    def test_listed_versions_ignored_when_ranges_exist(self):
        affected = [
            {
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}
                ],
                "versions": ["1.0.0", "not-a-version"],
            }
        ]
        assert spec_overlaps_vulnerable_intervals(">=2.0.0", affected) is False

    def test_overlapping_range_returns_true(self):
        affected = [
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.5.0"},
                        ],
                    }
                ]
            }
        ]
        assert spec_overlaps_vulnerable_intervals(">=1.0.0,<2.0.0", affected) is True

    def test_non_overlapping_range_returns_false(self):
        affected = [
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.5.0"},
                        ],
                    }
                ]
            }
        ]
        assert spec_overlaps_vulnerable_intervals(">=2.0.0", affected) is False

    def test_or_combined_spec_is_indeterminate(self):
        affected = [
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.5.0"},
                        ],
                    }
                ]
            }
        ]
        assert spec_overlaps_vulnerable_intervals("^1.0.0 || ^2.0.0", affected) is None

    def test_inclusive_partial_upper_bound_includes_patch_releases(self):
        affected = [
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.3.0"},
                        ],
                    }
                ]
            }
        ]
        assert spec_overlaps_vulnerable_intervals("<=1.2", affected) is True

    def test_inclusive_partial_upper_bound_excludes_next_series(self):
        affected = [
            {
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "1.3.0"},
                            {"fixed": "2.0.0"},
                        ],
                    }
                ]
            }
        ]
        assert spec_overlaps_vulnerable_intervals("<=1.2", affected) is False


class TestNpmSpaceAndHyphenRanges:
    # BACKLOG SC-06

    def test_space_joined_and_keeps_upper_bound(self):
        assert parse_spec_bounds(">=1.0.0 <2.0.0") == ((1, 0, 0), (2, 0, 0))

    def test_hyphen_range_spans_both_endpoints(self):
        assert parse_spec_bounds("1.2.3 - 2.3.4") == ((1, 2, 3), (2, 3, 5))

    def test_range_could_include_space_joined(self):
        assert range_could_include(">=1.0.0 <2.0.0", "2.5.0") is False
        assert range_could_include(">=1.0.0 <2.0.0", "1.5.0") is True

    def test_operator_space_version_is_one_constraint(self):
        assert parse_spec_bounds(">= 1.0") == ((1, 0), (10**9,))
        assert parse_spec_bounds(">= 1.0.0 < 2.0.0") == ((1, 0, 0), (2, 0, 0))

    def test_range_could_include_hyphen(self):
        assert range_could_include("1.2.3 - 2.3.4", "2.0.0") is True
        assert range_could_include("1.2.3 - 2.3.4", "2.4.0") is False


class TestVPrefixedVersions:
    # BACKLOG SC-07

    def test_v_prefix_is_exact(self):
        assert is_exact_version("v1.2.3") is True
        assert parse_version_tuple("v1.2.3") == (1, 2, 3)

    def test_nearest_fix_not_older_than_installed(self):
        assert nearest_fixed_version("v1.2.3", _affected("1.0.5")) is None
        assert nearest_fixed_version("v1.2.3", _affected("1.0.5", "1.3.0")) == "1.3.0"

    def test_bare_v_is_not_a_version(self):
        assert is_exact_version("v") is False
        assert parse_version_tuple("v") is None


def test_epoch_prerelease_and_neq():
    """SC-12."""
    from rowan2.versions import (
        _cmp,
        parse_spec_bounds,
        parse_version_tuple,
        range_could_include,
        spec_overlaps_vulnerable_intervals,
    )

    # Epochs: 0! is the default epoch; a non-zero epoch is not modelled, so it
    # is indeterminate rather than silently parsed as its epoch number.
    assert parse_version_tuple("0!2.0") == (2, 0)
    assert parse_version_tuple("1!2.0") is None

    # Pre-releases sort below their release; build metadata does not.
    for pre, rel in (
        ("2.0.0rc1", "2.0.0"),
        ("1.2.3-beta.1", "1.2.3"),
        ("1.0a1", "1.0"),
        ("v1.2.3-0.2021", "v1.2.3"),
    ):
        assert _cmp(parse_version_tuple(pre), parse_version_tuple(rel)) < 0, pre
        assert _cmp(parse_version_tuple(pre), parse_version_tuple("0.9")) > 0, pre
    assert parse_version_tuple("1.2.3+build.5") == (1, 2, 3)

    # != excludes one version and no longer makes a spec indeterminate.
    assert range_could_include("!=1.2.3", "1.2.3") is False
    assert range_could_include("!=1.2.3", "1.2.4") is True
    assert parse_spec_bounds(">=1.0,!=1.2.3") is not None
    fixed_in_1_1 = [
        {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}
    ]
    assert spec_overlaps_vulnerable_intervals(">=1.5,!=1.7", fixed_in_1_1) is False

    # npm ~1 means >=1.0.0 <2.0.0.
    assert parse_spec_bounds("~1") == ((1,), (2,))


class TestImportRootsForDistribution:
    def test_default_is_own_name(self):
        assert "requests" in import_roots_for_distribution("requests")

    def test_includes_alias_roots(self):
        # pillow is imported as PIL; pyyaml as yaml.
        assert import_roots_for_distribution("pillow") >= {"pillow", "pil"}
        assert import_roots_for_distribution("pyyaml") >= {"pyyaml", "yaml"}


class TestExtractVulnerableSymbols:
    def test_qualified_symbol_in_backticks(self):
        details = "The vulnerability is in `requests.get()` when `verify=False`."
        assert extract_vulnerable_symbols(details, "requests") == ["requests.get"]

    def test_symbol_in_fenced_block(self):
        details = "Example:\n```python\nimport yaml\nyaml.load(data)\n```\n"
        assert "yaml.load" in extract_vulnerable_symbols(details, "pyyaml")

    def test_out_of_namespace_symbol_ignored(self):
        # An advisory describing impact via os.system must not attribute that
        # to the package (it's not the package's own API).
        details = "Leads to code execution via `os.system(payload)`."
        assert extract_vulnerable_symbols(details, "requests") == []

    def test_prose_mention_not_extracted(self):
        # Only code spans count -- a dotted name in plain prose is ignored.
        details = "The requests.get function is affected in some versions."
        assert extract_vulnerable_symbols(details, "requests") == []

    def test_bare_name_not_extracted(self):
        details = "Call `load()` to trigger the bug."
        assert extract_vulnerable_symbols(details, "pyyaml") == []

    def test_alias_namespace_head_accepted(self):
        details = "Fixed in `PIL.Image.open` handling."
        assert extract_vulnerable_symbols(details, "pillow") == ["PIL.Image.open"]

    def test_deduplicates_preserving_order(self):
        details = "`a.foo` then `a.bar` then `a.foo` again."
        assert extract_vulnerable_symbols(details, "a") == ["a.foo", "a.bar"]

    def test_empty_details_returns_empty(self):
        assert extract_vulnerable_symbols("", "requests") == []
        assert extract_vulnerable_symbols("some text", "") == []

    def test_no_code_spans_returns_empty(self):
        assert extract_vulnerable_symbols("plain prose, no code here", "requests") == []
