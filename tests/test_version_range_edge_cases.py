"""Edge cases for range_could_include and the "~=" prerelease bound.

Expected values come from npm semver (OR ranges, x-ranges, partial bounds) and
PEP 440 (compatible release, wildcards).
"""

from rowan.core.version_ranges import parse_spec_bounds, range_could_include


class TestRangeEdgeCases:
    def test_npm_or_ranges(self):
        cases = (
            ("^1.0.0 || ^2.0.0", "1.5.0", True),
            ("^1.0.0 || ^2.0.0", "2.1.0", True),
            ("^1.0.0 || ^2.0.0", "3.0.0", False),
            ("^1.0.0||^2.0.0", "2.1.0", True),
            ("^1.0.0||^2.0.0", "3.0.0", False),
            (">=1.0.0 <2.0.0 || >=3.0.0", "1.5.0", True),
            (">=1.0.0 <2.0.0 || >=3.0.0", "2.5.0", False),
            (">=1.0.0 <2.0.0 || >=3.0.0", "3.0.0", True),
            ("^0.0.3 || ^0.0.5", "0.0.5", True),
            ("1.2.3 || 1.2.4", "1.2.4", True),
            ("1.2.3 || 1.2.4", "1.2.5", False),
            ("^1.0.0 || bogus", "1.5.0", True),
            ("bogus || ^2.0.0", "2.1.0", True),
            ("^1.0.0 || bogus", "3.0.0", None),
            ("bogus || ^2.0.0", "1.0.0", None),
            ("^1.0.0 || ", "2.0.0", None),
        )
        for spec, version, expected in cases:
            assert range_could_include(spec, version) is expected, (spec, version)
        assert parse_spec_bounds("^1.0.0 || ^2.0.0") is None
        assert parse_spec_bounds("^1.0.0||^2.0.0") is None

    def test_bare_partial_x_ranges_and_pip_wildcards(self):
        cases = (
            ("1.2", "1.2.0", True),
            ("1.2", "1.2.5", True),
            ("1.2", "1.3.0", False),
            ("1", "1.0.0", True),
            ("1", "1.9.4", True),
            ("1", "2.0.0", False),
            ("0", "0.3.1", True),
            ("0", "1.0.0", False),
            ("0.0", "0.0.5", True),
            ("0.0", "0.1.0", False),
            ("1.x", "1.4.2", True),
            ("1.x", "2.0.0", False),
            ("1.2.x", "1.2.5", True),
            ("1.2.x", "1.3.0", False),
            ("2.x", "2.7.0", True),
            ("2.x", "3.0.0", False),
            ("0.x", "0.3.1", True),
            ("0.x", "1.0.0", False),
            ("0.0.x", "0.0.4", True),
            ("0.0.x", "0.1.0", False),
            ("==1.2.*", "1.2.5", True),
            ("==1.2.*", "1.3.0", False),
            ("==2.*", "2.7.0", True),
            ("==2.*", "3.0.0", False),
            ("==0.*", "0.3.1", True),
            ("==0.*", "1.0.0", False),
            ("==1.2", "1.2.0", True),
            ("==1.2", "1.2", True),
            ("==1.2", "1.2.5", False),
            ("1.2.3", "1.2.3", True),
            ("1.2.3", "1.2.4", False),
        )
        for spec, version, expected in cases:
            assert range_could_include(spec, version) is expected, (spec, version)

    def test_lte_partial_x_and_partial_hyphen_upper_bounds(self):
        cases = (
            ("<=1.2", "1.2.5", True),
            ("<=1.2", "1.3.0", False),
            ("<=1.x", "1.9.0", True),
            ("<=1.x", "2.0.0", False),
            ("<=2", "2.4.1", True),
            ("<=2", "3.0.0", False),
            ("<=0.0.x", "0.0.4", True),
            ("<=0.0.x", "0.1.0", False),
            ("<=1.2.3", "1.2.3", True),
            ("<=1.2.3", "1.2.4", False),
            ("1.2.3 - 2.3", "2.3.5", True),
            ("1.2.3 - 2.3", "2.4.0", False),
            ("1.2.3 - 2.3", "1.2.2", False),
            ("1.2.3 - 2", "2.5.0", True),
            ("1.2.3 - 2", "3.0.0", False),
        )
        for spec, version, expected in cases:
            assert range_could_include(spec, version) is expected, (spec, version)

    def test_compatible_release_with_prerelease_bound(self):
        cases = (
            ("~=1.4.2rc1", "1.4.2rc1", True),
            ("~=1.4.2rc1", "1.4.2", True),
            ("~=1.4.2rc1", "1.4.3", True),
            ("~=1.4.2rc1", "1.4.3rc1", True),
            ("~=1.4.2rc1", "1.5.0", False),
            ("~=1.4.2rc1", "1.4.1", False),
            ("~=2.2rc1", "2.5.0", True),
            ("~=2.2rc1", "3.0.0", False),
        )
        for spec, version, expected in cases:
            assert range_could_include(spec, version) is expected, (spec, version)
        assert parse_spec_bounds("~=1.4.2rc1") == ((1, 4, 2, -1), (1, 5))
        assert parse_spec_bounds("~=2.2rc1") == ((2, 2, -1), (3,))
        assert parse_spec_bounds("~=1.4.2") == ((1, 4, 2), (1, 5))
