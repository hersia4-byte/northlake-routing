"""
Tests for validate.py.

Run them from the project folder with:   python -m pytest

Every test uses the same four ROAs, and every expected answer is written out
by hand below - none of it is computed by the code being tested.
"""

import pytest

from validate import make_roa, validate_files, validate_route

ROAS = [
    make_roa("203.0.112.0/22", 22, "AS64500"),
    make_roa("198.51.100.0/24", 24, "AS64501"),
    make_roa("203.0.113.0/24", 24, "AS64505"),
    make_roa("198.18.0.0/15", 16, "AS64520"),
]

# (announced prefix, origin AS, expected state)
EXPECTED_STATES = [
    ("203.0.112.0/22", "AS64500", "Valid"),      # exactly what the first ROA says
    ("203.0.114.0/24", "AS64500", "Invalid"),    # inside the /22, but /24 is beyond max 22
    ("198.51.100.0/24", "AS64510", "Invalid"),   # right prefix, wrong AS
    ("192.0.2.0/24", "AS64502", "NotFound"),     # no ROA contains this prefix
    ("203.0.113.0/24", "AS64505", "Valid"),      # two ROAs cover it; the third ROA matches
    ("203.0.113.0/24", "AS64500", "Invalid"),    # two ROAs cover it; neither matches fully
    ("198.51.100.0/23", "AS64501", "NotFound"),  # BIGGER than the ROA's /24, so not covered
    ("198.18.0.0/16", "AS64520", "Valid"),       # /16 is within max 16
    ("198.18.0.0/17", "AS64520", "Invalid"),     # /17 is beyond max 16
]


@pytest.mark.parametrize("prefix, origin_as, expected", EXPECTED_STATES)
def test_state(prefix, origin_as, expected):
    state, _reason = validate_route(prefix, origin_as, ROAS)
    assert state == expected


# The four Invalid routes above, plus one extra route (the last line) so that
# the "both" reason is exercised as well. Same four ROAs throughout.
EXPECTED_REASONS = [
    ("203.0.114.0/24", "AS64500", "too long"),       # right AS, too specific
    ("198.51.100.0/24", "AS64510", "wrong origin"),  # right size, AS64501 is the authorised one
    ("203.0.113.0/24", "AS64500", "both"),           # too specific for one ROA, wrong AS for the other
    ("198.18.0.0/17", "AS64520", "too long"),        # right AS, too specific
    ("198.18.0.0/17", "AS64999", "both"),            # wrong AS and too specific for the same ROA
]


@pytest.mark.parametrize("prefix, origin_as, expected", EXPECTED_REASONS)
def test_invalid_reason(prefix, origin_as, expected):
    assert validate_route(prefix, origin_as, ROAS) == ("Invalid", expected)


def test_ipv6_route_is_not_covered_by_ipv4_roas():
    # An IPv4 ROA can never contain an IPv6 prefix, and comparing the two must not crash.
    assert validate_route("2001:db8::/32", "AS64500", ROAS) == ("NotFound", "")


def test_reads_csv_files_and_writes_results(tmp_path):
    roas_file = tmp_path / "roas.csv"
    roas_file.write_text(
        "prefix,max_length,origin_as\n"
        "203.0.112.0/22,22,AS64500\n"
        "198.51.100.0/24,24,AS64501\n"
        "203.0.113.0/24,24,AS64505\n"
        "198.18.0.0/15,16,AS64520\n",
        encoding="utf-8",
    )
    announcements_file = tmp_path / "announcements.csv"
    announcements_file.write_text(
        "prefix,origin_as,customer\n"
        "203.0.112.0/22,AS64500,CUST-A\n"
        "203.0.114.0/24,AS64500,CUST-B\n"
        "192.0.2.0/24,AS64502,CUST-C\n",
        encoding="utf-8",
    )
    results_file = tmp_path / "results.csv"

    validate_files(roas_file, announcements_file, results_file)

    assert results_file.read_text(encoding="utf-8").splitlines() == [
        "prefix,origin_as,customer,state,reason",
        "203.0.112.0/22,AS64500,CUST-A,Valid,",
        "203.0.114.0/24,AS64500,CUST-B,Invalid,too long",
        "192.0.2.0/24,AS64502,CUST-C,NotFound,",
    ]
