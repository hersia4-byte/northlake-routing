"""
validate.py - route origin validation, following RFC 6811.

Run it with:   python validate.py

Reads   data/roas.csv            prefix, max_length, origin_as
        data/announcements.csv   prefix, origin_as, customer
Writes  results.csv              every announcement plus two new columns: state, reason
and prints a summary table.

Each announcement gets one of three states:
  Valid     at least one ROA that covers the route also matches it
  Invalid   at least one ROA covers the route, but none of them matches it
  NotFound  no ROA covers the route
"""

import csv
import ipaddress
from collections import Counter
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).parent
ROAS_FILE = HERE / "data" / "roas.csv"
ANNOUNCEMENTS_FILE = HERE / "data" / "announcements.csv"
RESULTS_FILE = HERE / "results.csv"

# The order of the lines in the summary table: (state, reason)
SUMMARY_ROWS = [
    ("Valid", ""),
    ("Invalid", "wrong origin"),
    ("Invalid", "too long"),
    ("Invalid", "both"),
    ("NotFound", ""),
]


class Roa(NamedTuple):
    prefix: object    # a network from the ipaddress module, e.g. 198.18.0.0/15
    max_length: int   # the most specific prefix length this ROA permits
    origin_as: int    # the AS that is allowed to announce it


def parse_as(value):
    """Turn "AS64500", "as64500" or 64500 into the number 64500."""
    return int(str(value).strip().upper().removeprefix("AS"))


def make_roa(prefix, max_length, origin_as):
    """Build a Roa from text such as ("198.18.0.0/15", "16", "AS64520")."""
    return Roa(ipaddress.ip_network(str(prefix).strip()), int(max_length), parse_as(origin_as))


def covers(roa, prefix):
    """The ROA's prefix is the same as the route's prefix, or a bigger block that contains it."""
    # IPv4 and IPv6 are separate worlds: an IPv4 ROA can never cover an IPv6 route.
    return roa.prefix.version == prefix.version and prefix.subnet_of(roa.prefix)


def matches(roa, prefix, origin_as):
    """The ROA covers the route, the route is not too specific, and the AS is the same."""
    return (
        covers(roa, prefix)
        and prefix.prefixlen <= roa.max_length
        and roa.origin_as == origin_as
    )


def validate_route(prefix, origin_as, roas):
    """
    Decide one announcement. Returns (state, reason).

    reason is only filled in for Invalid routes:
      "too long"      a covering ROA lists this AS, but the route is more specific
                      than every covering ROA allows
      "wrong origin"  a covering ROA allows this length, but no covering ROA
                      lists this AS
      "both"          anything else, which means one of two things:
                      - no covering ROA lists this AS and none allows this length, or
                      - one ROA lists this AS but not this length, while a
                        different ROA allows this length but not this AS
    """
    prefix = ipaddress.ip_network(str(prefix).strip())
    origin_as = parse_as(origin_as)

    covering = [roa for roa in roas if covers(roa, prefix)]
    if not covering:
        return "NotFound", ""
    if any(matches(roa, prefix, origin_as) for roa in covering):
        return "Valid", ""

    # Covered, but nothing matched - work out why.
    as_is_listed = any(roa.origin_as == origin_as for roa in covering)
    length_is_allowed = any(prefix.prefixlen <= roa.max_length for roa in covering)
    if as_is_listed and not length_is_allowed:
        return "Invalid", "too long"
    if length_is_allowed and not as_is_listed:
        return "Invalid", "wrong origin"
    # Either both checks failed everywhere, or each passed on a different ROA
    # (a single ROA passing both would have made the route Valid).
    return "Invalid", "both"


def load_roas(path):
    # "utf-8-sig" also copes with files that Excel has saved as "CSV UTF-8".
    with open(path, newline="", encoding="utf-8-sig") as file:
        return [
            make_roa(row["prefix"], row["max_length"], row["origin_as"])
            for row in csv.DictReader(file)
        ]


def validate_files(roas_file, announcements_file, results_file):
    """Validate every announcement in a file, write the results file, and return the results."""
    roas = load_roas(roas_file)

    results = []
    with open(announcements_file, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        for row in reader:
            state, reason = validate_route(row["prefix"], row["origin_as"], roas)
            results.append({**row, "state": state, "reason": reason})
        columns = [*reader.fieldnames, "state", "reason"]

    with open(results_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(results)
    return results


def print_summary(results):
    counts = Counter((result["state"], result["reason"]) for result in results)
    total = len(results)
    print(f"{'State':<10}{'Reason':<14}{'Count':>6}{'Share':>8}")
    print("-" * 38)
    for state, reason in SUMMARY_ROWS:
        count = counts[(state, reason)]
        share = count / total if total else 0
        print(f"{state:<10}{reason or '-':<14}{count:>6}{share:>8.1%}")
    print("-" * 38)
    print(f"{'Total':<24}{total:>6}")


def main():
    results = validate_files(ROAS_FILE, ANNOUNCEMENTS_FILE, RESULTS_FILE)
    print_summary(results)
    print(f"\nFull results written to {RESULTS_FILE}")


if __name__ == "__main__":
    main()
