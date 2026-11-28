"""
make_data.py - create made-up test data for route origin validation (ROV).

Run it with:   python make_data.py

It writes two files into the data/ folder:
  roas.csv           prefix, max_length, origin_as   -> who is ALLOWED to announce what
  announcements.csv  prefix, origin_as, customer     -> what is ACTUALLY being announced

Nothing in here is real. Addresses come only from ranges reserved for testing
and documentation, and AS numbers only from the private range, so this data
cannot collide with any real network.
"""

import csv
import ipaddress
import itertools
import random
from collections import Counter
from pathlib import Path
from typing import NamedTuple

# --- Settings -----------------------------------------------------------------

SEED = 42  # same seed -> same "random" choices -> identical files on every run
DATA_DIR = Path(__file__).parent / "data"

# How many announcements of each kind to create (200 in total).
GROUP_SIZES = {
    "valid": 140,                   # a ROA allows it
    "wrong origin": 16,             # prefix is fine, but the AS is not the authorised one
    "too long": 16,                 # AS is fine, but the prefix is more specific than max_length
    "wrong origin + too long": 4,   # both problems at once
    "no ROA": 24,                   # no ROA covers the prefix at all
}
VALID_FROM_BGP_CUSTOMERS = 60       # of the 140 valid ones; the other 80 come from the pools
NO_ROA_LESS_SPECIFIC = 4            # of the 24 "no ROA" ones (explained further down)

# The only address space this script is allowed to use.
MADE_UP_SPACE = [
    ipaddress.ip_network("198.18.0.0/15"),    # reserved for benchmarking (RFC 2544)
    ipaddress.ip_network("192.0.2.0/24"),     # documentation, TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("198.51.100.0/24"),  # documentation, TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # documentation, TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),    # documentation, IPv6 (RFC 3849)
]
PRIVATE_AS = range(64512, 65535)  # 64512 to 65534 inclusive (RFC 6996)

NORTHLAKE_AS = 64512

# Northlake's own address pools. Northlake announces blocks from these on behalf
# of customers who do not run BGP themselves.
#   (pool, max_length, weight)    weight = how often the pool gets picked
POOLS = [
    ("198.18.0.0/17", 24, 8),    # IPv4, handed out as /24 blocks
    ("198.18.128.0/19", 22, 1),  # IPv4, handed out as /22 blocks
    ("2001:db8::/36", 48, 2),    # IPv6, handed out as /48 blocks
]

# Customers that run BGP with their own AS number. Each one has one ROA.
# The 1st is CUST-001 with AS64601, the 2nd is CUST-002 with AS64602, and so on.
#   (prefix, max_length)
CUSTOMER_BLOCKS = [
    ("198.18.48.0/22", 24),      # sits inside Northlake's first pool, so TWO ROAs cover it
    ("198.18.52.0/23", 23),      # also inside the first pool
    ("198.18.160.0/20", 24),
    ("198.18.176.0/21", 22),
    ("198.18.184.0/22", 22),
    ("198.18.188.0/22", 24),
    ("198.18.192.0/19", 22),
    ("198.18.224.0/23", 24),
    ("198.18.226.0/24", 24),
    ("198.18.228.0/22", 23),
    ("198.19.0.0/21", 24),
    ("198.19.8.0/22", 22),
    ("198.19.16.0/20", 21),
    ("198.19.64.0/22", 24),
    ("192.0.2.0/24", 24),
    ("198.51.100.0/24", 24),
    ("2001:db8:1000::/36", 40),
]

# Everyone else (CUST-018 to CUST-060) gets address space from a Northlake pool.
POOL_CUSTOMERS = [f"CUST-{n:03d}" for n in range(len(CUSTOMER_BLOCKS) + 1, 61)]

# Made-up space that deliberately has NO ROA.
#   (space, shortest announcement, longest announcement, weight)
UNREGISTERED = [
    ("198.19.128.0/17", 22, 24, 6),
    ("203.0.113.0/24", 24, 26, 2),
    ("2001:db8:8000::/33", 44, 48, 2),
]


# --- Small building blocks ----------------------------------------------------

class Roa(NamedTuple):
    prefix: object    # a network from the ipaddress module, e.g. 198.18.0.0/17
    max_length: int   # the most specific prefix length the ROA permits
    origin_as: int    # the AS that is allowed to announce it
    customer: str     # who owns it; "" means it is a Northlake pool


class Announcement(NamedTuple):
    prefix: object
    origin_as: int
    customer: str
    group: str        # what we built it to be - this is NOT written to the CSV


def is_made_up(prefix):
    """True if the prefix lies completely inside one of the made-up ranges."""
    return any(
        prefix.version == space.version and prefix.subnet_of(space)
        for space in MADE_UP_SPACE
    )


def covering(roas, prefix):
    """The ROAs whose prefix contains `prefix` (the same block, or a bigger one around it)."""
    return [
        roa for roa in roas
        if roa.prefix.version == prefix.version and prefix.subnet_of(roa.prefix)
    ]


def random_subnet(rng, network, new_length):
    """Pick one random /new_length block from inside `network`."""
    how_many = 2 ** (new_length - network.prefixlen)       # how many such blocks fit
    block_size = 2 ** (network.max_prefixlen - new_length)  # addresses in each block
    start = network.network_address + rng.randrange(how_many) * block_size
    return ipaddress.ip_network(f"{start}/{new_length}")


# --- The data -----------------------------------------------------------------

def build_roas():
    """Turn the two tables above into one list of ROAs."""
    roas = []
    for prefix, max_length, _weight in POOLS:
        roas.append(Roa(ipaddress.ip_network(prefix), max_length, NORTHLAKE_AS, ""))
    for number, (prefix, max_length) in enumerate(CUSTOMER_BLOCKS, start=1):
        roas.append(
            Roa(ipaddress.ip_network(prefix), max_length, 64600 + number, f"CUST-{number:03d}")
        )
    return roas


def build_announcements(roas, rng):
    """Create the announcements, one group at a time. Returns a list of Announcement."""
    pools = [roa for roa in roas if not roa.customer]
    pool_weights = [weight for _prefix, _max_length, weight in POOLS]
    customer_roas = [roa for roa in roas if roa.customer]

    announcements = []
    made = Counter()       # how many we have in each group so far
    used_prefixes = set()  # so that no prefix appears twice
    # Pool customers take turns, in a shuffled order, so every one of them shows up.
    pool_customer = itertools.cycle(rng.sample(POOL_CUSTOMERS, len(POOL_CUSTOMERS)))

    def add(group, prefix, origin_as, customer):
        """Keep this announcement, unless its prefix is already in the list."""
        if prefix in used_prefixes:
            return
        used_prefixes.add(prefix)
        made[group] += 1
        announcements.append(
            Announcement(prefix, origin_as, customer or next(pool_customer), group)
        )

    def allowed_prefix(roa):
        """A random prefix that this ROA permits."""
        if roa.customer:
            length = rng.randint(roa.prefix.prefixlen, roa.max_length)
        else:
            length = roa.max_length  # pools hand out blocks of one fixed size
        return random_subnet(rng, roa.prefix, length)

    def wrong_as(prefix):
        """An AS number that no ROA covering `prefix` authorises."""
        authorised = {roa.origin_as for roa in covering(roas, prefix)}
        while True:
            if rng.random() < 0.5:
                candidate = rng.choice(customer_roas).origin_as  # some other customer's AS
            else:
                candidate = rng.randint(65000, 65534)            # an AS with no ROA anywhere
            if candidate not in authorised:
                return candidate

    # 1. VALID ---------------------------------------------------------------
    # Every BGP customer announces its block exactly as registered ...
    for roa in customer_roas:
        add("valid", roa.prefix, roa.origin_as, roa.customer)
    # ... BGP customers also announce smaller pieces that their ROA still permits ...
    while made["valid"] < VALID_FROM_BGP_CUSTOMERS:
        roa = rng.choice(customer_roas)
        add("valid", allowed_prefix(roa), roa.origin_as, roa.customer)
    # ... and Northlake announces pool blocks for everyone else.
    while made["valid"] < GROUP_SIZES["valid"]:
        pool = rng.choices(pools, weights=pool_weights)[0]
        add("valid", allowed_prefix(pool), pool.origin_as, pool.customer)

    # 2. WRONG ORIGIN ----------------------------------------------------------
    # A prefix that a ROA permits, announced by an AS that no covering ROA lists.
    while made["wrong origin"] < GROUP_SIZES["wrong origin"]:
        roa = rng.choice(roas)
        prefix = allowed_prefix(roa)
        add("wrong origin", prefix, wrong_as(prefix), roa.customer)

    # 3. TOO LONG --------------------------------------------------------------
    # The right AS, but a smaller piece than any covering ROA permits.
    while made["too long"] < GROUP_SIZES["too long"]:
        roa = rng.choice(roas)
        length = roa.max_length + rng.randint(1, 3)
        prefix = random_subnet(rng, roa.prefix, length)
        if any(length <= other.max_length for other in covering(roas, prefix)):
            continue  # a different ROA would accept this length, which makes it "both" - try again
        add("too long", prefix, roa.origin_as, roa.customer)

    # 4. WRONG ORIGIN + TOO LONG -----------------------------------------------
    both = "wrong origin + too long"
    while made[both] < GROUP_SIZES[both]:
        roa = rng.choice(roas)
        length = roa.max_length + rng.randint(1, 3)
        prefix = random_subnet(rng, roa.prefix, length)
        if any(length <= other.max_length for other in covering(roas, prefix)):
            continue  # another covering ROA would accept this length - try again
        add(both, prefix, wrong_as(prefix), roa.customer)

    # 5. NO ROA ----------------------------------------------------------------
    # (a) A block BIGGER than a customer's ROA, e.g. a /21 when the ROA is for a
    #     /22 inside it. A ROA never covers a route that is less specific than
    #     itself, so as long as no other ROA covers it either, this is "no ROA".
    while made["no ROA"] < NO_ROA_LESS_SPECIFIC:
        roa = rng.choice(customer_roas)
        bigger = roa.prefix.supernet()
        if not is_made_up(bigger) or covering(roas, bigger):
            continue
        add("no ROA", bigger, roa.origin_as, roa.customer)
    # (b) Blocks from space where nobody has registered a ROA.
    space_weights = [weight for _space, _shortest, _longest, weight in UNREGISTERED]
    while made["no ROA"] < GROUP_SIZES["no ROA"]:
        space, shortest, longest, _weight = rng.choices(UNREGISTERED, weights=space_weights)[0]
        prefix = random_subnet(rng, ipaddress.ip_network(space), rng.randint(shortest, longest))
        if rng.random() < 0.5:
            roa = rng.choice(customer_roas)  # a BGP customer announcing it
            add("no ROA", prefix, roa.origin_as, roa.customer)
        else:
            add("no ROA", prefix, NORTHLAKE_AS, "")  # Northlake, for a pool customer

    rng.shuffle(announcements)  # mix the groups together, like a real feed
    return announcements


def write_csv(path, header, rows):
    # newline="" and lineterminator="\n" keep the file byte-for-byte the same on every system.
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def main():
    rng = random.Random(SEED)
    roas = build_roas()
    announcements = build_announcements(roas, rng)

    # Safety net: refuse to write anything outside the made-up ranges.
    for record in roas + announcements:
        if not is_made_up(record.prefix) or record.origin_as not in PRIVATE_AS:
            raise ValueError(f"not made-up data: {record}")

    DATA_DIR.mkdir(exist_ok=True)
    write_csv(
        DATA_DIR / "roas.csv",
        ["prefix", "max_length", "origin_as"],
        [(roa.prefix, roa.max_length, f"AS{roa.origin_as}") for roa in roas],
    )
    write_csv(
        DATA_DIR / "announcements.csv",
        ["prefix", "origin_as", "customer"],
        [(a.prefix, f"AS{a.origin_as}", a.customer) for a in announcements],
    )

    print(f"Wrote {len(roas)} ROAs and {len(announcements)} announcements to {DATA_DIR}")
    print("Announcements in each group:")
    counts = Counter(a.group for a in announcements)
    for group in GROUP_SIZES:
        print(f"  {group:<24}{counts[group]:>4}  ({counts[group] / len(announcements):.0%})")


if __name__ == "__main__":
    main()
