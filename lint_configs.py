"""
lint_configs.py - check router configs against Northlake's baseline rules.

Run it with:   python lint_configs.py              (checks every file in configs/)
          or:  python lint_configs.py some_folder

Prints one line per failure:   folder/file:line: rule N: what is wrong
Exit code:  0 = every file passes
            1 = at least one rule failed
            2 = nothing to check (the folder is missing or empty)

The rules:
  1. Every interface whose description starts with CUSTOMER has a uRPF line
     (ip verify unicast source reachable-via rx, or ... any) or an inbound ACL.
  2. No vty line allows telnet.
  3. No "ip http server" or "ip http secure-server".
  4. Every "line vty" block has "access-class MGMT-ONLY in".
  5. Every BGP customer neighbor has an inbound prefix-list.
  6. No prefix-list permits the default route (0.0.0.0/0) or private address
     space (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).

Known limits: it only checks that a line is present, not that the ACL or
prefix-list it names is defined, and it does not follow BGP peer-groups.
"""

import ipaddress
import re
import sys
from pathlib import Path
from typing import NamedTuple

CONFIGS_FOLDER = Path(__file__).parent / "configs"

PRIVATE_BLOCKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

URPF_LINE = re.compile(r"ip verify unicast source reachable-via (rx|any)\b")
INBOUND_ACL_LINE = re.compile(r"ip access-group \S+ in\b")
# e.g. "ip prefix-list NAME seq 5 permit 203.0.113.0/28 ge 29 le 32" (seq, ge and le are optional)
PREFIX_LIST_PERMIT = re.compile(
    r"ip prefix-list (\S+) (?:seq \d+ )?permit (\S+)(?: ge (\d+))?(?: le (\d+))?"
)


class Failure(NamedTuple):
    line: int      # line number in the file
    rule: int      # which of the six rules
    message: str


class Block(NamedTuple):
    line: int      # line number of the block's first line
    header: str    # that first line, e.g. "interface GigabitEthernet0/1"
    body: list     # the indented lines under it, as (line number, text) pairs


# --- Reading a config -----------------------------------------------------------

def parse_blocks(text):
    """
    Split a config into blocks. A line that starts at the left margin opens a
    block; the indented lines that follow belong to it. A one-line setting such
    as "no ip http server" is simply a block with an empty body.
    """
    blocks = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("!"):
            continue  # blank lines and "!" comment/separator lines
        if raw[0].isspace() and blocks:
            blocks[-1].body.append((number, line))
        else:
            blocks.append(Block(number, line, []))
    return blocks


def body_lines(block):
    return [line for _number, line in block.body]


def description_of(block):
    for line in body_lines(block):
        if line.startswith("description "):
            return line[len("description "):]
    return ""


def customer_interfaces(blocks):
    return [
        block for block in blocks
        if block.header.startswith("interface ") and description_of(block).startswith("CUSTOMER")
    ]


def vty_blocks(blocks):
    return [block for block in blocks if block.header.startswith("line vty")]


# --- The six rules --------------------------------------------------------------
# Each one takes the blocks of one config and returns a list of Failure.

def rule_1(blocks):
    """Customer interfaces have uRPF or an inbound ACL."""
    failures = []
    for block in customer_interfaces(blocks):
        protected = any(
            URPF_LINE.match(line) or INBOUND_ACL_LINE.match(line) for line in body_lines(block)
        )
        if not protected:
            failures.append(Failure(
                block.line, 1,
                f"{block.header} ({description_of(block)}) has no uRPF line and no inbound ACL",
            ))
    return failures


def rule_2(blocks):
    """No vty line allows telnet."""
    failures = []
    for block in vty_blocks(blocks):
        transports = [(number, line) for number, line in block.body
                      if line.startswith("transport input")]
        if not transports:
            failures.append(Failure(
                block.line, 2,
                f"{block.header} has no 'transport input' line, so telnet may be allowed by default",
            ))
        for number, line in transports:
            if {"telnet", "all"} & set(line.split()[2:]):
                failures.append(Failure(number, 2, f"{block.header} allows telnet ('{line}')"))
    return failures


def rule_3(blocks):
    """The HTTP and HTTPS servers are off."""
    return [
        Failure(block.line, 3, f"'{block.header}' is turned on")
        for block in blocks
        if block.header in ("ip http server", "ip http secure-server")
    ]


def rule_4(blocks):
    """Every vty block is restricted to the management network."""
    return [
        Failure(block.line, 4, f"{block.header} has no 'access-class MGMT-ONLY in'")
        for block in vty_blocks(blocks)
        if "access-class MGMT-ONLY in" not in body_lines(block)
    ]


def interface_networks(block):
    """The subnets configured on an interface, e.g. 198.51.100.0/30."""
    networks = []
    for line in body_lines(block):
        words = line.split()
        if words[:2] == ["ip", "address"] and len(words) >= 4:
            try:
                networks.append(ipaddress.ip_interface(f"{words[2]}/{words[3]}").network)
            except ValueError:
                pass  # not "ip address <address> <mask>"
    return networks


def is_on_a_network(address_text, networks):
    try:
        address = ipaddress.ip_address(address_text)
    except ValueError:
        return False  # a name rather than an address
    return any(address in network for network in networks)


def rule_5(blocks):
    """
    Every BGP customer neighbor has an inbound prefix-list.

    A neighbor counts as a customer if its description starts with CUSTOMER,
    or if its address is on the subnet of a CUSTOMER interface (so a neighbor
    that someone forgot to describe is still checked).
    """
    customer_networks = [
        network for block in customer_interfaces(blocks) for network in interface_networks(block)
    ]
    failures = []
    for block in blocks:
        if not block.header.startswith("router bgp "):
            continue
        first_line = {}    # neighbor -> line number where it first appears
        descriptions = {}  # neighbor -> its description
        filtered = set()   # neighbors that have "prefix-list NAME in"
        for number, line in block.body:
            words = line.split()
            if len(words) < 3 or words[0] != "neighbor":
                continue
            neighbor, setting = words[1], words[2:]
            first_line.setdefault(neighbor, number)
            if setting[0] == "description":
                descriptions[neighbor] = " ".join(setting[1:])
            if len(setting) == 3 and setting[0] == "prefix-list" and setting[2] == "in":
                filtered.add(neighbor)

        for neighbor, number in first_line.items():
            is_customer = (
                descriptions.get(neighbor, "").startswith("CUSTOMER")
                or is_on_a_network(neighbor, customer_networks)
            )
            if is_customer and neighbor not in filtered:
                failures.append(Failure(
                    number, 5, f"BGP customer neighbor {neighbor} has no inbound prefix-list"
                ))
    return failures


def forbidden_routes(prefix, shortest, longest):
    """
    What a "permit" entry lets through that rule 6 forbids ("" if nothing).

    The entry accepts routes that lie inside `prefix` and whose length is
    between `shortest` and `longest`.
    """
    if prefix.prefixlen == 0 and shortest == 0:
        return "the default route 0.0.0.0/0"
    for block in PRIVATE_BLOCKS:
        if prefix == block:
            return f"private space {block}"
        if prefix.subnet_of(block):
            return f"{prefix}, which is inside private space {block}"
        if block.subnet_of(prefix) and longest >= block.prefixlen:
            return f"routes inside private space {block}"
    return ""


def rule_6(blocks):
    """No prefix-list permits the default route or private address space."""
    failures = []
    for block in blocks:
        entry = PREFIX_LIST_PERMIT.fullmatch(block.header)
        if not entry:
            continue
        name, prefix_text, ge, le = entry.groups()
        try:
            prefix = ipaddress.IPv4Network(prefix_text, strict=False)
        except ValueError:
            continue  # not an IPv4 prefix, so nothing to judge
        # Without ge/le an entry accepts only the exact length. "ge" alone means "up to /32".
        shortest = int(ge) if ge else prefix.prefixlen
        longest = int(le) if le else (32 if ge else prefix.prefixlen)
        problem = forbidden_routes(prefix, shortest, longest)
        if problem:
            failures.append(Failure(block.line, 6, f"prefix-list {name} permits {problem}"))
    return failures


RULES = [rule_1, rule_2, rule_3, rule_4, rule_5, rule_6]


# --- Running the rules ----------------------------------------------------------

def lint_text(text):
    """Check one config (given as text). Returns its failures, sorted by line number."""
    blocks = parse_blocks(text)
    failures = []
    for rule in RULES:
        failures += rule(blocks)
    return sorted(failures)


def files_in(folder):
    return sorted(path for path in folder.iterdir() if path.is_file()) if folder.is_dir() else []


def lint_folder(folder):
    """Check every file in a folder. Returns (file name, Failure) pairs."""
    return [
        (path.name, failure)
        for path in files_in(folder)
        for failure in lint_text(path.read_text(encoding="utf-8", errors="replace"))
    ]


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    folder = Path(arguments[0]) if arguments else CONFIGS_FOLDER

    files = files_in(folder)
    if not files:
        print(f"Nothing to check: no files found in {folder}", file=sys.stderr)
        return 2

    results = lint_folder(folder)
    for name, failure in results:
        print(f"{folder.name}/{name}:{failure.line}: rule {failure.rule}: {failure.message}")

    if results:
        failing_files = len({name for name, _failure in results})
        print(f"\n{len(results)} failure(s) in {failing_files} of {len(files)} files.")
        return 1
    print(f"All {len(files)} files pass.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
