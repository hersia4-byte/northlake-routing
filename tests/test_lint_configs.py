"""
Tests for lint_configs.py.

Run them from the project folder with:   python -m pytest

GOOD below is a small config that passes every rule. Each test changes one
thing in it and states which line and which rule the linter should report.
"""

import pytest

from lint_configs import CONFIGS_FOLDER, lint_folder, lint_text, main

# The line numbers in the tests refer to this text (line 1 is "hostname test1").
GOOD = """\
hostname test1
no ip http server
no ip http secure-server
!
interface GigabitEthernet0/0
 description CORE uplink
 ip address 192.0.2.17 255.255.255.252
!
interface GigabitEthernet0/1
 description CUSTOMER CUST-901
 ip address 198.51.100.1 255.255.255.252
 ip verify unicast source reachable-via rx
!
router bgp 64512
 neighbor 192.0.2.250 remote-as 64512
 neighbor 192.0.2.250 description CORE route reflector
 neighbor 198.51.100.2 remote-as 64701
 neighbor 198.51.100.2 description CUSTOMER CUST-901
 neighbor 198.51.100.2 prefix-list PL-CUST-901-IN in
!
ip prefix-list PL-CUST-901-IN seq 5 permit 203.0.113.0/28
!
line vty 0 4
 access-class MGMT-ONLY in
 transport input ssh
!
end
"""

URPF = " ip verify unicast source reachable-via rx\n"
TRANSPORT = " transport input ssh\n"
ACCESS_CLASS = " access-class MGMT-ONLY in\n"
NEIGHBOR_DESCRIPTION = " neighbor 198.51.100.2 description CUSTOMER CUST-901\n"
NEIGHBOR_PREFIX_LIST = " neighbor 198.51.100.2 prefix-list PL-CUST-901-IN in\n"
PREFIX_LIST_ENTRY = "permit 203.0.113.0/28"


def change(old, new):
    """GOOD with one piece of text swapped (after checking the text really is there, once)."""
    assert GOOD.count(old) == 1, f"expected exactly one {old!r} in GOOD"
    return GOOD.replace(old, new)


def found(config):
    """What the linter reports for a config, as (line number, rule number) pairs."""
    return [(failure.line, failure.rule) for failure in lint_text(config)]


def test_compliant_config_passes():
    # Also shows that the CORE uplink (no uRPF) and the CORE neighbor (no prefix-list) are fine.
    assert found(GOOD) == []


# --- Rule 1: customer interfaces need uRPF or an inbound ACL --------------------

def test_config_missing_urpf_fails(tmp_path, capsys):
    """The test asked for in the brief: a config missing uRPF fails."""
    (tmp_path / "router.cfg").write_text(change(URPF, ""), encoding="utf-8")

    exit_code = main([str(tmp_path)])

    assert exit_code == 1
    assert "router.cfg:9: rule 1:" in capsys.readouterr().out


@pytest.mark.parametrize("instead", [
    " ip verify unicast source reachable-via any\n",  # loose uRPF
    " ip access-group CUST-901-IN in\n",              # an inbound ACL
])
def test_rule_1_accepts_loose_urpf_or_an_inbound_acl(instead):
    assert found(change(URPF, instead)) == []


def test_rule_1_does_not_accept_an_outbound_acl():
    assert found(change(URPF, " ip access-group CUST-901-OUT out\n")) == [(9, 1)]


# --- Rule 2: no telnet on vty lines ---------------------------------------------

@pytest.mark.parametrize("instead", [
    " transport input telnet ssh\n",
    " transport input telnet\n",
    " transport input all\n",
])
def test_rule_2_vty_that_allows_telnet_fails(instead):
    assert found(change(TRANSPORT, instead)) == [(25, 2)]


def test_rule_2_vty_with_no_transport_input_line_fails():
    # Classic IOS accepts telnet on a vty block that does not say otherwise.
    assert found(change(TRANSPORT, "")) == [(23, 2)]


# --- Rule 3: HTTP servers off ---------------------------------------------------

@pytest.mark.parametrize("off, on, line", [
    ("no ip http server\n", "ip http server\n", 2),
    ("no ip http secure-server\n", "ip http secure-server\n", 3),
])
def test_rule_3_http_server_turned_on_fails(off, on, line):
    assert found(change(off, on)) == [(line, 3)]


# --- Rule 4: vty blocks need access-class MGMT-ONLY in --------------------------

@pytest.mark.parametrize("instead", [
    "",
    " access-class SOMETHING-ELSE in\n",
    " access-class MGMT-ONLY out\n",
])
def test_rule_4_vty_without_mgmt_only_access_class_fails(instead):
    assert found(change(ACCESS_CLASS, instead)) == [(23, 4)]


# --- Rule 5: customer BGP neighbors need an inbound prefix-list -----------------

@pytest.mark.parametrize("instead", [
    "",
    " neighbor 198.51.100.2 prefix-list PL-CUST-901-OUT out\n",  # outbound only
])
def test_rule_5_customer_neighbor_without_inbound_prefix_list_fails(instead):
    assert found(change(NEIGHBOR_PREFIX_LIST, instead)) == [(17, 5)]


def test_rule_5_catches_a_customer_neighbor_that_has_no_description():
    # No description at all, but its address is on the CUSTOMER interface's subnet.
    assert found(change(NEIGHBOR_DESCRIPTION + NEIGHBOR_PREFIX_LIST, "")) == [(17, 5)]


# --- Rule 6: prefix-lists must not permit the default route or private space ----

@pytest.mark.parametrize("entry", [
    "permit 0.0.0.0/0",             # the four named in the rule ...
    "permit 10.0.0.0/8",
    "permit 172.16.0.0/12",
    "permit 192.168.0.0/16",
    "permit 0.0.0.0/0 le 32",       # ... "anything at all" ...
    "permit 0.0.0.0/0 ge 8 le 24",  # ... not the default route, but private routes get through ...
    "permit 10.20.0.0/16",          # ... and a piece of private space
])
def test_rule_6_prefix_list_permitting_default_or_private_fails(entry):
    assert found(change(PREFIX_LIST_ENTRY, entry)) == [(21, 6)]


@pytest.mark.parametrize("entry", [
    "deny 10.0.0.0/8 le 32",   # a deny is exactly what you want
    "permit 11.0.0.0/8",       # next to 10.0.0.0/8, not inside it
    "permit 172.32.0.0/16",    # just past the end of 172.16.0.0/12
    "permit 192.169.0.0/16",   # just past the end of 192.168.0.0/16
])
def test_rule_6_leaves_other_entries_alone(entry):
    assert found(change(PREFIX_LIST_ENTRY, entry)) == []


# --- Exit codes and the real sample configs -------------------------------------

def test_exit_code_is_0_when_every_file_passes(tmp_path, capsys):
    (tmp_path / "router.cfg").write_text(GOOD, encoding="utf-8")

    assert main([str(tmp_path)]) == 0
    assert "All 1 files pass" in capsys.readouterr().out


def test_exit_code_is_2_when_there_is_nothing_to_check(tmp_path):
    assert main([str(tmp_path)]) == 2


def test_sample_configs_have_exactly_the_three_planted_problems():
    reported = [(name, failure.line, failure.rule) for name, failure in lint_folder(CONFIGS_FOLDER)]
    assert reported == [
        ("edge2.cfg", 39, 1),  # GigabitEthernet0/2 has no uRPF
        ("edge4.cfg", 79, 2),  # transport input telnet ssh
        ("edge5.cfg", 32, 1),  # GigabitEthernet0/1 has no uRPF
    ]
