# Northlake Fiber routing policy pipeline (prototype)


Abeir Hersi · CST 648 Communication and Network Security, Week 4 · Concordia University St. Paul

I built this live with Claude Code. I wrote the prompts, chose the test cases and the answer key, checked every result against it, and made the design decisions listed under "What went wrong". The agent wrote the code.

A small prototype for Northlake Fiber, an ISP with about 60 business customers.
It checks two things automatically on every push and pull request:

1. Are the routes our customers announce allowed by a ROA? (route origin validation)
2. Do our edge router configs follow a short list of baseline rules?

Everything in this repository is synthetic. No real addresses, AS numbers,
customers or device configs are used.

## What the pipeline does

The workflow in `.github/workflows/policy.yml` runs these steps in order:

| Step | Command | Fails the build? |
|---|---|---|
| Tests | `python -m pytest` | Yes, if any of the 47 tests fail |
| Route origin validation | `python validate.py` | No. It reports, but always exits 0 |
| Config lint | `python lint_configs.py` | Yes, if any rule fails in any config |

**`validate.py`** reads `data/roas.csv` and `data/announcements.csv`, and gives
every announcement one of three states, following RFC 6811:

- **Valid**: at least one ROA that covers the route also matches it (the
  length is within `max_length` and the origin AS is the same).
- **Invalid**: at least one ROA covers the route, but none matches. The reason
  is `wrong origin`, `too long` or `both`.
- **NotFound**: no ROA covers the route.

It prints a summary table and writes `results.csv`. Note that Invalid routes
do not fail the build today; only the tests and the linter do.

**`lint_configs.py`** checks every file in `configs/` against six rules and
prints `file:line: rule N: what is wrong` for each failure:

1. Every interface whose description starts with `CUSTOMER` has a uRPF line
   (`ip verify unicast source reachable-via rx` or `any`) or an inbound ACL.
2. No vty line allows telnet.
3. No `ip http server` or `ip http secure-server`.
4. Every `line vty` block has `access-class MGMT-ONLY in`.
5. Every BGP customer neighbor has an inbound prefix-list.
6. No prefix-list permits the default route or private address space.

Exit codes: 0 = all files pass, 1 = at least one failure, 2 = nothing to check.

## How the synthetic data was created

### ROAs and announcements

`make_data.py` writes both CSV files. It uses a fixed random seed (42), so the
files come out byte-for-byte the same on every run.

- **Address space**: only 198.18.0.0/15 (reserved for benchmarking), the
  documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, and
  the IPv6 documentation range 2001:db8::/32. The script refuses to write
  anything outside these.
- **AS numbers**: private only (64512 to 65534). Northlake is AS64512.
- **20 ROAs**: 3 Northlake address pools and 17 customers with their own AS
  (CUST-001 to CUST-017). Two customer blocks sit inside a Northlake pool, so
  some routes are covered by two ROAs.
- **200 announcements** across 60 customers, 37 of them IPv6:

| Group | Count | Share |
|---|---|---|
| Valid | 140 | 70% |
| Wrong origin | 16 | 8% |
| Too long | 16 | 8% |
| Wrong origin and too long | 4 | 2% |
| No ROA | 24 | 12% |

The group is not stored in `announcements.csv`. The validator has to work it
out, and its answer for all 200 rows was compared against what the generator
intended: no disagreements.

### Router configs

`configs/edge1.cfg` to `edge6.cfg` are hand-written Cisco IOS-style configs
using documentation addresses only. Each has two customer-facing interfaces, a
core uplink, a BGP neighbor per customer and one vty block. Their customers
(CUST-101 to CUST-112) are a separate made-up set and are not linked to the
customers in the CSV data. No usernames, passwords or keys are included.

Three problems were planted on purpose (no uRPF on one interface in edge2 and
edge5, telnet allowed in edge4), the pipeline failed on them, and they were
then fixed. All six configs are compliant now.

## How to run it locally

You need Python (3.14 was used) and pytest.

```
python -m pip install pytest
python make_data.py        # regenerate data/roas.csv and data/announcements.csv
python -m pytest           # run the tests
python validate.py         # validate the announcements, write results.csv
python lint_configs.py     # lint every file in configs/
```

## Key prompts used

These are shortened; the wording of the originals was more detailed.

1. **Data**: create `make_data.py` that writes about 20 ROAs and 200
   announcements, with about 10% wrong origin, about 10% too long and some
   with no ROA, using only made-up address space, private AS numbers and a
   fixed seed.
2. **Validator**: write `validate.py` using the RFC 6811 definitions of
   covers, matches, Valid, Invalid and NotFound, give a reason for each
   Invalid, and add pytest tests with four fixed ROAs and nine expected
   results.
3. **Proof the tests work**: temporarily break the max length check, show
   which tests fail, then undo it.
4. **Configs**: create six synthetic edge configs, all compliant except three
   named problems.
5. **Linter**: write `lint_configs.py` for six numbered rules, exit 1 on any
   failure, and add a test that a config missing uRPF fails.
6. **CI**: add a GitHub Actions workflow that runs the tests, the validator
   and the linter on every push and pull request, and push to GitHub.
7. **Fix**: fix the three violations and update the workflow's actions.

## What went wrong and how we fixed it

- **P2 was pasted twice.** The second prompt was pasted twice by mistake. The
  agent noticed and treated it as one request.
- **"too long" or "both"?** A route can fail two ROAs for different reasons:
  one ROA lists the AS but not the length, another allows the length but not
  the AS. The agent first labelled this `too long` and asked whether to keep
  that. I chose `both`, so that nobody fixes it by loosening max length.
- **The generated data has no such case.** None of the 200 announcements is a
  two-ROA `both` case, so only the unit test covers that rule. I chose to
  leave the data as it is.
- **Proving the tests can fail.** I asked the agent to break the max length
  check on purpose (`<=` changed to `<`). 6 of the 16 validator tests failed,
  including the three of my nine cases that sit exactly on the maximum
  length. The agent then undid the change and confirmed the file was
  byte-identical to the original.
- **Rule 6 is broader than my wording.** I listed four prefixes. The agent
  also made the rule fail on any part of private space (for example
  10.20.0.0/16) and on catch-alls such as `0.0.0.0/0 le 32`. I kept it broad.
- **Effort setting.** Extra effort took over 9 minutes on the first prompt,
  so I switched to Medium.
- **The first push failed.** The agent could not sign in to GitHub on my
  behalf, so I ran `git push` myself.
- **A test had to change with the fix.** One test pinned the sample configs
  to exactly the three planted problems. When the configs were fixed it
  failed, and it now expects all six to be compliant.
  - **I misread a result.** On camera I said the tests still passed after the break. The output actually showed 6 of 16 failing, so the tests did catch the bug. The video shows a correction.

## How each check maps to a MANRS action

MANRS defines four actions for network operators.

| MANRS action | What it asks for | What this prototype does |
|---|---|---|
| Filtering | Stop incorrect routing information from spreading | `validate.py` flags customer announcements that no ROA allows. Lint rule 5 requires an inbound prefix-list on every customer BGP session, and rule 6 stops those lists from permitting the default route or private space. |
| Anti-spoofing | Stop traffic with forged source addresses | Lint rule 1 requires uRPF or an inbound ACL on every customer-facing interface. |
| Coordination | Keep contact details public and current | Not covered. Nothing here checks PeeringDB, IRR or RIR contact records. |
| Global validation | Publish our own routing data (ROAs, IRR objects) so others can validate us | Only indirectly. The prototype reads ROAs, but does not check that Northlake's own ROAs and route objects exist and match what Northlake announces. |

Lint rules 2, 3 and 4 (no telnet, no HTTP server, management access list on
vty lines) are device hardening. They are good practice but are not MANRS
actions.

## What is needed before production use

- **Real validator data.** Replace `data/roas.csv` with validated ROA
  payloads from a relying-party tool such as Routinator or rpki-client, and
  refresh them on a schedule. Real output also carries a trust anchor and can
  include AS 0 ROAs, which this prototype has not been tested with.
- **Real announcements.** Read what customers actually announce from the
  routers or a route collector, not from a generated file.
- **A decision on Invalid routes.** Today they are only reported. Decide
  whether they should fail the build, open a ticket or be dropped on the
  router.
- **IPv6.** The validator handles IPv6 and the data includes it, but the
  configs and the linter are IPv4 only. Rule 1 does not look for
  `ipv6 verify`, and rules 5 and 6 do not check IPv6 prefix-lists.
- **Real device configs.** The linter has only seen six hand-written files in
  one style. It needs testing against real configs, other vendors and other
  IOS versions. It does not check that a named ACL or prefix-list is actually
  defined, and it does not follow BGP peer-groups.
- **Branch protection with a second reviewer.** Require the `policy` check
  to pass and a second person to approve before anything merges to `main`.
  At present anyone with write access can push straight to `main`.
- **Coverage of the two-ROA `both` case in the data**, not just in a unit
  test.

### What this prototype does not cover

- DDoS mitigation
- Vulnerability patching and software versions
- The MANRS coordination action, and checking our own published ROAs and
  IRR objects
- AS path checks, route leaks and BGP session security
- Monitoring and alerting on live routing changes
- Secrets, user accounts and logging on the devices

  ## My takeaway

I would trust this pipeline to run these rule checks on every change. A person still has to decide on exceptions, like a customer whose ROA is wrong. Checking the agent's work took the most care: I misread one result, and the agent made rule 6 broader than I wrote it, which turned out to be the better rule.
