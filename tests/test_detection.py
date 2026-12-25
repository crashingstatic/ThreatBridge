"""How well the map finds an attack, on the synthetic cases (item 13, D35): floors that CI holds.

The first chains keep to the rule the search follows, so their floors, the first measured
numbers (2026-11-24) less a margin, only show that something broke. Of the attackers who do as
they like, the one still not found is an expected failure that names its item in
docs/FIX_PLAN.md. Strict: once an item finds them, the test says so. What it costs shows in the
office nobody attacked. The tables:
python -m threatbridge.measure
"""
import pytest

from threatbridge import measure

# First measured: suspect hops 24/24, at most 239 suspect hosts of 525 active; path hops 18/18,
# every chain listed; chain hosts on the threat line 24/30 (the C2 address is reached only by
# the victim's own outbound flow, which a threat line through the last hop doesn't follow).
FLOORS = {"suspect_hops": 0.95, "path_hops": 0.95, "chains_listed": 6, "line_hosts": 0.75}
CEILINGS = {"suspect_hosts": 290, "path_hosts": 12, "line_hosts": 20, "seconds": 2.0}


@pytest.fixture(scope="module")
def results():
    case, found = measure.synthetic()
    return [(c.name, measure.measure(case, c)) for c in found]


def total(results, method, key="found", of="of"):
    return sum(r[method][key] for _, r in results) / sum(r[method][of] for _, r in results)


def test_the_true_hops_are_found(results):
    table = measure.table(results)
    print("\n" + table)
    assert total(results, "suspects") >= FLOORS["suspect_hops"], table
    assert total(results, "paths") >= FLOORS["path_hops"], table
    assert sum(r["paths"]["chain"] for _, r in results) >= FLOORS["chains_listed"], table
    assert total(results, "line") >= FLOORS["line_hosts"], table


def test_the_analyst_is_not_pointed_at_everything(results):
    table = measure.table(results)
    assert max(r["suspects"]["hosts"] for _, r in results) <= CEILINGS["suspect_hosts"], table
    assert max(r["paths"]["hosts"] for _, r in results) <= CEILINGS["path_hosts"], table
    assert max(r["line"]["hosts"] for _, r in results) <= CEILINGS["line_hosts"], table
    assert all(r[m]["seconds"] <= CEILINGS["seconds"] for _, r in results for m in ("suspects", "paths", "line")), table


def test_both_kinds_of_chain_and_a_busy_background(results):
    assert [name.split()[0] for name, _ in results] == ["busy"] * 3 + ["quiet"] * 3
    assert all(r["active"] > 500 for _, r in results)


# ---- attackers who do as they like ----------------------------------------------------------------

# With every host of the chain marked as in by the time it was reached, all the attacker's steps.
# With the victim alone marked, the hops too, except where the owner's answers in docs/FIX_PLAN.md
# stop: the Window holds at hosts nobody has marked (answer 1), and a call back is one step (5).
@pytest.fixture(scope="module")
def attacked():
    return {name: [(c.name, measure.measure(case, c)) for c in found] for name, case, found in measure.attacks()}


@pytest.mark.parametrize("attacker,looks", [
    ("waits 1 to 3 days", ["marked"]), ("uses open sessions", ["marked", "suspects", "paths"]),
    ("is called back", ["marked", "paths"]),
    pytest.param("crosses sensors 30 s apart", ["marked", "suspects"],
                 marks=pytest.mark.xfail(strict=True, reason="docs/FIX_PLAN.md item 26"))])
def test_other_attackers_are_found(attacked, attacker, looks):
    table = measure.summary(attacked)
    for look in looks:
        found, of = measure.share(attacked[attacker], look)
        assert found >= 0.95 * of, f"{look}\n{table}"


def test_the_first_host_that_calls_back_is_found_from_the_victim_alone(attacked):
    # Its first contact and the call back: 2 of the 4 hops.
    assert all(r["suspects"]["found"] >= 2 for _, r in attacked["is called back"]), measure.summary(attacked)


def test_every_attacker_leaves_its_flows(attacked):
    # What isn't found is there to find: each hop has its flow, and there is a test for each.
    assert set(attacked) == set(measure.ATTACKERS) and len(attacked) == 4
    assert all(r["seen"] == r["hops"] == 4 for results in attacked.values() for _, r in results)


# Measured (docs/RESULTS.md, 2026-12-25): 80 and 168 of 300 pairs, or 37 and 51 when the marks say
# since when the attacker was active. A new ceiling goes with its number there.
@pytest.mark.parametrize("managed_too,since,joined,most", [
    (False, False, 90, 10), (False, True, 42, 10), (True, False, 185, 150), (True, True, 58, 12)])
def test_where_nobody_attacked(managed_too, since, joined, most):
    r = measure.no_attack(managed_too=managed_too, since=since)
    assert r["joined"] <= joined and r["most"] <= most, r
