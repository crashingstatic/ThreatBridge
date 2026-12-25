"""How well the map finds an attack, on the synthetic cases (item 13, D35): floors that CI holds.

The first chains keep to the rule the search follows, so their floors, the first measured
numbers (2026-11-24) less a margin, only show that something broke. The attackers who don't are
expected failures, each naming its item in docs/FIX_PLAN.md. Strict: once an item finds them,
the test says so. What it costs shows in the office nobody attacked. The tables:
python -m threatbridge.measure
"""
import pytest

from threatbridge import measure

# First measured: suspect hops 24/24, at most 239 suspect hosts of 525 active; path hops 18/18,
# every chain listed; chain hosts on the threat line 24/30 (the C2 address is reached only by
# the victim's own outbound flow, which a threat line through the last hop doesn't follow).
FLOORS = {"suspect_hops": 0.95, "path_hops": 0.95, "chains_listed": 6, "line_hosts": 0.75}
CEILINGS = {"suspect_hosts": 290, "path_hosts": 8, "line_hosts": 20, "seconds": 2.0}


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


# ---- attackers who don't move by the search's rule ----------------------------------------------

# With every host of the chain marked at the time it was reached, all the attacker's steps; with
# the victim alone marked, the hops too, but not for one who waits longer than the Window between
# hosts nobody has marked (the owner's answer 1 in docs/FIX_PLAN.md).
@pytest.fixture(scope="module")
def attacked():
    return {name: [(c.name, measure.measure(case, c)) for c in found] for name, case, found in measure.attacks()}


@pytest.mark.parametrize("attacker,looks", [
    pytest.param(name, looks, id=name, marks=pytest.mark.xfail(strict=True, reason=f"docs/FIX_PLAN.md item {item}"))
    for name, looks, item in [("waits 1 to 3 days", ["marked"], 23), ("uses open sessions", ["marked", "suspects"], 24),
                              ("is called back", ["marked", "suspects"], 25),
                              ("crosses sensors 30 s apart", ["marked", "suspects"], 26)]])
def test_other_attackers_are_found(attacked, attacker, looks):
    table = measure.summary(attacked)
    for look in looks:
        found, of = measure.share(attacked[attacker], look)
        assert found >= 0.95 * of, f"{look}\n{table}"


def test_every_attacker_leaves_its_flows(attacked):
    # What isn't found is there to find: each hop has its flow, and there is a test for each.
    assert set(attacked) == set(measure.ATTACKERS) and len(attacked) == 4
    assert all(r["seen"] == r["hops"] == 4 for results in attacked.values() for _, r in results)


# First measured (2026-12-25): 35 and 47 of 300 pairs. Items 23 to 25 find more attacks and will
# raise these: a new ceiling goes with its number in docs/RESULTS.md.
@pytest.mark.parametrize("managed_too,joined", [(False, 40), (True, 55)])
def test_where_nobody_attacked(managed_too, joined):
    r = measure.no_attack(managed_too=managed_too)
    assert r["joined"] <= joined and r["most"] <= 10, r
