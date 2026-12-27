"""The other roads of an attack chain: closing the one a finding tells must not leave the reader believing that the
identity is closed. Every road that stays open is listed, or counted; none that would fall with the first one is."""

import random
import time

import pytest

from src.nhi_scanner import chains as engine
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.models import Severity

from test_chains import NOW, SUB, add_app, add_mi, azure_role, chains, grant, scan, secret

OWNED_BY = "Application.ReadWrite.OwnedBy"
TIER0 = "RoleManagement.ReadWrite.Directory"
OTHER = "/subscriptions/00000000-0000-4000-8000-00000000eeee"
SP = "#microsoft.graph.servicePrincipal"


@pytest.fixture
def snap():
    return build_demo_snapshot(NOW)


def own(snap, holder, key):
    """The holder becomes an owner of the application registered with this key."""
    app = next(a for a in snap.applications if a["id"] == f"app-{key}")
    app["owners"].append({"@odata.type": SP, "id": holder})


def ends(f):
    return [(r["goal"], r["identities"][-1]) for r in f.evidence["other_roads"]]


def two_goals(snap):
    """build-bot takes over the tenant through one app, and Azure through another."""
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    grant(snap, add_app(snap, "role-admin", owners=[a]), TIER0)
    azure_role(snap, add_app(snap, "platform", owners=[a]), "Owner", SUB)
    return a


def test_the_azure_road_behind_the_tenant_one_is_told(snap):
    a = two_goals(snap)
    f = chains(scan(snap), "NHI-CHAIN-001")["build-bot"]
    ev = f.evidence
    assert (ev["goal"], ev["identities"]) == ("tenant_takeover", [a, "sp-role-admin"])
    assert ev["other_roads_count"] == 1 and ev["other_roads_partial"] is False
    road = ev["other_roads"][0]
    assert (road["goal"], road["identities"], road["proven"]) == ("azure_takeover", [a, "sp-platform"], True)
    # the same shape as the chain that is told, each step with its proofs
    assert set(road) == {"door", "goal", "proven", "identities", "hops", "cut_step", "other_doors", "steps"} <= set(ev)
    assert [s["kind"] for s in road["steps"]] == ["door", "control", "goal"] and all(s["proofs"] for s in road["steps"])
    assert "1 other road from the same identity leads to Azure subscription takeover" in f.description
    assert "removing the link of this one leaves it open" in f.description
    # a command for each road, all held
    fixes = [line for line in f.remediation_cli.splitlines() if "owner remove" in line]
    assert len(fixes) == 2 and all(line.startswith("# az ") for line in fixes)
    assert road["steps"][1]["fix"] in fixes


def test_closing_the_first_road_leaves_the_second(snap):
    two_goals(snap)
    next(x for x in snap.applications if x["id"] == "app-role-admin")["owners"].clear()
    ev = chains(scan(snap), "NHI-CHAIN-001")["build-bot"].evidence
    assert (ev["goal"], ev["other_roads"], ev["other_roads_count"]) == ("azure_takeover", [], 0)


def test_one_road_says_nothing_of_others(snap):
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    grant(snap, add_app(snap, "mail-archiver", owners=[a]), "Mail.Read")
    f = chains(scan(snap), "NHI-CHAIN-002")["build-bot"]
    assert (f.evidence["other_roads"], f.evidence["other_roads_count"]) == ([], 0)
    assert "other road" not in f.description and "Another road" not in f.remediation_cli


def test_two_goals_behind_the_same_link_need_one_cut(snap):
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    b = add_app(snap, "god-app", owners=[a])
    grant(snap, b, TIER0)
    azure_role(snap, b, "Owner", SUB)
    f = chains(scan(snap), "NHI-CHAIN-001")["build-bot"]
    assert ends(f) == [("azure_takeover", b)]
    assert "through the same link" in f.description and f.remediation_cli.count("owner remove") == 1


def test_two_roles_over_the_same_resource_are_two_cuts(snap):
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    rg = f"{SUB}/resourceGroups/rg-y"
    grant(snap, add_mi(snap, "fn", f"{rg}/providers/Microsoft.Web/sites/fn", user_assigned=False), "Mail.Read")
    azure_role(snap, a, "Contributor", rg)
    azure_role(snap, a, "Contributor", SUB)
    f = chains(scan(snap), "NHI-CHAIN-002")["build-bot"]
    assert ends(f) == [("tenant_data", "sp-fn")]
    assert f.remediation_cli.count("role assignment delete") == 2


def test_a_road_that_comes_back_through_the_same_identity_is_not_another(snap):
    a = add_app(snap, "loop-a", secrets=[secret("k1")])
    b = add_app(snap, "loop-b", owners=[a])
    own(snap, b, "loop-a")
    grant(snap, a, OWNED_BY)
    grant(snap, b, OWNED_BY)
    grant(snap, add_app(snap, "mail-archiver", owners=[a]), "Mail.Read")
    f = chains(scan(snap), "NHI-CHAIN-002")["loop-a"]
    assert (f.evidence["identities"], f.evidence["other_roads_count"]) == ([a, "sp-mail-archiver"], 0)


def test_the_way_around_is_found_when_the_shortest_comes_back(snap):
    # loop-b reaches the goal through loop-a in two links, and on its own in two others: only the second is a road
    a = add_app(snap, "loop-a", secrets=[secret("k1")])
    b = add_app(snap, "loop-b", owners=[a])
    own(snap, b, "loop-a")
    c = add_app(snap, "z-middle", owners=[b])
    m = add_app(snap, "mail-archiver", owners=[a, c])
    for x in (a, b, c):
        grant(snap, x, OWNED_BY)
    grant(snap, m, "Mail.Read")
    ev = chains(scan(snap), "NHI-CHAIN-002")["loop-a"].evidence
    assert [r["identities"] for r in ev["other_roads"]] == [[a, b, c, m]]
    assert ev["other_roads_partial"] is False


def test_a_search_that_is_cut_short_says_so(snap, monkeypatch):
    monkeypatch.setattr(engine._Search, "__init__", lambda self, facts, hops, _init=engine._Search.__init__: _init(self, facts, hops, budget=0))
    a = add_app(snap, "loop-a", secrets=[secret("k1")])
    b = add_app(snap, "loop-b", owners=[a])
    own(snap, b, "loop-a")
    grant(snap, a, OWNED_BY)
    grant(snap, b, OWNED_BY)
    grant(snap, add_app(snap, "mail-archiver", owners=[a]), "Mail.Read")
    f = chains(scan(snap), "NHI-CHAIN-002")["loop-a"]
    assert f.evidence["other_roads_partial"] is True and "did not search all of them" in f.description
    # and only for the finding it concerns
    assert chains(scan(snap), "NHI-CHAIN-001")["ci-deploy-pipeline"].evidence["other_roads_partial"] is False


def test_a_long_list_is_cut_with_its_total_and_never_hides_a_goal(snap):
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    for i in range(12):
        grant(snap, add_app(snap, f"admin-{i:02}", owners=[a]), TIER0)
    azure_role(snap, add_app(snap, "z-platform", owners=[a]), "Owner", SUB)
    f = chains(scan(snap), "NHI-CHAIN-001")["build-bot"]
    assert f.evidence["other_roads_count"] == 12 and len(f.evidence["other_roads"]) == engine.MAX_OTHER_ROADS
    assert ends(f)[0] == ("azure_takeover", "sp-z-platform")
    assert f"the evidence describes {engine.MAX_OTHER_ROADS} of them" in f.description
    assert "# 2 more roads are not listed here." in f.remediation_cli


def test_a_possible_road_is_marked_and_comes_after_the_proven_ones(snap):
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    for name in ("m-one", "m-two"):
        grant(snap, add_app(snap, name, owners=[a]), "Mail.Read")
    grant(snap, add_app(snap, "a-unsure", sp_owners=[a]), "Mail.Read")  # its lock is not read
    f = chains(scan(snap), "NHI-CHAIN-002")["build-bot"]
    assert f.evidence["proven"] is True and f.severity is Severity.HIGH
    assert [r["proven"] for r in f.evidence["other_roads"]] == [True, False]


def test_a_steered_agent_uses_only_the_links_it_can(snap):
    # no permission to send anything out: owning an app is not a road for it, a role on Azure is
    a = add_app(snap, "Ops AI Agent", tags=["ai-agent"])
    grant(snap, a, "Mail.Read", OWNED_BY)
    azure_role(snap, a, "Contributor", f"{SUB}/resourceGroups/rg-y")
    grant(snap, add_mi(snap, "fn", f"{SUB}/resourceGroups/rg-y/providers/Microsoft.Web/sites/fn", user_assigned=False), "Mail.Read")
    grant(snap, add_app(snap, "mail-archiver", owners=[a]), "Mail.Read")
    ev = chains(scan(snap), "NHI-CHAIN-002")["Ops AI Agent"].evidence
    assert ev["identities"] == [a, "sp-fn"] and ev["other_roads"] == []
    grant(snap, a, "Mail.Send")
    ev = chains(scan(snap), "NHI-CHAIN-002")["Ops AI Agent"].evidence
    assert ev["other_roads_count"] == 1 and ev["other_roads"][0]["proven"] is False


def deploys_on(snap, x, role, sub, name, *perms):
    """x holds the role on a subscription where a function has these permissions, or is its Owner."""
    m = add_mi(snap, name, f"{sub}/resourceGroups/rg-{name}/providers/Microsoft.Web/sites/fn", user_assigned=False)
    grant(snap, m, *perms)
    if not perms:
        azure_role(snap, m, "Owner", sub)
    azure_role(snap, x, role, sub)


def test_the_role_to_remove_was_also_the_goal_so_the_roads_to_azure_that_are_left_are_told(snap):
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    deploys_on(snap, a, "Owner", SUB, "fn-admin", TIER0)
    deploys_on(snap, a, "Contributor", OTHER, "fn-platform")
    f = chains(scan(snap), "NHI-CHAIN-001")["build-bot"]
    assert (f.evidence["goal"], ends(f)) == ("tenant_takeover", [("azure_takeover", "sp-fn-platform")])
    assert "removing the link of this one leaves it open" in f.description


def test_a_role_that_stays_keeps_the_identity_a_goal_and_no_road_to_azure_is_told(snap):
    # Owner of a third subscription where nothing runs: it controls Azure whatever is removed, and its own rule says so
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    deploys_on(snap, a, "Owner", SUB, "fn-admin", TIER0)
    deploys_on(snap, a, "Contributor", OTHER, "fn-platform")
    azure_role(snap, a, "Owner", OTHER.replace("eeee", "dddd"))
    assert ends(chains(scan(snap), "NHI-CHAIN-001")["build-bot"]) == []


@pytest.mark.parametrize("keeps_control", [False, True])
def test_an_agent_that_comes_back_to_itself_is_a_road_only_if_it_controls_azure_after_the_change(snap, keeps_control):
    # steered, it deploys on a function that owns the agent's app: a token for the agent, which is Owner of a subscription.
    # When that role is the link to remove, the way back leads nowhere
    a = add_app(snap, "Ops AI Agent", tags=["ai-agent"])
    grant(snap, a, "Files.Read.All")
    deploys_on(snap, a, "Contributor", OTHER, "fn-deploy", OWNED_BY)
    own(snap, "sp-fn-deploy", "Ops AI Agent")
    deploys_on(snap, a, "Owner", SUB, "fn-admin", TIER0)
    if keeps_control:
        azure_role(snap, a, "Owner", OTHER.replace("eeee", "dddd"))
    f = chains(scan(snap), "NHI-CHAIN-001")["Ops AI Agent"]
    assert f.evidence["identities"] == [a, "sp-fn-admin"]
    assert (("azure_takeover", a) in ends(f)) is keeps_control
    snap.azure_role_assignments[:] = [r for r in snap.azure_role_assignments if (r["principalId"], r["scope"]) != (a, SUB)]
    assert ("Ops AI Agent" in chains(scan(snap), "NHI-CHAIN-001")) is keeps_control


def test_the_told_goal_is_named_too_when_the_list_is_cut(snap):
    # the second road to the tenant is only possible (the lock of that app was not read): the twelve to Azure are proven
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    for i in range(12):
        azure_role(snap, add_app(snap, f"platform-{i:02}", owners=[a]), "Owner", SUB)
    grant(snap, add_app(snap, "x-one", owners=[a]), TIER0)
    grant(snap, add_app(snap, "x-two", sp_owners=[a]), TIER0)
    f = chains(scan(snap), "NHI-CHAIN-001")["build-bot"]
    assert f.evidence["goal"] == "tenant_takeover" and f.evidence["other_roads_count"] == 13
    assert {g for g, _ in ends(f)} == {"tenant_takeover", "azure_takeover"}
    assert "lead to tenant takeover and Azure subscription takeover" in f.description


# --------------------------------------------------------------------------- #
# The promise, on random tenants: checked by removing links and scanning again
# --------------------------------------------------------------------------- #


def build(links, roles, goals, doors, n):
    s = build_demo_snapshot(NOW)
    for i in range(n):
        add_app(s, f"n{i}", secrets=[secret(f"k{i}")] if i in doors else [])
        grant(s, f"sp-n{i}", OWNED_BY)
        add_mi(s, f"mi{i}", f"{SUB}/resourceGroups/rg-{i}/providers/Microsoft.Web/sites/fn", user_assigned=False)
        grant(s, f"sp-mi{i}", OWNED_BY)
    for a, b in links:
        own(s, a, b)
    for a, scope in roles:
        azure_role(s, a, "Contributor", scope)
    for node, what in goals:
        azure_role(s, node, "Owner", SUB + "-other") if what == "azure" else grant(s, node, TIER0 if what == "tenant" else "Files.Read.All")
    return s


def first_link(road):
    step = road["steps"][1]
    return (step["how"], step["identity_id"], step["to_id"]) if step["how"] == "owns" else (
        step["how"], step["identity_id"], step["proofs"][0]["item"].split(" on ")[1].split(" (")[0])


@pytest.mark.parametrize("seed", range(40))
def test_removing_the_links_that_are_listed_closes_the_identity_and_nothing_less_does(seed, monkeypatch):
    monkeypatch.setattr(engine, "MAX_OTHER_ROADS", 1000)
    rng, n = random.Random(seed), 5
    nodes = [f"sp-n{i}" for i in range(n)] + [f"sp-mi{i}" for i in range(n)]
    links = {(a, f"n{b}") for a in nodes for b in range(n) if a != f"sp-n{b}" and rng.random() < 0.18}
    roles = {(a, f"{SUB}/resourceGroups/rg-{b}") for a in nodes for b in range(n) if rng.random() < 0.1}
    roles |= {(a, SUB) for a in nodes if rng.random() < 0.05}
    goals = {(rng.choice(nodes), rng.choice(["tenant", "azure", "data"])) for _ in range(4)}
    doors = set(rng.sample(range(n), 3))
    told = [f for f in scan(build(links, roles, goals, doors, n)).findings
            if f.rule_id.startswith("NHI-CHAIN") and f.entity_id.startswith("sp-n")]
    for f in told:
        ev = f.evidence
        assert ev["other_roads_count"] == len(ev["other_roads"]) and ev["other_roads_partial"] is False
        roads = [ev, *ev["other_roads"]]
        assert len({(r["goal"], first_link(r)) for r in roads}) == len(roads)
        by_goal = {}
        for r in roads:
            assert r["identities"].count(f.entity_id) == 1 and r["hops"] <= 3
            by_goal.setdefault(r["goal"], set()).add(first_link(r))

        def goals_left(gone):
            ln = {(a, b) for a, b in links if ("owns", a, f"sp-{b}") not in gone}
            rl = {(a, b) for a, b in roles if ("azure_control", a, b) not in gone}
            after = [g for g in scan(build(ln, rl, goals, doors, n)).findings if (g.rule_id, g.entity_id) == (f.rule_id, f.entity_id)]
            return {r["goal"] for g in after for r in [g.evidence, *g.evidence["other_roads"]]}

        assert goals_left(set().union(*by_goal.values())) == set()  # all of them: closed
        for goal, cuts in by_goal.items():
            for kept in sorted(cuts)[:3]:  # all but one: that one is really a road of its own
                assert goal in goals_left(cuts - {kept})


# the first twenty, and the ones among 2,400 where a road was missed, or told as open when it was not, before it was fixed
@pytest.mark.parametrize("seed", [*range(20), 41, 137, 281, 290, 304, 356, 420, 474, 528, 545, 570, 645, 935, 949, 965, 980, 986,
                                  1081, 1093, 1247, 1267, 1282, 1374, 1402, 1404, 1526, 1701, 1735, 1748, 1963, 1980, 1989,
                                  2027, 2065, 2085, 2184, 2320, 2388])
def test_agents_that_come_back_and_roles_that_are_goals_too_leave_nothing_open(seed, monkeypatch):
    monkeypatch.setattr(engine, "MAX_OTHER_ROADS", 1000)
    rng, apps, mis = random.Random(seed), range(3), range(3)
    kinds = [(rng.random() < 0.6, rng.random() < 0.5, rng.random() < 0.4) for _ in apps]  # an agent, with a secret, that sends
    nodes = [f"sp-n{i}" for i in apps] + [f"sp-mi{i}" for i in mis]
    links = {(a, f"n{b}") for a in nodes for b in apps if a != f"sp-n{b}" and rng.random() < 0.3}
    roles = {(a, role, scope) for a in nodes for scope in (SUB, OTHER, *(f"{SUB}/resourceGroups/rg-{b}" for b in mis))
             for role, p in (("Contributor", 0.12), ("Owner", 0.05), ("User Access Administrator", 0.05)) if rng.random() < p}
    goals = {(rng.choice(nodes), TIER0) for _ in range(rng.randint(0, 2))}

    def findings(links, roles):
        s = build_demo_snapshot(NOW)
        for i, (agent, with_secret, sends) in enumerate(kinds):
            add_app(s, f"n{i}", secrets=[secret(f"k{i}")] if with_secret else [], tags=["ai-agent"] if agent else [])
            grant(s, f"sp-n{i}", OWNED_BY, *(["Files.Read.All"] if agent else []), *(["Mail.Send"] if sends else []))
        for i in mis:
            add_mi(s, f"mi{i}", f"{SUB}/resourceGroups/rg-{i}/providers/Microsoft.Web/sites/fn", user_assigned=False)
            grant(s, f"sp-mi{i}", OWNED_BY)
        for a, b in links:
            own(s, a, b)
        for a, role, scope in roles:
            azure_role(s, a, role, scope)
        for a, p in goals:
            grant(s, a, p)
        return {f.entity_id: f for f in scan(s).findings if f.rule_id == "NHI-CHAIN-001" and f.entity_id.startswith("sp-n")}

    def cut(gone):
        return findings({(a, b) for a, b in links if ("owns", a, f"sp-{b}") not in gone},
                        {(a, role, scope) for a, role, scope in roles if ("azure_control", a, f"{role} on {scope}") not in gone})

    def key(road):
        step = road["steps"][1]
        return (step["how"], step["identity_id"], step["to_id"] if step["how"] == "owns" else step["proofs"][0]["item"].split(" (")[0])

    for x, f in findings(links, roles).items():
        others = f.evidence["other_roads"]
        assert x not in cut({key(r) for r in (f.evidence, *others)})  # all of them: closed
        # the first alone: a road to the tenant with another link is still there
        if any(r["goal"] == "tenant_takeover" and key(r) != key(f.evidence) for r in others):
            left = cut({key(f.evidence)})[x].evidence
            assert "tenant_takeover" in {r["goal"] for r in (left, *left["other_roads"])}


# --------------------------------------------------------------------------- #
# Large and hostile tenants
# --------------------------------------------------------------------------- #


def test_thousands_of_doors_over_thousands_of_resources_stay_fast(snap):
    for i in range(1500):
        add_mi(snap, f"mi-{i}", f"{SUB}/resourceGroups/rg-{i}/providers/Microsoft.Web/sites/fn-{i}", user_assigned=False)
        d = add_app(snap, f"door-{i}", secrets=[secret(f"k{i}")])
        for scope in (SUB, f"{SUB}/resourceGroups/rg-{i}", f"{SUB}/resourceGroups/rg-1499"):
            azure_role(snap, d, "Contributor", scope)
    grant(snap, "sp-mi-1499", "Mail.Read")
    start = time.perf_counter()
    found = chains(scan(snap), "NHI-CHAIN-002")
    assert time.perf_counter() - start < 30
    assert found["door-7"].evidence["other_roads_count"] == 1


def test_a_tenant_built_to_send_the_search_in_circles_ends(snap):
    # each door controls one identity that controls it back, and that also holds a role over thousands of dead ends: the
    # shortest way always returns, and looking for another one costs the most
    other = SUB[:-1] + "9"
    a = add_app(snap, "mail-archiver")
    grant(snap, a, "Mail.Read")
    for i in range(400):
        d = add_app(snap, f"door-{i}", secrets=[secret(f"k{i}")])
        grant(snap, d, OWNED_BY)
        own(snap, d, "mail-archiver")
        rg = f"{other}/resourceGroups/rg-{i}"
        m = add_mi(snap, f"mi-{i}", f"{rg}/providers/Microsoft.Web/sites/fn", user_assigned=False)
        grant(snap, m, OWNED_BY)
        own(snap, m, f"door-{i}")
        azure_role(snap, d, "Contributor", rg)
        azure_role(snap, m, "Contributor", f"{SUB}/resourceGroups/dead")
    for i in range(2000):
        add_mi(snap, f"dead-{i}", f"{SUB}/resourceGroups/dead/providers/Microsoft.Web/sites/fn-{i}", user_assigned=False)
    start = time.perf_counter()
    found = chains(scan(snap), "NHI-CHAIN-002")
    assert time.perf_counter() - start < 30
    doors = [found[f"door-{i}"].evidence for i in range(400)]
    assert all(ev["identities"][-1] == a and ev["other_roads"] == [] for ev in doors)
    # past the budget a finding says that it was not searched to the end; before it, that there is nothing else
    assert {ev["other_roads_partial"] for ev in doors} == {True, False}
