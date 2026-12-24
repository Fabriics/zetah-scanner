"""Azure roles held on a management group, in the attack chains. The scope of such a role does not say which
subscriptions it covers: the scan knows only the ones whose own list of assignments showed it."""

import json
import time
from datetime import datetime, timezone

import pytest

from src.nhi_scanner import collector
from src.nhi_scanner.commands import is_safe_live
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import FindingCategory
from src.nhi_scanner.snapshot import CHAINS_NOT_SEARCHED
from test_chains import add_app, add_mi, azure_role, grant, secret
from test_collector import APP_SP, _backend, _managed_identity, _sub_routes

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
A, B = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b2"
MG = "/providers/Microsoft.Management/managementGroups/"


@pytest.fixture
def snap():
    return build_demo_snapshot(NOW)


def chains(payload, rule=None):
    return [f for f in payload.findings if f.category is FindingCategory.ATTACK_CHAIN and rule in (None, f.rule_id)]


def site(sub, name="fn"):
    return f"/subscriptions/{sub}/resourceGroups/rg-1/providers/Microsoft.Web/sites/{name}"


def mg_role(snap, sp_id, role, group="mg1", seen=(A,), condition=None):
    azure_role(snap, sp_id, role, MG + group, condition)
    snap.azure_role_assignments[-1]["listed_by"] = list(seen)
    return snap.azure_role_assignments[-1]


def deployer(snap, name="deployer"):
    return add_app(snap, name, secrets=[secret(f"k-{name}")])


def target(snap, name="mi", sub=A):
    y = add_mi(snap, name, site(sub, name))
    grant(snap, y, "RoleManagement.ReadWrite.Directory")
    return y


def of(snap, x, rule="NHI-CHAIN-001"):
    return [f for f in chains(run_scan(snap, now=NOW), rule) if f.entity_id == x]


@pytest.mark.parametrize("role", ["Owner", "Contributor", "User Access Administrator"])
def test_a_role_on_a_management_group_reaches_the_identities_below_it(snap, role):
    x = deployer(snap)
    mg_role(snap, x, role)
    target(snap)
    f, = of(snap, x)
    assert f.evidence["proven"] and f.evidence["hops"] == 1
    step = f.evidence["steps"][1]
    # the format the portal reads: the id of the assignment closes the line
    assert step["proofs"][0]["item"].endswith(f"(assignment {snap.azure_role_assignments[-1]['id']})")
    assert any(A in p["item"] and "management group" in p["item"] for p in step["proofs"][1:])


def test_an_agent_with_the_role_on_a_management_group(snap):
    x = add_app(snap, "Contracts Copilot")
    grant(snap, x, "Mail.Read")
    mg_role(snap, x, "Contributor")
    target(snap)
    assert of(snap, x)


def test_only_the_subscriptions_that_listed_the_role_are_covered(snap):
    x = deployer(snap)
    mg_role(snap, x, "Contributor", seen=(B,))
    target(snap, sub=A)
    assert not of(snap, x)


def test_one_assignment_over_two_subscriptions(snap):
    x = deployer(snap)
    mg_role(snap, x, "Contributor", seen=(A, B))
    target(snap, "mi-b", sub=B)
    f, = of(snap, x)
    assert f.evidence["identities"][-1] == "sp-mi-b"
    assert "2 subscriptions" in f.remediation_cli  # one cut, felt in both


@pytest.mark.parametrize("seen,resource_sub", [(A.upper(), A), (A, A.upper())])
def test_the_case_of_the_subscription_id_does_not_matter(snap, seen, resource_sub):
    x = deployer(snap)
    mg_role(snap, x, "Contributor", seen=(seen,))
    target(snap, sub=resource_sub)
    assert of(snap, x)


def test_taking_away_the_nearer_role_does_not_close_the_chain(snap):
    """What the attack review found: Contributor on the resource group and on the management group above it."""
    x = deployer(snap)
    target(snap)
    azure_role(snap, x, "Contributor", f"/subscriptions/{A}/resourceGroups/rg-1")
    near = snap.azure_role_assignments[-1]
    mg_role(snap, x, "Contributor")
    f, = of(snap, x)
    # the nearer role is told first: its removal stops less, and chains already accepted keep their path
    assert near["id"] in f.remediation_cli and "management group" not in f.remediation_cli
    snap.azure_role_assignments.remove(near)
    f, = of(snap, x)
    assert MG + "mg1" in f.remediation_cli


def test_nested_groups_hold_the_chain_until_both_roles_are_gone(snap):
    x = deployer(snap)
    target(snap)
    parent, child = mg_role(snap, x, "Contributor", "parent"), mg_role(snap, x, "Contributor", "child")
    assert of(snap, x)
    snap.azure_role_assignments.remove(child)
    assert of(snap, x)
    snap.azure_role_assignments.remove(parent)
    assert not of(snap, x)


def test_the_cut_says_how_wide_it_is_and_is_held(snap):
    x = deployer(snap)
    ra = mg_role(snap, x, "Contributor")
    target(snap)
    f, = of(snap, x)
    step = f.evidence["steps"][1]
    assert "every subscription under" in step["consequence"] and "every subscription under" in f.remediation_cli
    assert step["fix"].startswith("#") and f"az role assignment delete --ids {ra['id']}" in step["fix"]
    assert all(line.startswith("#") for line in f.remediation_cli.splitlines())
    assert is_safe_live(f"az role assignment delete --ids {ra['id']}")


def test_a_snapshot_that_does_not_say_where_the_role_was_listed_is_not_read(snap):
    x = deployer(snap)
    mg_role(snap, x, "Contributor")
    del snap.azure_role_assignments[-1]["listed_by"]
    target(snap)
    payload = run_scan(snap, now=NOW)
    assert not [f for f in chains(payload) if f.entity_id == x]  # never invented
    assert all("azure_role_assignments" in f.evidence["not_read"] for f in chains(payload)) and chains(payload)
    warning = next(w for w in payload.metadata.collection_warnings if w.startswith(CHAINS_NOT_SEARCHED))
    assert "azure_role_assignments" in warning


def test_a_role_that_controls_nothing_needs_no_subscription(snap):
    """An old snapshot with Reader on a management group: no chain could pass there, so nothing is missing."""
    x = deployer(snap)
    mg_role(snap, x, "Reader")
    del snap.azure_role_assignments[-1]["listed_by"]
    assert all("azure_role_assignments" not in f.evidence["not_read"] for f in chains(run_scan(snap, now=NOW)))


def test_owner_of_a_management_group_is_still_a_goal_and_no_chain_is_told_twice(snap):
    x, door = add_app(snap, "platform"), deployer(snap, "door")
    mg_role(snap, x, "Owner")
    grant(snap, door, "Application.ReadWrite.OwnedBy")
    snap.applications[-2]["owners"] = [{"@odata.type": "#microsoft.graph.servicePrincipal", "id": door}]
    y = add_mi(snap, "mi", site(A))
    mg_role(snap, y, "Owner")
    found = of(snap, door)
    assert len(found) == 1 and found[0].evidence["goal"] == "azure_takeover" and found[0].evidence["hops"] == 1


def test_the_record_does_not_change_with_the_subscriptions_read(snap):
    """What a scan could read must not look like a change in the tenant: the comparison is on the whole entry."""
    x = deployer(snap)
    ra = mg_role(snap, x, "Contributor", seen=(A, B))
    role = lambda: [e.record.azure_roles.model_dump(mode="json")["items"] for e in run_scan(snap, now=NOW).entities  # noqa: E731
                    if e.entity_id == x]
    both = role()
    ra["listed_by"] = [A]
    assert role() == both and "listed_by" not in json.dumps(both)


@pytest.mark.parametrize("seen", [None, "x", 7, [], [None], [""], ["../.."], [A + "/resourceGroups/rg-1"], [{}]])
def test_a_malformed_list_of_subscriptions_invents_nothing(snap, seen):
    x = deployer(snap)
    mg_role(snap, x, "Contributor")["listed_by"] = seen
    target(snap)
    payload = run_scan(snap, now=NOW)
    assert not [f for f in chains(payload) if f.entity_id == x]
    assert all("azure_role_assignments" in f.evidence["not_read"] for f in chains(payload))


@pytest.mark.parametrize("scope", [MG + "mg1/extra", MG, "/subscriptions/x" + MG + "mg1", MG + "mg1/../.."])
def test_a_scope_that_only_looks_like_a_management_group_is_not_followed(snap, scope):
    x = deployer(snap)
    mg_role(snap, x, "Contributor")["scope"] = scope
    target(snap)
    assert not of(snap, x)


def test_the_collector_keeps_every_subscription_that_lists_the_role(monkeypatch):
    ra = {"id": MG + "mg1/providers/Microsoft.Authorization/roleAssignments/r", "properties": {
        "principalId": "sp-1", "principalType": "ServicePrincipal", "scope": MG + "mg1",
        "roleDefinitionId": "/providers/Microsoft.Authorization/roleDefinitions/owner"}}
    routes = _sub_routes("sub-a", "sub-b", "sub-c")
    for s in ("sub-a", "sub-b"):
        routes[f"/subscriptions/{s}/providers/Microsoft.Authorization/roleAssignments"]["value"].append(ra)
    _backend(monkeypatch, routes=routes)
    got = {a["id"]: a for a in collector.collect().azure_role_assignments}
    assert got[ra["id"]]["listed_by"] == ["sub-a", "sub-b"]
    # a role inside a subscription says where it is by itself
    assert all("listed_by" not in a for i, a in got.items() if i != ra["id"])


@pytest.mark.parametrize("listed", [("sub-a", "sub-b"), ("sub-a",)])  # sub-b refuses its roles, or is not shown at all
def test_a_subscription_that_was_not_read_is_neither_covered_nor_cleared(monkeypatch, listed):
    ra = {"id": MG + "mg1/providers/Microsoft.Authorization/roleAssignments/r", "properties": {
        "principalId": APP_SP, "principalType": "ServicePrincipal", "scope": MG + "mg1", "roleDefinitionId": ".../r1"}}
    routes = _managed_identity("/subscriptions/sub-b/resourceGroups/rg/providers/Microsoft.Web/sites/fn") | _sub_routes(*listed)
    routes["/subscriptions/sub-a/providers/Microsoft.Authorization/roleAssignments"] = {"value": [ra]}
    _backend(monkeypatch, forbidden=("/subscriptions/sub-b/",), routes=routes)
    snap = collector.collect()
    assert [a["listed_by"] for a in snap.azure_role_assignments] == [["sub-a"]]
    payload = run_scan(snap)
    assert not chains(payload)
    warning = next(w for w in payload.metadata.collection_warnings if w.startswith(CHAINS_NOT_SEARCHED))
    assert "azure_role_assignments" in warning


def test_a_condition_on_the_management_group_role_makes_the_chain_possible(snap):
    x = deployer(snap)
    mg_role(snap, x, "User Access Administrator", condition="@Request[...] ForAnyOfAnyValues:GuidEquals {x}")
    target(snap)
    assert not of(snap, x)[0].evidence["proven"]


def cut(f):
    return f.remediation_cli.splitlines()[-1]


def test_an_agent_keeps_the_way_that_needs_no_management_group(snap):
    x = add_app(snap, "Contracts Copilot")
    grant(snap, x, "Mail.Read")
    for name, sub in (("mi-a", B), ("mi-z", A)):
        grant(snap, add_mi(snap, name, site(sub, name)), "RoleManagement.ReadWrite.Directory")
    azure_role(snap, x, "Contributor", f"/subscriptions/{A}/resourceGroups/rg-1")
    mg_role(snap, x, "Contributor", seen=(A, B))
    [f] = of(snap, x)
    assert f.evidence["identities"] == [x, "sp-mi-z"] and MG not in str(f.evidence["steps"][1]["proofs"])


def test_ownership_is_told_before_a_role_on_a_management_group(snap):
    x = deployer(snap)
    grant(snap, x, "Application.ReadWrite.OwnedBy")
    grant(snap, add_app(snap, "owned", owners=[x]), "RoleManagement.ReadWrite.Directory")
    target(snap)
    mg_role(snap, x, "Contributor")
    [f] = of(snap, x)
    assert f.evidence["identities"][-1] == "sp-owned" and "role assignment delete" not in cut(f)


def test_the_way_further_down_counts_too(snap):
    x = deployer(snap)
    m0, m1 = add_mi(snap, "m0", site(A, "m0")), add_mi(snap, "m1", site(A, "m1"))
    end = add_mi(snap, "end", f"/subscriptions/{B}/resourceGroups/rg-2/providers/Microsoft.Web/sites/end")
    grant(snap, end, "RoleManagement.ReadWrite.Directory")
    azure_role(snap, x, "Contributor", f"/subscriptions/{A}/resourceGroups/rg-1")
    azure_role(snap, m1, "Contributor", f"/subscriptions/{B}/resourceGroups/rg-2")
    mg_role(snap, m0, "Contributor", seen=(B,))
    assert of(snap, x)[0].evidence["identities"] == [x, m1, end]


@pytest.mark.parametrize("agent", [False, True])
def test_the_way_further_down_counts_after_an_ownership_too(snap, agent):
    x = add_app(snap, "Contracts Copilot") if agent else deployer(snap)
    grant(snap, x, "Application.ReadWrite.OwnedBy", *(["Mail.Read", "Mail.Send"] if agent else []))
    end = add_mi(snap, "end", site(B, "end"))
    grant(snap, end, "RoleManagement.ReadWrite.Directory")
    wide, near = add_app(snap, "a-wide", owners=[x]), add_app(snap, "b-near", owners=[x])
    mg_role(snap, wide, "Contributor", seen=(B,))
    azure_role(snap, near, "Contributor", f"/subscriptions/{B}")
    assert of(snap, x)[0].evidence["identities"] == [x, near, end]


def test_an_agent_over_its_own_resource_is_not_a_chain(snap):
    alone = "00000000-0000-4000-8000-0000000000c3"  # nothing else of the demo tenant lives here
    x = add_mi(snap, "Contracts Copilot", site(alone, "copilot"))
    grant(snap, x, "Mail.Read", "RoleManagement.ReadWrite.Directory")
    mg_role(snap, x, "Contributor", seen=(alone,))
    assert not of(snap, x)
    target(snap, "other", alone)
    assert of(snap, x)[0].evidence["door"] == "agent_input"  # the same agent does start a chain when there is one


@pytest.mark.parametrize("agent", [False, True])
def test_the_cut_is_the_nearer_role_even_when_the_way_goes_on_through_a_group(snap, agent):
    x = add_app(snap, "Contracts Copilot") if agent else deployer(snap)
    grant(snap, x, *(["Mail.Read"] if agent else []))
    m0, end = add_mi(snap, "m0", site(A, "m0")), add_mi(snap, "end", site(B, "end"))
    grant(snap, end, "RoleManagement.ReadWrite.Directory")
    azure_role(snap, x, "Contributor", f"/subscriptions/{A}/resourceGroups/rg-1")
    mg_role(snap, x, "Contributor", "up")
    mg_role(snap, m0, "Contributor", "down", seen=(B,))
    [f] = of(snap, x)
    assert f.evidence["identities"] == [x, m0, end] and "managementGroups" not in cut(f)


def test_the_first_link_is_the_nearer_one_when_two_ways_need_one_group_each(snap):
    x = deployer(snap)
    near = add_mi(snap, "z-near", site(A, "z"))
    far = add_mi(snap, "a-far", f"/subscriptions/{A}/resourceGroups/rg-9/providers/Microsoft.Web/sites/a")
    end = add_mi(snap, "end", site(B, "end"))
    grant(snap, end, "RoleManagement.ReadWrite.Directory")
    azure_role(snap, x, "Contributor", f"/subscriptions/{A}/resourceGroups/rg-1")
    mg_role(snap, x, "Contributor", "up")
    mg_role(snap, near, "Contributor", "down", seen=(B,))
    azure_role(snap, far, "Contributor", f"/subscriptions/{B}")
    [f] = of(snap, x)
    assert f.evidence["identities"] == [x, near, end] and "managementGroups" not in cut(f)


def test_a_proven_way_through_a_management_group_beats_a_possible_one(snap):
    x = deployer(snap)
    target(snap)
    azure_role(snap, x, "User Access Administrator", f"/subscriptions/{A}", "@x")
    mg_role(snap, x, "Contributor")
    [f] = of(snap, x)
    assert f.evidence["proven"] and "managementGroups" in cut(f)


def test_the_root_scope_says_how_wide_it_is(snap):
    x = deployer(snap)
    target(snap)
    azure_role(snap, x, "Contributor", "/")
    [f] = of(snap, x)
    assert "every subscription of the tenant" in f.remediation_cli
    assert "every subscription of the tenant" not in chains(run_scan(build_demo_snapshot(NOW), now=NOW))[0].remediation_cli


def test_a_group_with_parentheses_keeps_the_chain_and_the_exact_id(snap):
    x = deployer(snap)
    target(snap)
    mg_role(snap, x, "Contributor", "Prod(EU)")
    [f] = of(snap, x)
    assert cut(f).startswith("# No command: an id in this step is missing, or not in a form this report puts")
    assert "managementGroups/Prod(EU)/" in f.evidence["steps"][1]["proofs"][0]["item"]


def test_the_subscriptions_of_a_role_are_worked_out_once(snap, monkeypatch):
    from src.nhi_scanner import chains as engine
    seen = []
    monkeypatch.setattr(engine, "_subscription_scopes", lambda ids, real=engine._subscription_scopes: seen.append(ids) or real(ids))
    for i in range(3):
        mg_role(snap, deployer(snap, f"d{i}"), "Contributor")
        target(snap, f"mi{i}")
    assert len(chains(run_scan(snap, now=NOW), "NHI-CHAIN-001")) >= 3
    assert seen == [(A,)]


def test_a_large_tenant_under_one_management_group_stays_fast(snap):
    subs = [f"00000000-0000-4000-8000-{i:012x}" for i in range(400)]
    for i in range(300):
        mg_role(snap, deployer(snap, f"d{i}"), "Contributor", f"mg{i % 5}", seen=subs)
    for i in range(3000):
        add_mi(snap, f"mi{i}", site(subs[i % 400], f"f{i}"))
    grant(snap, "sp-mi0", "Mail.Read")
    start = time.perf_counter()
    payload = run_scan(snap, now=NOW)
    assert time.perf_counter() - start < 20
    assert len([f for f in chains(payload, "NHI-CHAIN-002") if f.entity_id.startswith("sp-d")]) == 300
