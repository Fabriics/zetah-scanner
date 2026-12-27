"""Attacks on the other roads of a chain: a road that stays open and is not told, one that is told as open and is not, and
a saved scan that carries a live command where the check on commands does not look."""

import json

import pytest

from src.nhi_scanner import cli
from src.nhi_scanner.commands import CONTROL, is_safe_live
from src.nhi_scanner.demo import build_demo_snapshot

from test_chains import NOW, SUB, add_app, add_mi, azure_role, chains, grant, scan, secret

OWNED_BY = "Application.ReadWrite.OwnedBy"
TIER0 = "RoleManagement.ReadWrite.Directory"
AGENT = "Ops AI Agent"


def rg(name):
    return f"{SUB}/resourceGroups/rg-{name}"


def agent_that_comes_back(*, with_secret, owns_admin=True, role_on_worker=False):
    """An agent that reads files and has no permission to send anything out. Steered, it deploys on a function whose
    identity owns the agent's app: that gives a token for the agent, and with it the apps the agent owns."""
    snap = build_demo_snapshot(NOW)
    x = add_app(snap, AGENT, tags=["ai-agent"], secrets=[secret("k1")] if with_secret else [])
    grant(snap, x, "Files.Read.All", OWNED_BY)
    back = add_mi(snap, "back", f"{rg('back')}/providers/Microsoft.Web/sites/fn", user_assigned=False)
    grant(snap, back, OWNED_BY)
    next(a for a in snap.applications if a["id"] == f"app-{AGENT}")["owners"].append(
        {"@odata.type": "#microsoft.graph.servicePrincipal", "id": back})
    azure_role(snap, x, "Contributor", rg("back"))
    grant(snap, add_app(snap, "admin", owners=[x] if owns_admin else []), TIER0)
    if role_on_worker:
        worker = add_mi(snap, "worker", f"{rg('worker')}/providers/Microsoft.Web/sites/fn", user_assigned=False)
        grant(snap, worker, TIER0)
        azure_role(snap, x, "Contributor", rg("worker"))
    return chains(scan(snap), "NHI-CHAIN-001").get(AGENT)


def test_a_steered_agent_that_comes_back_with_a_token_is_a_road_that_stays_open():
    # without the role on the worker the chain is still there: so it must be told next to the first one
    after = agent_that_comes_back(with_secret=False, role_on_worker=False)
    assert after.evidence["identities"] == [f"sp-{AGENT}", "sp-back", f"sp-{AGENT}", "sp-admin"]
    ev = agent_that_comes_back(with_secret=False, role_on_worker=True).evidence
    assert ev["identities"] == [f"sp-{AGENT}", "sp-worker"]
    assert ev["other_roads_count"] == 1 or ev["other_roads_partial"]


def test_a_road_that_uses_the_link_to_remove_is_not_told_as_open():
    # the way back ends on the very ownership the finding says to remove: with it gone, nothing is left
    assert agent_that_comes_back(with_secret=True, owns_admin=False) is None
    f = agent_that_comes_back(with_secret=True)
    assert f.evidence["identities"] == [f"sp-{AGENT}", "sp-admin"]
    assert f.evidence["other_roads_count"] == 0
    assert "leaves them open" not in f.description and "stays open" not in f.remediation_cli


def test_a_saved_scan_cannot_carry_a_live_command_in_another_road(tmp_path):
    snap = build_demo_snapshot(NOW)
    a = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    for name in ("one", "two"):
        grant(snap, add_app(snap, name, owners=[a]), TIER0)
    payload = json.loads(scan(snap).model_dump_json())
    mine = lambda p: next(f for f in p["findings"] if f["rule_id"] == "NHI-CHAIN-001" and f["entity_id"] == a)  # noqa: E731
    live = "az ad app delete --id 11111111-1111-1111-1111-111111111111"
    ev = mine(payload)["evidence"]
    ev["steps"][1]["fix"] = ev["other_roads"][0]["steps"][1]["fix"] = live
    (tmp_path / "in.json").write_text(json.dumps(payload), encoding="utf-8")
    cli.main(["--from-json", str(tmp_path / "in.json"), "--quiet", "--json", str(tmp_path / "out.json")])
    ev = mine(json.loads((tmp_path / "out.json").read_text(encoding="utf-8")))["evidence"]
    assert ev["steps"][1]["fix"].startswith("#")  # checked today
    assert ev["other_roads"][0]["steps"][1]["fix"].startswith("#")


@pytest.mark.parametrize("name", ["x\naz ad app delete --id 1", "x\r\naz logout", "x\u2028az logout", "\u202eevil", "$(az logout)", "'; az logout; '"])
@pytest.mark.parametrize("bad_id", ["--ids", "a;az logout", "a\naz logout", "$(id)", "a b"])
def test_hostile_names_and_ids_in_another_road_never_reach_a_command(name, bad_id):
    snap = build_demo_snapshot(NOW)
    a = add_app(snap, "door", secrets=[secret("k1")])
    grant(snap, a, OWNED_BY)
    grant(snap, add_app(snap, "first", owners=[a]), TIER0)
    grant(snap, add_app(snap, name, owners=[a], key="other"), TIER0)
    for obj in (*snap.applications, *snap.service_principals):
        if obj["id"] in ("app-other", "sp-other"):
            obj["appId"] = bad_id
    f = chains(scan(snap), "NHI-CHAIN-001")["door"]
    assert f.evidence["other_roads_count"] == 1
    assert all(line.startswith("#") and not CONTROL.search(line) for line in f.remediation_cli.split("\n"))
    for road in f.evidence["other_roads"]:
        assert all("fix" not in s or is_safe_live(s["fix"].removeprefix("# ")) for s in road["steps"])
