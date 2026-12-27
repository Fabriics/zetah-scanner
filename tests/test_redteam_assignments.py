"""Attacks on "who uses an app" and on the GitHub issuer check that the scanner withstands. The ones that
once worked are in test_redteam_assignments_closed.py."""

import copy
import io
import json
import time
from datetime import datetime, timezone

import pytest
import requests
from pypdf import PdfReader
from rich.console import Console

from fake_graph import FakeGraph, install
from src.nhi_scanner import collector
from src.nhi_scanner.demo import build_demo_snapshot, build_scale_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import MAX_LISTED, AssignmentsSection, DelegatedPermissionsSection, SectionStatus, ZetahScanPayload
from src.nhi_scanner.pdf_report import write_pdf_report
from src.nhi_scanner.report import render
from src.nhi_scanner.rules import imitates_github, imitation_text, is_github_issuer

from test_assignments import _collect, _expanded, rows
from test_collector import AGENT_LONELY, AGENT_SPONSORED, APP_SP

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
GH = "https://token.actions.githubusercontent.com"
EVIL_NAME = "Zed <b>\x1b]8;;https://evil.example\x1b\\ [link=https://evil.example]x[/link] $(id)\nrm -rf ~ \u202e"


def _sp(snap, name="payments-api"):
    return next(s for s in snap.service_principals if s["displayName"] == name)


def _record(payload, sp_id):
    return next(e.record for e in payload.entities if e.entity_id == sp_id)


# --- issuers ---------------------------------------------------------------------------------------------------------- #

@pytest.mark.parametrize("tail", [
    ".evil.example", ".evil.example.", ".evil.example:443", "@evil.example", ":x@evil.example:8443/", "@a@evil.example", "-evil.example",
    "\t.evil.example", "\u200b.evil.example", "\u3002evil.example", "\uff0eevil.example", "%2eevil.example", "%00.evil.example",
    "\\.evil.example", ";.evil.example", "\r\n.evil.example", "@[::1]", "@127.0.0.1", ".ghe.com", ".evil.example/token.actions.githubusercontent.com",
    ".evil.example?@token.actions.githubusercontent.com", ".evil.example#@token.actions.githubusercontent.com",
    ".evil.example/@token.actions.githubusercontent.com",
])
def test_another_host_is_an_imitation_however_it_is_written(tail):
    assert imitates_github(GH + tail) and not is_github_issuer(GH + tail)


@pytest.mark.parametrize("issuer", [
    "https://evil.example/token.actions.githubusercontent.com", "https://token.actions.evil.example", "https://x.ghe.com",
    "https://token.actions.a.ghe.com.evil.example", "https://token.actions.a.evil.example/.ghe.com", "https://token.actions..ghe.com",
    "https://token.actions.a/.ghe.com", "https://token.actions.a\\.ghe.com", "https://token.actions.a\n.ghe.com", f"{GH}\n.evil.example",
    "https://token.actions.a@evil.example/.ghe.com", GH.replace("k", "\u212a"), GH.replace("a", "\u0430"),
])
def test_nothing_but_githubs_host_is_github(issuer):
    assert not is_github_issuer(issuer)


def test_a_huge_issuer_costs_no_time():
    start = time.perf_counter()
    for body in ("a" * 500_000, "a-" * 250_000, "@" * 500_000, "." * 500_000, ":" * 500_000):
        for issuer in (GH + body, f"https://token.actions.{body}.ghe.com", f"https://token.actions.{body}"):
            is_github_issuer(issuer), imitates_github(issuer)
            assert len(imitation_text(issuer)) < 300
    assert time.perf_counter() - start < 5


# --- paging and the token --------------------------------------------------------------------------------------------- #

@pytest.mark.parametrize("link", ["https://evil.example/v1.0/x", "https://graph.microsoft.com@evil.example/x", "//evil.example/x",
                                  "http://graph.microsoft.com/v1.0/x", "https://graph.microsoft.com:8443/x", ["https://evil.example"], 7])
@pytest.mark.parametrize("where", ["listing", "one app", "users"])
def test_a_hostile_next_link_gets_no_token_and_reads_as_not_read(monkeypatch, where, link):
    tenant = build_scale_snapshot(300, now=NOW)
    graph = FakeGraph(tenant, expand_assignments=where != "one app")
    victim = next(s for s, r in tenant.app_assignments.items() if r and s not in graph.app_roles)
    real, sent = graph._route, []

    def route(path, query):
        status, body = real(path, query)
        if (where == "listing" and query.get("$expand") == "appRoleAssignedTo" or where == "users" and path == "/v1.0/users"
                or where == "one app" and path.endswith(f"{victim}/appRoleAssignedTo")):
            body = {**body, "@odata.nextLink": link}
        return status, body

    def get(self, url, params=None, **kw):
        sent.append(url)
        return graph.get(url, params, **kw)

    graph._route = route
    install(monkeypatch, graph)
    monkeypatch.setattr(requests.Session, "get", get)
    snap = collector.collect(include_azure_rbac=False)
    assert sent and all(u.startswith("https://graph.microsoft.com/") for u in sent)
    if where == "one app":
        assert victim not in snap.app_assignments
        assert _record(run_scan(snap, now=NOW), victim).assignments.status is SectionStatus.NOT_READ
    elif where == "listing":  # the rest is read one by one
        assert snap.app_assignments.keys() == tenant.app_assignments.keys()
    else:
        assert snap.consenting_users == {} and any(w.startswith("Names of ") for w in snap.warnings)


def test_a_listing_that_goes_round_in_circles_ends(monkeypatch):
    tenant = build_scale_snapshot(300, now=NOW)
    graph = FakeGraph(tenant)
    real = graph._route

    def route(path, query):
        if query.get("$expand") == "appRoleAssignedTo" or query.get("again"):
            status, body = real(path, {"$select": "id", "$expand": "appRoleAssignedTo"})
            return status, {**body, "@odata.nextLink": f"{collector.GRAPH}{path}?again=1"}
        return real(path, query)

    graph._route = route
    install(monkeypatch, graph)
    snap = collector.collect(include_azure_rbac=False)
    assert snap.app_assignments.keys() == tenant.app_assignments.keys() and graph.stats.requests < 1000


def test_the_new_reads_are_get_only(monkeypatch):
    graph = FakeGraph(build_scale_snapshot(300, now=NOW), expand_assignments=False)
    install(monkeypatch, graph)
    for verb in ("post", "put", "patch", "delete", "request"):  # Session.get is the fake: nothing else may be used
        monkeypatch.setattr(requests.Session, verb, lambda *a, _v=verb, **k: pytest.fail(f"{_v} was called"))
    assert collector.collect(include_azure_rbac=False).app_assignments


# --- not read is not "nobody" ----------------------------------------------------------------------------------------- #

@pytest.mark.parametrize("answer", [{}, {"value": None}, {"value": "x"}, {"value": [1]}, {"value": {}}, {"error": {"code": "x"}}])
def test_an_answer_without_a_list_is_not_nobody(monkeypatch, answer):
    listing = _expanded(**{APP_SP: rows(20), AGENT_SPONSORED: [], AGENT_LONELY: []})
    snap, _ = _collect(monkeypatch, listing, {f"/v1.0/servicePrincipals/{APP_SP}/appRoleAssignedTo": answer})
    a = _record(run_scan(snap), APP_SP).assignments
    assert a.status is SectionStatus.NOT_READ and a.total is None
    assert any("assigned not read for 1 app(s)" in w for w in snap.warnings)


def test_a_second_page_that_fails_does_not_leave_half_a_list(monkeypatch):
    path = f"/v1.0/servicePrincipals/{APP_SP}/appRoleAssignedTo"
    listing = _expanded(**{APP_SP: rows(20), AGENT_SPONSORED: [], AGENT_LONELY: []})
    snap, _ = _collect(monkeypatch, listing, {path: {"value": rows(30), "@odata.nextLink": f"{collector.GRAPH}{path}?p=2"}}, forbidden=("?p=2",))
    assert _record(run_scan(snap), APP_SP).assignments.status is SectionStatus.NOT_READ


def test_an_app_the_listing_never_named_is_asked_for(monkeypatch):
    snap, single = _collect(monkeypatch, _expanded(**{AGENT_SPONSORED: []}))
    assert {APP_SP, AGENT_LONELY} <= set(single)


def test_what_is_skipped_on_purpose_has_no_record_that_says_it_could_not_be_read(monkeypatch):
    """Microsoft's own apps are not read, and they are not identities of the report either."""
    tenant = build_scale_snapshot(300, now=NOW)
    install(monkeypatch, FakeGraph(tenant))
    p = run_scan(collector.collect(include_azure_rbac=False), now=NOW)
    assert not [e.display_name for e in p.entities if e.record.assignments.status is SectionStatus.NOT_READ]


@pytest.mark.parametrize("section, field", [(AssignmentsSection, {"total": 0}), (AssignmentsSection, {"assignment_required": False}),
                                            (DelegatedPermissionsSection, {"user_consent_count": 0})])
def test_a_section_that_was_not_read_cannot_carry_a_count(section, field):
    with pytest.raises(ValueError, match="holds data"):
        section(status="not_read", **field)


# --- hiding behind a hundred names ------------------------------------------------------------------------------------ #

@pytest.mark.parametrize("kind, count", [("User", "users"), ("ServicePrincipal", "service_principals")])
def test_a_hundred_groups_push_nobody_of_another_type_out_of_the_list_and_the_cut_is_said(kind, count):
    """Whoever can assign groups chooses their names, and a hundred of them would fill the list."""
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap)
    decoys = [{**r, "principalDisplayName": f"  AAA {r['principalId']}"} for r in rows(MAX_LISTED, "Group")]
    snap.app_assignments[sp["id"]] = [{"principalId": "attacker", "principalType": kind, "principalDisplayName": "Zed"}, *decoys]
    a = _record(run_scan(snap, now=NOW), sp["id"]).assignments
    assert "attacker" in {i.object_id for i in a.items} and len(a.items) == MAX_LISTED
    assert getattr(a, count) == 1 and a.total == MAX_LISTED + 1 and f"{MAX_LISTED} of {MAX_LISTED + 1} are listed" in a.note


def test_a_whole_company_on_one_app_is_counted_quickly():
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap)
    snap.app_assignments[sp["id"]] = rows(100_000)
    start = time.perf_counter()
    p = run_scan(snap, now=NOW)
    a = _record(p, sp["id"]).assignments
    assert a.users == 100_000 and len(a.items) == MAX_LISTED and len(a.model_dump_json()) < 30_000
    assert time.perf_counter() - start < 20


# --- names ------------------------------------------------------------------------------------------------------------ #

def _with_people(name):
    snap = build_demo_snapshot(NOW)
    for sid in snap.app_assignments:
        snap.app_assignments[sid] = [{"principalId": f"p{i}", "principalType": t, "principalDisplayName": f"{name} assigned", "createdDateTime": "x"}
                                     for i, t in enumerate(("User", "Group", "ServicePrincipal", EVIL_NAME))]
    for uid, u in snap.consenting_users.items():
        if uid not in snap.consenting_user_roles:
            u.update(userPrincipalName=f"{name} consenting", displayName=f"{name} consenting")
    return snap


def test_names_of_people_stay_in_the_json(tmp_path):
    p = run_scan(_with_people("Marker"), now=NOW)
    console = Console(file=io.StringIO(), width=250)
    render(p, console, "x")
    pdf = " ".join(x.extract_text() for x in PdfReader(str(write_pdf_report(p, tmp_path / "r.pdf"))).pages)
    findings = json.dumps([f.model_dump(mode="json") for f in p.findings]) + str(p.metadata.collection_warnings)
    assert "Marker assigned" in p.model_dump_json() and "Marker consenting" in p.model_dump_json()
    for text in (console.file.getvalue(), pdf, findings):
        assert "Marker" not in text


def test_a_hostile_name_changes_nothing_but_its_own_field(tmp_path):
    plain, evil = (run_scan(_with_people(n), now=NOW) for n in ("Marker", EVIL_NAME))
    assert [f.model_dump(exclude={"finding_id"}) for f in plain.findings] == [f.model_dump(exclude={"finding_id"}) for f in evil.findings]
    text = evil.model_dump_json()
    assert "\x1b" not in text and "\n" not in text  # escaped, so that printing the file is harmless
    assert ZetahScanPayload.model_validate_json(text) == evil


def test_the_warnings_name_no_user(monkeypatch):
    tenant = build_scale_snapshot(3000, now=NOW)
    ids = sorted({g["principalId"] for g in tenant.delegated_permission_grants if g["principalId"]})
    tenant.consenting_users = {u: {"userPrincipalName": f"marker-{u}@x.example"} for u in ids}
    graph = FakeGraph(tenant)
    real, n = graph._route, []

    def route(path, query):
        if path == "/v1.0/users":
            n.append(1)
            if len(n) % 2:
                return 403, {"error": {"code": "Denied"}}
        return real(path, query)

    graph._route = route
    install(monkeypatch, graph)
    snap = collector.collect(include_azure_rbac=False)
    said = [w for w in snap.warnings if w.startswith("Names of ")]
    assert said and not any("marker" in w or u in w for w in snap.warnings for u in ids)


# --- payloads --------------------------------------------------------------------------------------------------------- #

@pytest.mark.parametrize("change", [
    {"total": -1}, {"users": "many"}, {"items": [{"object_id": " ", "object_type": "user"}]}, {"items": [{"object_id": "a", "object_type": "robot"}]},
    {"items": [{"object_id": "a", "object_type": "user", "assigned_at": "0001-01-01T00:00:00+14:00"}]}, {"unknown": 1},
    {"items": [{"object_id": f"p{i}", "object_type": "user"} for i in range(MAX_LISTED + 1)]},
])
def test_a_forged_section_is_refused(change):
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    victim = next(e["record"]["assignments"] for e in data["entities"] if e["record"]["assignments"]["items"])
    victim.update(copy.deepcopy(change))
    with pytest.raises(ValueError):
        ZetahScanPayload.model_validate(data)


def test_a_payload_without_the_new_section_still_gives_a_report(tmp_path):
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    for e in data["entities"]:
        del e["record"]["assignments"], e["record"]["delegated_permissions"]["user_consents"]
        del e["record"]["delegated_permissions"]["user_consent_count"]
    old = ZetahScanPayload.model_validate(data)
    render(old, Console(file=io.StringIO()), "x")
    assert write_pdf_report(old, tmp_path / "r.pdf").exists()
