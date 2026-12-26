"""Who uses an app: who is assigned to it, and who has a consent of their own. Not read is never "nobody"."""

import json
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader

from fake_graph import FakeGraph, install
from src.nhi_scanner import collector
from src.nhi_scanner.demo import build_demo_snapshot, build_scale_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import MAX_LISTED, EntityType, SectionStatus, ZetahScanPayload
from src.nhi_scanner.pdf_report import write_pdf_report
from src.nhi_scanner.record import consenters_by_app
from src.nhi_scanner.snapshot import SRC_ASSIGNMENTS, SRC_CONSENTING_USERS, SRC_SERVICE_PRINCIPALS

from test_collector import AGENT_LONELY, AGENT_SPONSORED, APP_SP, GRAPH_SP, _backend

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def records(payload):
    return {e.entity_id: e.record for e in payload.entities}


def record(payload, name, etype=EntityType.SERVICE_PRINCIPAL):
    return next(e.record for e in payload.entities if e.display_name == name and e.entity_type is etype)


def scan(snap):
    return run_scan(snap, now=NOW)


def rows(n, kind="User", start=0):
    return [{"id": f"a{i}", "principalId": f"p-{kind}-{i:04d}", "principalType": kind, "principalDisplayName": f"{kind} {i:04d}",
             "createdDateTime": "2026-01-02T00:00:00Z", "appRoleId": "0"} for i in range(start, start + n)]


@pytest.fixture(scope="module")
def demo():
    return scan(build_demo_snapshot(NOW))


# --- the record ------------------------------------------------------------------------------------------------------ #

def test_the_record_names_who_is_assigned_groups_first(demo):
    a = record(demo, "payments-api").assignments
    assert a.status is SectionStatus.READ and a.sources == [SRC_ASSIGNMENTS, SRC_SERVICE_PRINCIPALS]
    assert [(i.object_type.value, i.display_name) for i in a.items] == [
        ("group", "Payments Team"), ("user", "Paula Payments"), ("service_principal", "ci-deploy-pipeline")]
    assert (a.total, a.users, a.groups, a.service_principals, a.assignment_required) == (3, 1, 1, 1, True)
    assert "Members of the groups are not listed" in a.note


def test_an_open_app_says_that_the_list_is_not_who_can_use_it(demo):
    a = record(demo, "legacy-hr-sync").assignments
    assert a.items == [] and a.users == 0 and a.assignment_required is False
    assert "any user of the tenant, guests included" in a.note


@pytest.mark.parametrize("required", [True, False, None])
def test_a_disabled_app_never_says_that_someone_can_sign_in(required):
    snap = build_demo_snapshot(NOW)
    sp = next(s for s in snap.service_principals if s["displayName"] == "payments-api")
    sp.update(accountEnabled=False, appRoleAssignmentRequired=required)
    note = record(scan(snap), "payments-api").assignments.note
    assert "nobody can sign in" in note and "any user" not in note and "Only those assigned" not in note


def test_an_agent_identity_is_not_described_as_an_app_people_sign_in_to(demo):
    a = next(e.record.assignments for e in demo.entities if e.display_name == "Sales Outreach Agent")
    assert a.assignment_required is False and "any user of the tenant" not in a.note and "others may" in a.note


def test_objects_nobody_is_assigned_to_say_so(demo):
    for e in demo.entities:
        if e.entity_type in (EntityType.APP_REGISTRATION, EntityType.API_KEY) \
                or e.raw_metadata.get("servicePrincipalType") == "ManagedIdentity":
            assert e.record.assignments.status is SectionStatus.NOT_APPLICABLE and e.record.assignments.note, e.display_name
        else:
            assert e.record.assignments.status is SectionStatus.READ, e.display_name


@pytest.mark.parametrize("missing", ["all", "one"])
def test_assignments_not_read_are_never_nobody(missing):
    snap = build_demo_snapshot(NOW)
    sp = next(s for s in snap.service_principals if s["displayName"] == "payments-api")
    if missing == "all":
        snap.app_assignments = None
    else:
        del snap.app_assignments[sp["id"]]
    a = record(scan(snap), "payments-api").assignments
    assert a.status is SectionStatus.NOT_READ and a.note and a.users is None and a.assignment_required is None


def test_a_flag_that_was_not_read_is_unknown_not_false():
    snap = build_demo_snapshot(NOW)
    for sp in snap.service_principals:
        sp.pop("appRoleAssignmentRequired", None)
    a = record(scan(snap), "payments-api").assignments
    assert a.status is SectionStatus.READ and a.assignment_required is None and "was not read" in a.note


def test_one_principal_with_several_roles_counts_once_and_keeps_the_oldest_date():
    snap = build_demo_snapshot(NOW)
    sp = next(s for s in snap.service_principals if s["displayName"] == "payments-api")
    one = rows(1)[0]
    snap.app_assignments[sp["id"]] = [one, {**one, "createdDateTime": "2025-01-02T00:00:00Z"}, {**one, "createdDateTime": "x"}]
    a = record(scan(snap), "payments-api").assignments
    assert a.users == 1 and [i.assigned_at.year for i in a.items] == [2025]


def test_a_whole_company_is_counted_and_the_list_is_cut():
    snap = build_demo_snapshot(NOW)
    sp = next(s for s in snap.service_principals if s["displayName"] == "payments-api")
    snap.app_assignments[sp["id"]] = rows(3, "Group") + rows(MAX_LISTED + 50)
    a = record(scan(snap), "payments-api").assignments
    assert [i.object_type.value for i in a.items[:4]] == ["group"] * 3 + ["user"]  # one of them can be the whole company
    assert a.total == MAX_LISTED + 53 and len(a.items) == MAX_LISTED and (a.users, a.groups) == (MAX_LISTED + 50, 3)
    assert f"{MAX_LISTED} of {MAX_LISTED + 53} are listed" in a.note


def test_hostile_rows_do_not_stop_the_scan():
    snap = build_demo_snapshot(NOW)
    sp = next(s for s in snap.service_principals if s["displayName"] == "payments-api")
    snap.app_assignments[sp["id"]] = [
        {}, {"principalId": None}, {"principalId": "  "}, {"principalId": 7}, {"principalId": ["x"]},
        {"principalId": "p1", "principalType": None, "principalDisplayName": {"a": 1}, "createdDateTime": 12},
        {"principalId": "p2", "principalType": "Robot", "principalDisplayName": "<b>$(id)</b>\n\u202eaz", "createdDateTime": "0001-01-01"},
    ]
    p = scan(snap)
    a = record(p, "payments-api").assignments
    assert [i.object_id for i in a.items] == ["p1", "p2"] and {i.object_type.value for i in a.items} == {"other"}
    ZetahScanPayload.model_validate_json(p.model_dump_json())


def test_hostile_users_and_consents_do_not_stop_the_scan():
    snap = build_demo_snapshot(NOW)
    client = next(s["id"] for s in snap.service_principals if s["displayName"] == "payments-api")
    api = next(s["id"] for s in snap.service_principals if s["displayName"] == "Microsoft Graph")
    grant = {"clientId": client, "resourceId": api, "consentType": "Principal", "scope": "Mail.Read"}
    snap.delegated_permission_grants += [{**grant, "id": f"h{i}", "principalId": u} for i, u in enumerate(["u1", "u2", " "])]
    snap.consenting_users |= {"u1": {"userPrincipalName": {"a": 1}, "displayName": 7, "accountEnabled": "yes"}, "u2": {}}
    d = record(scan(snap), "payments-api").delegated_permissions
    assert [u.object_id for u in d.user_consents] == ["u1", "u2"] and d.user_consent_count == 2
    assert all((u.user_principal_name, u.display_name, u.account_enabled) == (None, None, None) for u in d.user_consents)


def test_consents_with_other_types_are_left_out_of_the_list():
    ok = {"clientId": "c", "principalId": "u", "scope": "a", "consentType": "Principal"}
    bad = [{**ok, k: v} for k in ("clientId", "principalId", "scope") for v in (None, 7, ["x"], {})] + [{**ok, "scope": " "}, {}]
    assert consenters_by_app([ok, *bad], {}) == {"c": ["u"]}


def test_the_pdf_names_only_the_administrators_the_findings_already_name(demo, tmp_path):
    text = " ".join(p.extract_text() for p in PdfReader(str(write_pdf_report(demo, tmp_path / "r.pdf"))).pages)
    for name in ("cfo@demo", "sales-lead@demo", "pm@demo", "Paula Payments", "Payments Team", "Carla Finance", "All Employees"):
        assert name not in text, name


# --- consents of single users ----------------------------------------------------------------------------------------- #

def test_the_record_names_the_users_with_a_consent_of_their_own(demo):
    d = next(e.record.delegated_permissions for e in demo.entities if e.display_name == "Nimbus AI Assistant")
    names = [u.user_principal_name for u in d.user_consents]
    assert names[0] == "it-admin@demo-corp.example"  # who holds an Entra role comes first
    assert set(names[1:]) == {f"{u}@demo-corp.example" for u in ("cfo", "sales-lead", "pm")} and d.user_consent_count == 4
    assert SRC_CONSENTING_USERS in d.sources
    assert [u.account_enabled for u in d.user_consents if u.user_principal_name.startswith("pm@")] == [False]


def test_a_consent_for_everyone_says_that_its_author_was_not_read(demo):
    d = record(demo, "payments-api").delegated_permissions
    assert d.user_consents == [] and d.user_consent_count == 0 and "Which administrator consented" in d.note
    assert SRC_CONSENTING_USERS not in d.sources


def test_a_user_without_a_name_keeps_the_id_and_the_note_says_it():
    snap = build_demo_snapshot(NOW)
    snap.consenting_users = {}
    p = scan(snap)
    d = next(e.record.delegated_permissions for e in p.entities if e.display_name == "Nimbus AI Assistant")
    assert d.user_consent_count == len(d.user_consents) == 4 and all(u.user_principal_name is None for u in d.user_consents)
    assert "4 of them could not be named" in d.note


def test_payloads_of_0_3_still_load_and_say_nothing_about_who_uses_the_app(demo):
    data = json.loads(demo.model_dump_json())
    for e in data["entities"]:
        del e["record"]["assignments"]
        del e["record"]["delegated_permissions"]["user_consents"], e["record"]["delegated_permissions"]["user_consent_count"]
    old = ZetahScanPayload.model_validate(data)
    assert all(e.record.assignments is None and e.record.delegated_permissions.user_consent_count is None for e in old.entities)


# --- the collector ---------------------------------------------------------------------------------------------------- #

def _expanded(**lists):
    """The rows of a listing of service principals with their assignments expanded."""
    return [{"id": k, "appRoleAssignedTo": v} for k, v in lists.items()]


def _collect(monkeypatch, listing=None, routes=None, forbidden=()):
    """collect() with ``listing`` as the answer to the expanded listing (None: refused). Returns the snapshot and the
    service principals read one by one."""
    _backend(monkeypatch, forbidden=forbidden, routes=routes)
    plain, single = collector._Http.get, []

    def get(self, url, params=None):
        if (params or {}).get("$expand") == "appRoleAssignedTo":
            if listing is None:
                raise collector.CollectionError(f"GET {url} -> 403: Forbidden")
            return {"value": listing}
        if url.endswith("/appRoleAssignedTo"):
            single.append(url.split("/")[3])
        return plain(self, url, params)

    monkeypatch.setattr(collector._Http, "get", get)
    snap = collector.collect(include_azure_rbac=False)
    return snap, [s for s in single if s != GRAPH_SP]


def test_a_full_expanded_list_is_read_again_because_graph_drops_the_rest_in_silence(monkeypatch):
    whole = {f"/v1.0/servicePrincipals/{APP_SP}/appRoleAssignedTo": {"value": rows(37)}}
    listing = _expanded(**{APP_SP: rows(20), AGENT_SPONSORED: rows(19), AGENT_LONELY: []})
    snap, single = _collect(monkeypatch, listing, whole)
    assert len(snap.app_assignments[APP_SP]) == 37 and len(snap.app_assignments[AGENT_SPONSORED]) == 19
    assert snap.app_assignments[AGENT_LONELY] == []
    assert APP_SP in single and AGENT_SPONSORED not in single and AGENT_LONELY not in single
    assert GRAPH_SP not in snap.app_assignments  # Microsoft's own apps are left out


def test_a_refused_second_read_leaves_that_app_not_read_and_keeps_the_others(monkeypatch):
    listing = _expanded(**{APP_SP: rows(20), AGENT_SPONSORED: rows(1), AGENT_LONELY: []})
    snap, _ = _collect(monkeypatch, listing, forbidden=(f"{APP_SP}/appRoleAssignedTo",))
    assert APP_SP not in snap.app_assignments and AGENT_SPONSORED in snap.app_assignments
    assert any(w.startswith("Users, groups and apps assigned not read for 1 app(s)") for w in snap.warnings)
    p = records(run_scan(snap))
    assert p[APP_SP].assignments.status is SectionStatus.NOT_READ  # never the 20 it saw, never nobody


def _count_single_reads(monkeypatch, graph, answer):
    """collect() with ``answer(sp_id, nth read)`` deciding the reads of one app: None lets the fake answer."""
    real, single = graph._route, []
    apis = {sp for sp, roles in graph.app_roles.items()}

    def route(path, query):
        if path.endswith("/appRoleAssignedTo") and path.split("/")[3] not in apis:
            single.append(path.split("/")[3])
            return answer(single[-1], len(single)) or real(path, query)
        return real(path, query)

    graph._route = route
    install(monkeypatch, graph)
    return collector.collect(include_azure_rbac=False), single


def test_when_every_read_is_refused_it_stops_asking_and_says_so(monkeypatch):
    graph = FakeGraph(build_scale_snapshot(1500, now=NOW), expand_assignments=False)
    snap, single = _count_single_reads(monkeypatch, graph, lambda sp, n: (403, {"error": {"code": "Denied"}}))
    exo = [k for k in graph.app_roles if k in (snap.app_assignments or {})]  # answered: it is one of the three APIs
    assert set(snap.app_assignments or {}) <= set(exo)
    # Exchange Online answers once in the middle and may start the count again
    assert len(single) < 2 * collector.GIVE_UP + collector.PARALLEL_READS
    assert any("needs Application.Read.All" in w for w in snap.warnings)
    assert any(w.startswith("Users, groups and apps assigned not read for") for w in snap.warnings)


def test_each_stops_after_a_run_of_failures_and_keeps_every_item_in_its_place():
    asked = []

    def read(i, fails):
        asked.append(i)
        if fails(i):
            raise collector.CollectionError(f"GET x -> {fails(i)}: no")
        return i

    got = collector._each(lambda i: read(i, lambda _: 503), list(range(500)))
    assert len(asked) < collector.GIVE_UP + collector.PARALLEL_READS
    assert len(got) == 500 and all(isinstance(g, collector.CollectionError) for g in got)  # skipped is failed, not empty
    for fails in (lambda i: 404, lambda i: 503 if i % 2 else 0):  # deleted objects, or errors among answers: all are asked
        asked.clear()
        got = collector._each(lambda i, f=fails: read(i, f), list(range(500)))
        assert len(asked) == 500 and all(isinstance(g, collector.CollectionError) if fails(i) else g == i for i, g in enumerate(got))


def test_an_app_deleted_meanwhile_does_not_cost_the_others(monkeypatch):
    tenant = build_scale_snapshot(600, now=NOW)
    graph = FakeGraph(tenant, expand_assignments=False)
    gone = [sp for i, sp in enumerate(tenant.app_assignments) if i % 3 == 0 and sp not in graph.app_roles]
    snap, _ = _count_single_reads(monkeypatch, graph, lambda sp, n: (404, {"error": {}}) if sp in gone else None)
    assert set(tenant.app_assignments) - set(snap.app_assignments) == set(gone)
    assert any("assigned not read for" in w and "needs" not in w for w in snap.warnings)  # no permission would help


def test_a_listing_that_breaks_halfway_keeps_what_it_read(monkeypatch):
    tenant = build_scale_snapshot(1500, now=NOW)
    graph = FakeGraph(tenant)
    real_first, broken = graph._first, []

    def first(rows, path, query):
        page = real_first(rows, path, query)
        if query.get("$expand") == "appRoleAssignedTo":
            broken.append(len(page["value"]))
            page["@odata.nextLink"] = "https://graph.microsoft.com/v1.0/missing"
        return page

    graph._first = first
    snap, single = _count_single_reads(monkeypatch, graph, lambda sp, n: None)
    assert broken == [100] and snap.app_assignments.keys() == tenant.app_assignments.keys()
    assert len(single) < len(tenant.app_assignments) - 50


def test_one_refused_group_of_users_costs_only_its_own_names(monkeypatch):
    tenant = build_scale_snapshot(3000, now=NOW)
    ids = sorted({g["principalId"] for g in tenant.delegated_permission_grants if g["principalId"]})
    tenant.consenting_users = {u: {"userPrincipalName": f"{u}@x.example", "accountEnabled": True} for u in ids}
    graph = FakeGraph(tenant)
    real = graph._route
    graph._route = lambda path, q: (403, {}) if path == "/v1.0/users" and ids[0] in q["$filter"] else real(path, q)
    install(monkeypatch, graph)
    snap = collector.collect(include_azure_rbac=False)
    assert len(ids) > 45 and len(snap.consenting_users) == len(ids) - collector.FILTER_LIMIT
    assert any(w.startswith(f"Names of {collector.FILTER_LIMIT} users") for w in snap.warnings)


def test_a_listing_with_a_shape_nobody_expects_is_read_one_by_one(monkeypatch):
    listing = [{"id": APP_SP, "appRoleAssignedTo": "x"}, {"id": AGENT_SPONSORED, "appRoleAssignedTo": [1]}, {"id": AGENT_LONELY}, {}]
    snap, single = _collect(monkeypatch, listing)
    assert {APP_SP, AGENT_SPONSORED, AGENT_LONELY} <= set(single) and snap.app_assignments[APP_SP] == []


def test_ids_that_are_not_plain_never_reach_the_filter(monkeypatch):
    evil = ["u') or startswith(displayName,'a", "../me", "u1,u2", ""]
    grants = [{"id": f"g{i}", "clientId": AGENT_SPONSORED, "consentType": "Principal", "principalId": u, "resourceId": GRAPH_SP,
               "scope": "Mail.Read"} for i, u in enumerate([*evil, "u9"])]
    _backend(monkeypatch, routes={"/v1.0/oauth2PermissionGrants": {"value": grants}})
    plain, filters = collector._Http.get, []

    def get(self, url, params=None):
        if url == "/v1.0/users":
            filters.append(params["$filter"])
        return plain(self, url, params)

    monkeypatch.setattr(collector._Http, "get", get)
    snap = collector.collect(include_azure_rbac=False)
    assert filters == ["id in ('u9')"] and set(snap.consenting_users) == {"u9"}
    d = records(run_scan(snap))[AGENT_SPONSORED].delegated_permissions
    assert d.user_consent_count == 4 and "3 of them could not be named" in d.note


def test_a_user_nobody_asked_for_is_not_taken(monkeypatch):
    _backend(monkeypatch, routes={"/v1.0/users": {"value": [
        {"id": "u9", "userPrincipalName": "admin@contoso.example"}, {"id": "other", "userPrincipalName": "x"}, {}, {"id": ["u9"]}]}})
    assert set(collector.collect(include_azure_rbac=False).consenting_users) == {"u9"}


def test_unreadable_users_are_a_warning_not_a_failure(monkeypatch):
    _backend(monkeypatch, forbidden=("/v1.0/users",))
    snap = collector.collect(include_azure_rbac=False)
    assert snap.consenting_users == {} and any(w.startswith("Names of 1 users who consented") for w in snap.warnings)


@pytest.mark.parametrize("expand", [True, False])
def test_a_large_tenant_is_read_back_whole_with_few_requests(monkeypatch, expand):
    tenant = build_scale_snapshot(1500, now=NOW)
    graph = FakeGraph(tenant, expand_assignments=expand)
    install(monkeypatch, graph)
    snap = collector.collect(include_azure_rbac=False)
    assert not [w for w in snap.warnings if "not read" in w]
    # Exchange Online is here because someone added a secret to it: its list is that of its application permissions
    exo = next(sp["id"] for sp in tenant.service_principals if sp["displayName"] == "Office 365 Exchange Online")
    assert snap.app_assignments.pop(exo) and {**snap.app_assignments, exo: 0} == {**tenant.app_assignments, exo: 0}
    assert snap.consenting_users.keys() == tenant.consenting_users.keys()
    single = graph.stats.by_kind["assignments, one app"]
    agents = {sp["id"] for sp in tenant.service_principals if sp.get("@odata.type", "").endswith("agentIdentity")}  # not in the listing
    full = sum(len(r) >= collector.EXPAND_LIMIT for sid, r in tenant.app_assignments.items() if sid not in agents)
    apis = 3  # Microsoft Graph, Exchange Online and SharePoint Online, for the application permissions
    assert full > 3 and single == (len(agents) + full + apis if expand else len(tenant.app_assignments) + apis)


def test_the_reason_says_how_many_reads_were_not_asked():
    def refuse(_):
        raise collector.CollectionError("GET x -> 403: no")

    got = collector._each(refuse, list(range(300)))
    skipped = sum(isinstance(e, collector._NotAsked) for e in got)
    assert skipped > 250 and f"(needs P). {skipped} read(s) not asked after 16 failures in a row. [GET x -> 403: no]" in collector._why(got, "P")


def test_assignments_that_name_nobody_have_no_count():
    snap = build_demo_snapshot(NOW)
    sp = next(s for s in snap.service_principals if s["displayName"] == "payments-api")
    snap.app_assignments[sp["id"]] = [{"principalType": "User"}]
    p = scan(snap)
    a = next(e.record.assignments for e in p.entities if e.entity_id == sp["id"])
    assert (a.total, a.users, a.items) == (None, None, []) and "without the id" in a.note
    assert json.loads(p.model_dump_json())
