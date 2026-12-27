"""Who created an identity, who consented to it, and how it signs in. Not read is never "nobody"."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from pypdf import PdfReader

from fake_graph import FakeGraph, install
from src.nhi_scanner import collector
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import (
    MAX_AUDIT_EVENTS,
    ActivitySection,
    AuditAction,
    AuditTrailSection,
    EntityType,
    PrincipalType,
    SectionStatus,
    SignInKind,
    ZetahScanPayload,
)
from src.nhi_scanner.pdf_report import write_pdf_report
from src.nhi_scanner.snapshot import SRC_AUDIT_LOG

from test_collector import APP_SP, _backend

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
LOG = "/v1.0/auditLogs/directoryAudits"


@pytest.fixture
def snap():
    return build_demo_snapshot(NOW)


def sp_id(snap, name):
    return next(s["id"] for s in snap.service_principals if s["displayName"] == name)


def record(snap, name, etype=None):
    return next(e.record for e in run_scan(snap, now=NOW).entities
                if e.display_name == name and (etype is None or e.entity_type is etype))


def event(target, activity="Add service principal", kind="ServicePrincipal", n=0, **over):
    return {"id": f"ev-{activity}-{n:03d}", "activityDisplayName": activity, "activityDateTime": "2026-12-10T08:00:00Z",
            "result": "success", "targetResources": [{"id": target, "type": kind, "modifiedProperties": []}],
            "initiatedBy": {"user": {"id": "u-1", "userPrincipalName": "anna@x.example", "displayName": None,
                                     "ipAddress": "203.0.113.7"}, "app": None}, **over}


# ------------------------------------------------------------------------------------------------- who created, who consented

def test_an_agent_nobody_answers_for_still_says_who_made_it(snap):
    r = record(snap, "Sales Outreach Agent")
    assert not r.sponsors.items
    (made,) = r.audit_trail.items
    assert made.action is AuditAction.CREATED and made.by.object_type is PrincipalType.USER
    assert made.by.user_principal_name == "sales-lead@demo-corp.example" and r.audit_trail.sources == [SRC_AUDIT_LOG]
    assert "not always who answers for it" in r.audit_trail.note


def test_consents_given_as_an_administrator_come_first(snap):
    items = record(snap, "Nimbus AI Assistant").audit_trail.items
    assert [(e.action.value, e.as_admin, e.by.user_principal_name.split("@")[0]) for e in items] == [
        ("created", None, "sales-lead"), ("consented", True, "it-admin"),
        ("consented", False, "pm"), ("consented", False, "cfo"), ("consented", False, "sales-lead")]


def test_an_old_identity_has_no_event_and_the_note_says_why(snap):
    trail = record(snap, "legacy-hr-sync", EntityType.SERVICE_PRINCIPAL).audit_trail
    assert trail.status is SectionStatus.READ and trail.items == [] and "30 days, or 7" in trail.note


def test_a_log_that_was_not_read_is_not_an_empty_one(snap):
    snap.audit_events = None
    trail = record(snap, "Sales Outreach Agent").audit_trail
    assert trail.status is SectionStatus.NOT_READ and trail.items == []


def test_an_event_about_the_app_is_not_on_its_service_principal(snap):
    app = next(a for a in snap.applications if a["displayName"] == "payments-api")
    snap.audit_events = [event(app["id"], "Add application", "Application")]
    assert len(record(snap, "payments-api", EntityType.APP_REGISTRATION).audit_trail.items) == 1
    assert record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail.items == []


@pytest.mark.parametrize("who, kind, name", [
    ({"user": {"id": None, "userPrincipalName": None, "displayName": None}, "app": {"servicePrincipalId": "sp-9", "displayName": "Deployer"}},
     PrincipalType.SERVICE_PRINCIPAL, "Deployer"),
    ({"app": {"servicePrincipalId": None, "displayName": None, "servicePrincipalName": "deployer", "appId": "1-1"}}, PrincipalType.SERVICE_PRINCIPAL, "deployer"),
    ({"app": {"appId": "1-1"}}, PrincipalType.SERVICE_PRINCIPAL, "1-1"),
    ({"user": None, "app": {"displayName": "Managed Service Identity"}}, PrincipalType.SERVICE_PRINCIPAL, "Managed Service Identity"),
    ({"user": {"id": "u", "displayName": "\ud83d"}}, PrincipalType.USER, "\ufffd"),
    ({"user": "x", "app": ["y"]}, None, None), ({"user": {"id": 7}}, None, None), (None, None, None), ({}, None, None)])
def test_who_did_it_when_it_is_an_app_or_nobody(snap, who, kind, name):
    snap.audit_events = [event(sp_id(snap, "payments-api"), initiatedBy=who)]
    (e,) = record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail.items
    assert (e.by and e.by.object_type, e.by and e.by.display_name) == (kind, name)


@pytest.mark.parametrize("bad", [{"id": None}, {"id": " "}, {"id": 3}, {"activityDateTime": None}, {"activityDateTime": "0001-01-01T00:00:00Z"},
                                 {"activityDateTime": "2031-01-01T00:00:00Z"}, {"activityDateTime": {"a": 1}}])
def test_an_event_that_cannot_be_used_is_counted_not_shown(snap, bad):
    target = sp_id(snap, "payments-api")
    snap.audit_events = [event(target, **bad), event(target, n=1)]
    trail = record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail
    assert len(trail.items) == 1 and "1 more event(s) came without" in trail.note


@pytest.mark.parametrize("value, as_admin", [('"True"', True), ("True", True), ('"False"', False), ('"Maybe"', None), (None, None), (1, None), ([], None)])
def test_the_kind_of_a_consent_is_taken_only_when_it_is_said(snap, value, as_admin):
    e = event(sp_id(snap, "payments-api"), "Consent to application")
    e["targetResources"][0]["modifiedProperties"] = [{"displayName": "ConsentContext.IsAdminConsent", "newValue": value}]
    snap.audit_events = [e]
    assert record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail.items[0].as_admin is as_admin


def test_a_long_log_keeps_the_creation_and_the_administrators(snap):
    target = sp_id(snap, "payments-api")
    admin = event(target, "Consent to application", n=500, activityDateTime="2026-12-01T00:00:00Z")
    admin["targetResources"][0]["modifiedProperties"] = [{"displayName": "ConsentContext.IsAdminConsent", "newValue": '"True"'}]
    snap.audit_events = [event(target, "Consent to application", n=i) for i in range(400)] + [event(target), admin]
    first = record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail
    assert len(first.items) == MAX_AUDIT_EVENTS and first.total == 402 and "20 of 402 events are listed" in first.note
    assert first.items[0].action is AuditAction.CREATED and first.items[1].as_admin
    snap.audit_events.reverse()  # the order Graph answers in changes nothing
    assert record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail.items == first.items


def test_people_of_the_log_are_not_in_the_pdf(snap, tmp_path):
    text = "".join(p.extract_text() for p in PdfReader(str(write_pdf_report(run_scan(snap, now=NOW), tmp_path / "r.pdf"))).pages)
    assert "sales-lead" not in text and "pm@demo-corp" not in text


# ------------------------------------------------------------------------------------------------------------- the read

def _collected(monkeypatch, rows, **kwargs):
    asked = []
    _backend(monkeypatch, **kwargs)
    get = collector._Http.get

    def spy(self, url, params=None):
        if url != LOG:
            return get(self, url, params)
        asked.append(params["$filter"])
        if kwargs.get("forbidden"):
            return get(self, url, params)
        return {"value": [r for r in rows if not isinstance(r, dict) or f"'{r.get('activityDisplayName')}'" in params["$filter"]]}

    monkeypatch.setattr(collector._Http, "get", spy)
    return collector.collect(), asked


def test_the_read_keeps_only_what_the_record_uses(monkeypatch):
    noisy = event(APP_SP, additionalDetails=[{"key": "User-Agent", "value": "x"}])
    noisy["targetResources"][0]["modifiedProperties"] = [{"displayName": "AppAddress", "newValue": "secret-ish"}]
    snap, asked = _collected(monkeypatch, [
        noisy, event("someone-else", n=1), event(APP_SP, n=2, result="failure"), event(APP_SP, n=3, result=None),
        event(APP_SP, kind="User", n=4), event(APP_SP, n=5, targetResources="x"), event(APP_SP, n=6, targetResources=[None, "x"])])
    assert asked == [f"activityDisplayName eq '{a}'" for a in ("Add application", "Add service principal", "Consent to application")]
    assert [e["id"] for e in snap.audit_events] == [noisy["id"]]
    kept = json.dumps(snap.audit_events)
    assert "203.0.113.7" not in kept and "secret-ish" not in kept and "User-Agent" not in kept


def test_an_answer_that_ignores_the_filter_is_not_taken_for_a_consent(monkeypatch):
    _backend(monkeypatch)
    get = collector._Http.get
    rows = [event(APP_SP, "Update service principal"), event(APP_SP, "Consent to application")]
    monkeypatch.setattr(collector._Http, "get", lambda self, url, params=None: {"value": rows} if url == LOG else get(self, url, params))
    assert [e["activityDisplayName"] for e in collector.collect().audit_events] == ["Consent to application"]


def test_an_app_that_names_itself_only_by_its_application_id_is_kept(monkeypatch):
    snap, _ = _collected(monkeypatch, [event(APP_SP, initiatedBy={"user": None, "app": {"appId": "1-1"}})])
    (entity,) = [e for e in run_scan(snap).entities if e.entity_id == APP_SP]
    assert entity.record.audit_trail.items[0].by.display_name == "1-1"


def test_the_section_says_when_the_log_was_read(monkeypatch):
    snap, _ = _collected(monkeypatch, [event(APP_SP)])
    (entity,) = [e for e in run_scan(snap).entities if e.entity_id == APP_SP]
    assert entity.record.audit_trail.read_at == snap.read_at[SRC_AUDIT_LOG]


def test_the_keys_of_an_ai_account_have_no_audit_trail_here(snap):
    keys = [e.record for e in run_scan(snap, now=NOW).entities if e.entity_type is EntityType.API_KEY]
    assert keys and all(r.audit_trail.status is SectionStatus.NOT_APPLICABLE for r in keys)


def test_a_consent_for_everyone_points_to_the_administrator_the_log_names(snap):
    target = sp_id(snap, "payments-api")
    snap.delegated_permission_grants.append({"id": "g-x", "clientId": target, "consentType": "AllPrincipals", "principalId": None,
                                             "resourceId": "r", "scope": "User.Read"})
    note = record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).delegated_permissions.note
    assert "the audit trail names them" in note and "was not read" not in note
    assert "granted directly, without a consent" in record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail.note


def test_a_refused_log_is_a_warning_with_the_permission(monkeypatch):
    snap, _ = _collected(monkeypatch, [], forbidden=("/auditLogs/",))
    assert snap.audit_events is None
    assert [w for w in snap.warnings if w.startswith("Who created each identity") and "AuditLog.Read.All" in w]


def test_one_activity_missing_makes_the_whole_section_not_read(monkeypatch):
    _backend(monkeypatch)
    get = collector._Http.get

    def third_fails(self, url, params=None):
        if url == LOG and "Consent" in params["$filter"]:
            raise collector.CollectionError(f"GET {url} kept failing after retries: HTTP 503")
        return {"value": [event(APP_SP)]} if url == LOG and "service principal" in params["$filter"] else get(self, url, params)

    monkeypatch.setattr(collector._Http, "get", third_fails)
    snap = collector.collect()
    assert snap.audit_events is None and any("HTTP 503" in w for w in snap.warnings)


def test_the_whole_read_gives_back_the_demo_tenant(monkeypatch, snap):
    snap.azure_role_assignments = snap.ai_accounts = None
    install(monkeypatch, FakeGraph(snap))
    read = collector.collect()
    key = lambda e: e["id"]  # noqa: E731
    assert sorted((e["id"], e["targetResources"][0]["id"]) for e in read.audit_events) == sorted(
        (e["id"], e["targetResources"][0]["id"]) for e in snap.audit_events)
    assert sorted(read.audit_events, key=key)[0]["initiatedBy"]["user"] == sorted(snap.audit_events, key=key)[0]["initiatedBy"]["user"]
    assert read.signin_kinds.keys() == snap.signin_kinds.keys()
    assert {a: set(k) for a, k in read.signin_kinds.items()} == {a: set(k) for a, k in snap.signin_kinds.items()}


# ---------------------------------------------------------------------------------------------------------- how it signs in

def test_the_kinds_of_sign_in(snap):
    uses = record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).activity.uses
    assert [u.kind for u in uses] == [SignInKind.CLIENT_FOR_USERS, SignInKind.API_APP_ONLY]
    note = lambda name, etype: record(snap, name, etype).activity.note  # noqa: E731
    assert "does not prove" in note("payments-api", EntityType.SERVICE_PRINCIPAL)
    assert "as an app-only one" in note("ci-deploy-pipeline", EntityType.SERVICE_PRINCIPAL)
    assert "does not prove" in note("Helpdesk Assistant", EntityType.AI_AGENT)  # every date may be a partial sign-in
    assert "app-only" not in note("Helpdesk Assistant", EntityType.AI_AGENT)
    app_id = next(s["appId"] for s in snap.service_principals if s["displayName"] == "payments-api")
    snap.signin_kinds[app_id] = {"api_app_only": NOW - timedelta(days=3)}
    assert "as an app-only one" in note("payments-api", EntityType.SERVICE_PRINCIPAL)


def test_no_sign_in_no_kinds_and_not_read_are_three_things(snap):
    app_id = next(s["appId"] for s in snap.service_principals if s["displayName"] == "payments-api")
    activity = lambda: record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).activity  # noqa: E731
    del snap.signin_kinds[app_id]
    assert activity().uses is None and "How it signed in, if it did, is not known" in activity().note
    del snap.signin_activity[app_id]
    assert activity().uses == [] and not activity().note  # not in the report: no date to doubt
    snap.signin_kinds = None
    assert activity().uses is None


@pytest.mark.parametrize("at", [NOW + timedelta(days=30), NOW - timedelta(days=2000), datetime(1999, 1, 1, tzinfo=timezone.utc)])
def test_a_kind_with_a_date_that_cannot_be_right_is_not_known(snap, at):
    app_id = next(s["appId"] for s in snap.service_principals if s["displayName"] == "payments-api")
    snap.signin_kinds[app_id]["client_app_only"] = at
    assert record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).activity.uses is None


def test_the_kinds_are_read_from_the_report():
    at = lambda d: {"lastSignInDateTime": d}  # noqa: E731
    rows = [{"appId": "a", "delegatedClientSignInActivity": at("2026-12-01T00:00:00Z"), "applicationAuthenticationClientSignInActivity": at("0001-01-01T00:00:00Z")},
            {"appId": "a", "delegatedClientSignInActivity": at("2026-12-05T00:00:00Z")},
            {"appId": "b", "delegatedClientSignInActivity": at("2026-12-01T00:00:00Z"), "delegatedResourceSignInActivity": at("?")},
            {"appId": "c", "delegatedClientSignInActivity": "x"}, {"appId": None}, {"appId": "d", "lastSignInActivity": at("2026-12-01T00:00:00Z")}]
    rows.insert(2, {"appId": "a", "delegatedClientSignInActivity": at("2026-12-02T00:00:00Z")})  # the latest comes neither first nor last
    assert collector._sign_in_kinds(rows) == {"a": {"client_for_users": datetime(2026, 12, 5, tzinfo=timezone.utc)}, "d": {}}


def test_a_kind_dated_in_the_future_does_not_replace_a_good_date():
    at = lambda d: {"lastSignInDateTime": d}  # noqa: E731
    row = {"appId": "a", "lastSignInActivity": at("2026-01-01T00:00:00Z"), "delegatedClientSignInActivity": at("2099-01-01T00:00:00Z")}
    good = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert collector._sign_ins([row], [])[0] == {"a": good}
    row["applicationAuthenticationClientSignInActivity"] = at("2026-03-01T00:00:00Z")
    assert collector._sign_ins([row], [])[0] == {"a": datetime(2026, 3, 1, tzinfo=timezone.utc)}


# ---------------------------------------------------------------------------------------------------------- the contract

def test_payloads_written_before_still_load(snap):
    data = json.loads(run_scan(snap, now=NOW).model_dump_json())
    for e in data["entities"]:
        del e["record"]["audit_trail"], e["record"]["activity"]["uses"]
    p = ZetahScanPayload.model_validate(data)
    assert p.entities[0].record.audit_trail is None and p.entities[0].record.activity.uses is None


def test_the_count_of_the_events_covers_the_list(snap):
    trail = record(snap, "Nimbus AI Assistant").audit_trail
    assert trail.total == len(trail.items) == 5
    with pytest.raises(ValueError, match="does not cover the list"):
        AuditTrailSection.model_validate(trail.model_dump() | {"total": 4})


def test_a_section_that_was_not_read_holds_no_event_and_no_kind():
    for cls, data in ((AuditTrailSection, {"items": [{"event_id": "x", "action": "created", "at": "2026-12-01T00:00:00Z"}], "total": 1}),
                      (ActivitySection, {"uses": [{"kind": "client_for_users", "last": "2026-12-01T00:00:00Z"}]})):
        with pytest.raises(ValueError, match="holds data"):
            cls.model_validate({"status": "not_read", **data})
