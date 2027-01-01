"""Live collector wiring against canned Graph/ARM responses (no network)."""

import copy
import io
import logging
import sys
import types
from datetime import datetime, timezone

import pytest
import requests
from pypdf import PdfReader
from rich.console import Console

from src.nhi_scanner import collector
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.pdf_report import write_pdf_report
from src.nhi_scanner.report import render
from src.nhi_scanner.rules import RULES
from src.nhi_scanner.snapshot import CHAINS_NOT_SEARCHED, SIGN_INS_UNUSABLE, partial_reads

TENANT = "11111111-1111-4111-8111-111111111111"
GRAPH_SP = "22222222-0000-4000-8000-000000000001"
APP_SP = "22222222-0000-4000-8000-000000000002"
ROLE_ID = "33333333-0000-4000-8000-000000000001"
AGENT_SPONSORED = "44444444-0000-4000-8000-000000000001"
AGENT_LONELY = "44444444-0000-4000-8000-000000000002"
BLUEPRINT_SP = "44444444-0000-4000-8000-000000000003"

ROUTES = {
    "/v1.0/organization": {"value": [{"id": TENANT, "displayName": "Contoso Test"}]},
    "/v1.0/applications": {
        "value": [{
            "id": "app-obj-1", "appId": "app-1", "displayName": "etl-runner",
            "createdDateTime": "2023-01-01T00:00:00Z", "signInAudience": "AzureADMyOrg", "tags": [],
            "passwordCredentials": [{"keyId": "k1", "displayName": "s", "startDateTime": "2025-01-01T00:00:00.1234567Z",
                                     "endDateTime": "2099-01-01T00:00:00Z"}],
            "keyCredentials": [], "owners": [],
        }],
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/applications?$skiptoken=page2",
    },
    "https://graph.microsoft.com/v1.0/applications?$skiptoken=page2": {"value": []},
    "/v1.0/servicePrincipals": {"value": [
        {"id": GRAPH_SP, "appId": collector.MS_GRAPH_APP_ID, "displayName": "Microsoft Graph",
         "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a", "servicePrincipalType": "Application",
         "accountEnabled": True, "passwordCredentials": [], "keyCredentials": []},
        {"id": APP_SP, "appId": "app-1", "displayName": "etl-runner", "servicePrincipalType": "Application",
         "accountEnabled": True, "appOwnerOrganizationId": TENANT, "owners": [], "passwordCredentials": [], "keyCredentials": [],
         "verifiedPublisher": {"displayName": "Contoso Ltd", "verifiedPublisherId": "1234567", "addedDateTime": None}},
        {"@odata.type": "#microsoft.graph.agentIdentityBlueprintPrincipal", "id": BLUEPRINT_SP, "appId": "bp-1",
         "displayName": "hr-agent-blueprint", "servicePrincipalType": "Application", "appOwnerOrganizationId": TENANT,
         "owners": [{"id": "u1", "userPrincipalName": "owner@contoso.example"}], "accountEnabled": True, "passwordCredentials": [], "keyCredentials": []},
    ]},
    collector.AGENT_IDENTITIES: {"value": [
        {"@odata.type": "#microsoft.graph.agentIdentity", "id": AGENT_SPONSORED, "appId": "ag-1",
         "displayName": "hr-onboarding", "servicePrincipalType": "ServiceIdentity", "accountEnabled": True, "agentIdentityBlueprintId": "bp-1",
         "appOwnerOrganizationId": TENANT, "owners": []},
        {"@odata.type": "#microsoft.graph.agentIdentity", "id": AGENT_LONELY, "appId": "ag-2",
         "displayName": "expense-checker", "servicePrincipalType": "ServiceIdentity", "accountEnabled": True, "agentIdentityBlueprintId": "bp-1",
         "appOwnerOrganizationId": TENANT, "owners": []},
    ]},
    f"/v1.0/servicePrincipals/{AGENT_SPONSORED}/microsoft.graph.agentIdentity/sponsors": {
        "value": [{"id": "u2", "userPrincipalName": "sponsor@contoso.example"}]},
    f"/v1.0/servicePrincipals/{AGENT_LONELY}/microsoft.graph.agentIdentity/sponsors": {"value": []},
    f"/v1.0/servicePrincipals/{GRAPH_SP}": {"appRoles": [{"id": ROLE_ID, "value": "Application.ReadWrite.All"}]},
    f"/v1.0/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo": {"value": [
        {"id": "ara-1", "principalId": APP_SP, "principalType": "ServicePrincipal", "appRoleId": ROLE_ID},
        {"id": "ara-2", "principalId": "some-group", "principalType": "Group", "appRoleId": ROLE_ID},
    ]},
    "/v1.0/applications/app-obj-1/federatedIdentityCredentials": {"value": [
        {"id": "fic-1", "name": "github-prs", "issuer": "https://token.actions.githubusercontent.com",
         "subject": "repo:contoso/etl:pull_request", "audiences": ["api://AzureADTokenExchange"]},
    ]},
    "/v1.0/oauth2PermissionGrants": {"value": [
        {"id": "grant-1", "clientId": AGENT_SPONSORED, "consentType": "Principal", "principalId": "u9",
         "resourceId": GRAPH_SP, "scope": " openid offline_access Mail.Read Mail.Send "},
    ]},
    "/v1.0/roleManagement/directory/roleDefinitions": {"value": [
        {"id": "ga-def", "displayName": "Global Administrator", "templateId": "62e90394-69f5-4237-9190-012177145e10"}]},
    "/v1.0/roleManagement/directory/roleAssignments": {"value": [
        {"id": "dra-u9", "principalId": "u9", "roleDefinitionId": "ga-def", "directoryScopeId": "/"},
        {"id": "dra-u7", "principalId": "u7", "roleDefinitionId": "ga-def", "directoryScopeId": "/"},
    ]},
    "/v1.0/users/u9": {"id": "u9", "userPrincipalName": "admin@contoso.example", "accountEnabled": True},
    "/subscriptions": {"value": []},
}


class FakeCredential:
    def __init__(self, **_kwargs):
        pass

    def get_token(self, *_scopes, **_kwargs):
        return types.SimpleNamespace(token="t", expires_on=10**12)


@pytest.fixture
def fake_backend(monkeypatch):
    return _backend(monkeypatch)


def _backend(monkeypatch, forbidden=(), routes=None, signin_readable=False):
    monkeypatch.setitem(sys.modules, "azure.identity", types.SimpleNamespace(DefaultAzureCredential=FakeCredential))
    all_routes = {**ROUTES, **(routes or {})}

    def get(self, url, params=None):
        signin_denied = url == "/beta/reports/servicePrincipalSignInActivities" and not signin_readable
        if signin_denied or any(f in url for f in forbidden):
            raise collector.CollectionError(f"GET {url} -> 403: Forbidden")
        if url == "/v1.0/users" and url not in all_routes:
            return {"value": [copy.deepcopy(all_routes[r]) for r in all_routes if r.startswith("/v1.0/users/")
                              and f"'{r.rsplit('/', 1)[1]}'" in params["$filter"]]}
        if (url.endswith("/appRoleAssignedTo") or "/auditLogs/" in url or url.endswith("/appCredentialSignInActivities")) and url not in all_routes:
            return {"value": []}
        return copy.deepcopy(all_routes[url])  # like a real response: a fresh object every call

    monkeypatch.setattr(collector._Http, "get", get)


def test_collect_builds_a_scannable_snapshot(fake_backend):
    snap = collector.collect()
    assert snap.tenant_id == TENANT and snap.tenant_name == "Contoso Test"
    assert [a["id"] for a in snap.graph_app_role_assignments] == ["ara-1"]  # groups filtered out
    assert snap.signin_activity is None
    assert any("Sign-in activity unavailable" in w for w in snap.warnings)
    assert snap.azure_role_assignments is None  # Azure listed no subscription: not the same as no roles

    payload = run_scan(snap)
    assert payload.metadata.tenant_id == TENANT
    assert payload.metadata.collection_warnings == [*snap.warnings, CHAINS_NOT_SEARCHED + "azure_role_assignments."]
    assert not any(r.startswith("NHI-DORM") for r in payload.metadata.rules_evaluated)
    assert ("NHI-PERM-001", "etl-runner") in {(f.rule_id, f.entity_name) for f in payload.findings}
    assert all(e.display_name != "Microsoft Graph" for e in payload.entities)


def test_publisher_comes_from_a_field_v1_really_returns(fake_backend):
    selected = collector._SP_SELECT.split(",")
    assert "verifiedPublisher" in selected
    assert "publisherName" not in selected  # beta only: v1.0 omits it from the response, without an error

    publishers = {e.display_name: e.raw_metadata.get("verifiedPublisher") for e in run_scan(collector.collect()).entities}
    assert publishers["etl-runner"] == "Contoso Ltd"
    assert publishers["hr-agent-blueprint"] is None  # an unverified publisher, not an error


def _agents(payload):
    return {e.display_name: e for e in payload.entities if e.entity_type.value == "ai_agent"}


def _orphan_findings(payload):
    return {f.entity_name for f in payload.findings if f.rule_id == "NHI-AGENT-001"}


def test_entra_agent_id_identities_and_sponsors(fake_backend):
    snap = collector.collect()
    payload = run_scan(snap)
    agents = _agents(payload)
    assert {"hr-onboarding", "expense-checker", "hr-agent-blueprint"} <= set(agents)
    assert agents["hr-onboarding"].raw_metadata["agent_classification_signals"][0] == "entra_agent_id"
    assert agents["hr-agent-blueprint"].raw_metadata["agent_classification_signals"][0] == "entra_agent_blueprint"
    assert agents["hr-onboarding"].owners == ["sponsor@contoso.example"]  # a sponsor is an accountable owner
    assert agents["hr-onboarding"].raw_metadata["agent_identity_blueprint_id"] == "bp-1"
    assert _orphan_findings(payload) == {"expense-checker"}  # no owner, no sponsor


def test_unreadable_sponsors_are_unknown_not_orphaned(monkeypatch):
    _backend(monkeypatch, forbidden=("/sponsors",))
    snap = collector.collect()
    assert any("Sponsors of Entra Agent ID identities not readable" in w for w in snap.warnings)
    payload = run_scan(snap)
    assert _orphan_findings(payload) == set()
    assert _agents(payload)["expense-checker"].raw_metadata["sponsors_unknown"] is True


def test_missing_agent_id_permission_is_a_warning(monkeypatch):
    _backend(monkeypatch, forbidden=(collector.AGENT_IDENTITIES,))
    snap = collector.collect()
    assert any("needs AgentIdentity.Read.All" in w for w in snap.warnings)
    assert "hr-onboarding" not in _agents(run_scan(snap))
    # an agent this scan could not list is missing, not removed: a chain through it was not searched
    warning = next(w for w in run_scan(snap).metadata.collection_warnings if w.startswith(CHAINS_NOT_SEARCHED))
    assert "agent_identities" in warning


def test_empty_signin_report_is_unknown_not_never_used(monkeypatch):
    _backend(monkeypatch, routes={"/beta/reports/servicePrincipalSignInActivities": {"value": []}}, signin_readable=True)
    snap = collector.collect()
    assert snap.signin_activity is None
    assert any("Sign-in activity report is empty" in w for w in snap.warnings)
    payload = run_scan(snap)
    assert not any(r.startswith("NHI-DORM") for r in payload.metadata.rules_evaluated)


def test_signin_rows_are_used_when_present(monkeypatch):
    rows = {"value": [{"appId": "app-1", "lastSignInActivity": {"lastSignInDateTime": "2026-10-01T00:00:00Z"}}]}
    _backend(monkeypatch, routes={"/beta/reports/servicePrincipalSignInActivities": rows}, signin_readable=True)
    snap = collector.collect()
    assert set(snap.signin_activity) == {"app-1"}
    assert not any("Sign-in activity" in w for w in snap.warnings)


@pytest.mark.parametrize("activity", [
    {"lastSignInDateTime": "31/12/2026 10:00"}, {"lastSignInDateTime": 1767175200}, {"lastSignInDateTime": None}, {}, None,
    "2026-10-01T00:00:00Z", {"lastSignInDateTime": "0001-01-01T00:00:00+14:00"}, {"lastSignInDateTime": "Z" * 10_000},
])
def test_a_sign_in_date_that_cannot_be_read_is_not_never_used(monkeypatch, activity):
    rows = {"value": [{"appId": "app-1", "lastSignInActivity": activity}]}
    _backend(monkeypatch, routes={"/beta/reports/servicePrincipalSignInActivities": rows}, signin_readable=True)
    snap = collector.collect()
    assert snap.signin_activity == {"app-1": None} and snap.signin_unreadable == {"app-1"}
    payload = run_scan(snap)
    seen = [e for e in payload.entities if e.app_id == "app-1"]
    assert seen and all(e.record.activity.status.value == "not_read" for e in seen)
    assert not [f for f in payload.findings if f.rule_id == "NHI-DORM-002" and f.entity_id in {e.entity_id for e in seen}]
    assert any(w.startswith(SIGN_INS_UNUSABLE) and w.endswith("app-1") for w in payload.metadata.collection_warnings)


def test_two_sign_in_rows_for_one_app_keep_the_later_and_the_doubt():
    row = lambda app, at: {"appId": app, "lastSignInActivity": {"lastSignInDateTime": at}}  # noqa: E731
    new, old = "2026-10-02T00:00:00Z", "2026-01-01T00:00:00Z"
    signin, unreadable, _ = collector._sign_ins([row("a", new), row("a", old), row("b", old), row("b", "?")], [])
    assert signin["a"].month == 10 and signin["b"] is None and unreadable == {"b"}


def test_a_row_without_the_main_date_uses_the_latest_of_the_others():
    at = lambda v: {"lastSignInDateTime": v}  # noqa: E731
    row = {"appId": "a", "lastSignInActivity": None, "delegatedClientSignInActivity": at("2026-03-01T00:00:00Z"),
           "applicationAuthenticationClientSignInActivity": at("2026-09-01T00:00:00Z")}
    signin, unreadable, _ = collector._sign_ins([row], [])
    assert signin["a"].month == 9 and not unreadable
    empty = {**row, "lastSignInActivity": at("0001-01-01T00:00:00Z")}  # .NET's "no date" hides nothing
    assert collector._sign_ins([empty], [])[0] == signin
    assert collector._sign_ins([{"appId": "a", "lastSignInActivity": at("0001-01-01T00:00:00Z")}], [])[1] == {"a"}
    signin, unreadable, _ = collector._sign_ins([{**row, "delegatedResourceSignInActivity": at("?")}], [])
    assert signin["a"] is None and unreadable == {"a"}  # the one that cannot be read may be the latest


@pytest.mark.parametrize("value", ["2021-03-01T00:00:00-8:00", "2021-03-01T00:00:00.1234567-8:00"])
def test_the_offset_of_the_examples_on_microsoft_learn_is_read(value):
    assert collector.parse_graph_datetime(value).isoformat().startswith("2021-03-01T08:00:00")


def test_credential_gets_a_generous_timeout_and_a_quiet_logger(monkeypatch):
    seen = {}

    class Recording(FakeCredential):
        def __init__(self, **kwargs):
            seen.update(kwargs)

    _backend(monkeypatch)
    monkeypatch.setitem(sys.modules, "azure.identity", types.SimpleNamespace(DefaultAzureCredential=Recording))
    collector.collect()
    assert seen["process_timeout"] == 60
    assert logging.getLogger("azure.identity").level == logging.CRITICAL


def test_missing_graph_permission_data_skips_only_its_rules(monkeypatch):
    _backend(monkeypatch, forbidden=("appRoleAssignedTo",))
    snap = collector.collect()
    assert snap.graph_app_role_assignments is None
    assert any("Microsoft Graph application permissions not read" in w for w in snap.warnings)
    evaluated = run_scan(snap).metadata.rules_evaluated
    assert not {"NHI-PERM-001", "NHI-PERM-002", "NHI-AGENT-002", "NHI-AGENT-003"} & set(evaluated)
    assert {"NHI-PERM-003", "NHI-SEC-002"} <= set(evaluated)


def test_delegated_grants_reach_the_record_and_the_consent_rules(fake_backend):
    snap = collector.collect()
    assert [g["id"] for g in snap.delegated_permission_grants] == ["grant-1"]
    assert collector.SRC_DELEGATED_GRANTS in snap.read_at
    payload = run_scan(snap)
    agent = _agents(payload)["hr-onboarding"]
    assert [(d.scope, d.user_count, d.all_users) for d in agent.record.delegated_permissions.items] == [
        ("Mail.Read", 1, False), ("Mail.Send", 1, False), ("offline_access", 1, False), ("openid", 1, False)]
    hits = {(f.rule_id, f.severity.value) for f in payload.findings if f.entity_name == "hr-onboarding"}
    # u9, who consented, is a Global Administrator: both findings go up one level
    assert {("NHI-AGENT-006", "HIGH"), ("NHI-AGENT-008", "HIGH")} <= hits
    assert set(snap.consenting_user_roles) == {"u9"}  # u7 holds a role but consented to nothing
    assert snap.consenting_users["u9"]["userPrincipalName"] == "admin@contoso.example"


def test_unreadable_delegated_grants_skip_only_the_consent_rules(monkeypatch):
    _backend(monkeypatch, forbidden=("/oauth2PermissionGrants",))
    snap = collector.collect()
    assert snap.delegated_permission_grants is None
    assert any("Delegated permission grants not read" in w for w in snap.warnings)
    payload = run_scan(snap)
    assert not {"NHI-AGENT-006", "NHI-AGENT-008"} & set(payload.metadata.rules_evaluated)
    assert "NHI-PERM-001" in payload.metadata.rules_evaluated
    assert _agents(payload)["hr-onboarding"].record.delegated_permissions.status.value == "not_read"


def test_missing_directory_roles_skip_only_the_role_rule(monkeypatch):
    _backend(monkeypatch, forbidden=("/roleManagement/",))
    snap = collector.collect()
    assert snap.directory_role_assignments is None
    assert any("Entra directory roles not read" in w for w in snap.warnings)
    evaluated = run_scan(snap).metadata.rules_evaluated
    assert "NHI-PERM-003" not in evaluated and "NHI-PERM-001" in evaluated


def test_unreadable_organization_falls_back_to_the_given_tenant(monkeypatch):
    _backend(monkeypatch, forbidden=("/v1.0/organization",))
    snap = collector.collect(tenant_id=TENANT)
    assert snap.tenant_id == TENANT and any("Tenant details not read" in w for w in snap.warnings)
    with pytest.raises(collector.CollectionError, match="--tenant-id"):
        collector.collect()


def test_scan_without_app_registrations_stops_with_a_clear_reason(monkeypatch):
    _backend(monkeypatch, forbidden=("/v1.0/applications",))
    with pytest.raises(collector.CollectionError, match="needs Application.Read.All"):
        collector.collect()


def _sub_routes(*sub_ids):
    routes = {"/subscriptions": {"value": [{"subscriptionId": s} for s in sub_ids]}}
    for s in sub_ids:
        base = f"/subscriptions/{s}/providers/Microsoft.Authorization"
        routes[f"{base}/roleDefinitions"] = {"value": [{"name": "r1", "properties": {"roleName": "Owner"}}]}
        routes[f"{base}/roleAssignments"] = {"value": [{"id": f"{base}/roleAssignments/a", "properties": {
            "principalType": "ServicePrincipal", "principalId": APP_SP, "scope": f"/subscriptions/{s}",
            "roleDefinitionId": ".../r1"}}]}
    return routes


def test_one_unreadable_subscription_keeps_the_others(monkeypatch):
    _backend(monkeypatch, forbidden=("/subscriptions/sub-b/",), routes=_sub_routes("sub-a", "sub-b"))
    snap = collector.collect()
    assert [a["scope"] for a in snap.azure_role_assignments] == ["/subscriptions/sub-a"]
    assert any("Azure RBAC not read for subscription sub-b" in w for w in snap.warnings)
    # a chain through sub-b cannot be seen: the scan says so instead of letting "no chain" pass for proven
    assert "azure_role_assignments" in snap.partial_reads
    warning = next(w for w in run_scan(snap).metadata.collection_warnings if w.startswith(CHAINS_NOT_SEARCHED))
    assert "azure_role_assignments" in warning


def test_a_partial_read_of_managed_identity_credentials_is_recorded(monkeypatch):
    path = "/subscriptions/sub-a/providers/Microsoft.ManagedIdentity/userAssignedIdentities"
    _backend(monkeypatch, forbidden=("/subscriptions/sub-b/",), routes=_sub_routes("sub-a", "sub-b") | {path: {"value": []}})
    snap = collector.collect()
    assert snap.mi_federated_credentials == {} and "mi_federated_credentials" in snap.partial_reads


def test_every_subscription_read_leaves_no_partial_read(monkeypatch):
    _backend(monkeypatch, routes=_sub_routes("sub-a", "sub-b"))
    assert "azure_role_assignments" not in collector.collect().partial_reads


def test_no_readable_subscription_means_azure_was_not_scanned(monkeypatch):
    _backend(monkeypatch, forbidden=("/subscriptions/sub-",), routes=_sub_routes("sub-a", "sub-b"))
    snap = collector.collect()
    assert snap.azure_role_assignments is None
    assert any("Azure RBAC not scanned" in w for w in snap.warnings)


def _http_with(session_get, monkeypatch):
    monkeypatch.setattr(collector.time, "sleep", lambda _seconds: None)
    http = collector._Http(FakeCredential(), "scope", "https://graph.test")
    http._session = types.SimpleNamespace(get=session_get)
    return http


def test_network_errors_are_retried(monkeypatch):
    calls = []

    def flaky(url, **_kwargs):
        calls.append(url)
        if len(calls) < 3:
            raise requests.ConnectionError("connection reset")
        return types.SimpleNamespace(status_code=200, json=lambda: {"ok": True})

    assert _http_with(flaky, monkeypatch).get("/v1.0/x") == {"ok": True}
    assert len(calls) == 3


def test_a_lasting_network_failure_is_a_collection_error(monkeypatch):
    def down(_url, **_kwargs):
        raise requests.Timeout("timed out")

    with pytest.raises(collector.CollectionError, match="timed out"):
        _http_with(down, monkeypatch).get("/v1.0/x")


# --------------------------------------------------------------------------- #
# Identity record inputs (contract version 2)
# --------------------------------------------------------------------------- #

def test_the_app_instance_lock_is_read_except_in_the_fallback():
    assert "servicePrincipalLockConfiguration" in collector._APP_SELECT.split(",")
    assert "servicePrincipalLockConfiguration" not in collector._APP_SELECT_BASIC.split(",")


def test_owners_are_read_with_their_account_status_and_profiles_with_description():
    assert "accountEnabled" in collector._OWNER_EXPAND
    assert "accountEnabled" in collector._SPONSOR_SELECT
    for select in (collector._APP_SELECT, collector._SP_SELECT):
        assert {"description", "notes"} <= set(select.split(","))


def test_each_read_records_when_it_finished(monkeypatch):
    from src.nhi_scanner import snapshot as s

    _backend(monkeypatch, routes=_sub_routes("sub-a"))
    snap = collector.collect()
    assert {s.SRC_APPLICATIONS, s.SRC_SERVICE_PRINCIPALS, s.SRC_AGENT_IDENTITIES, s.SRC_SPONSORS,
            s.SRC_GRAPH_PERMISSIONS, s.SRC_DIRECTORY_ROLES, s.SRC_AZURE_RBAC} <= set(snap.read_at)
    assert s.SRC_SIGNIN_ACTIVITY not in snap.read_at  # denied in this fixture
    assert all(t <= snap.collected_at for t in snap.read_at.values())
    assert snap.owner_status_read


def test_graph_refusing_the_fuller_query_falls_back_to_the_0_1_reads(monkeypatch):
    _backend(monkeypatch)
    inner = collector._Http.get

    def picky(self, url, params=None):
        if params and ("accountEnabled" in params.get("$expand", "") or "notes" in params.get("$select", "")):
            raise collector.CollectionError(f"GET {url} -> 400: Bad Request")
        return inner(self, url, params)

    monkeypatch.setattr(collector._Http, "get", picky)
    snap = collector.collect()
    assert not snap.owner_status_read
    assert any("Owner account status, descriptions and notes not read" in w for w in snap.warnings)
    payload = run_scan(snap)  # the scan still completes
    rec = next(e for e in payload.entities if e.display_name == "etl-runner").record
    assert "not read" in rec.owners.note and "not read" in rec.profile.note


def test_other_directory_errors_still_stop_the_scan(monkeypatch):
    _backend(monkeypatch, forbidden=("/v1.0/applications",))
    with pytest.raises(collector.CollectionError, match="Application.Read.All"):
        collector.collect()


def test_throttling_has_its_own_larger_budget(monkeypatch):
    calls = []

    def busy(url, **_kwargs):  # more 429s in a row than the error budget allows
        calls.append(url)
        if len(calls) <= collector.MAX_ERRORS + 4:
            return types.SimpleNamespace(status_code=429, headers={"Retry-After": "1"}, text="")
        return types.SimpleNamespace(status_code=200, json=lambda: {"ok": True})

    assert _http_with(busy, monkeypatch).get("/v1.0/x") == {"ok": True}


def test_endless_throttling_still_ends(monkeypatch):
    calls = []

    def always(url, **_kwargs):
        calls.append(url)
        return types.SimpleNamespace(status_code=429, headers={}, text="")

    http = _http_with(always, monkeypatch)
    slept = []
    monkeypatch.setattr(collector.time, "sleep", slept.append)
    with pytest.raises(collector.CollectionError, match="throttled"):
        http.get("/v1.0/x")
    assert len(calls) <= collector.MAX_THROTTLED
    assert sum(slept) < collector.MAX_THROTTLED_WAIT + collector.MAX_RETRY_AFTER * 1.25  # minutes, never forever


@pytest.mark.parametrize("header, expected", [
    ("3", 3.0), ("0", 0.0), ("1e9", collector.MAX_RETRY_AFTER), ("inf", collector.MAX_RETRY_AFTER),
    ("-5", 7.0), ("nan", 7.0), ("Wed, 21 Oct 2026 07:28:00 GMT", 7.0), ("", 7.0),
])
def test_retry_after_from_the_server_is_bounded(header, expected):
    assert collector._retry_after({"Retry-After": header}, 7) == expected


MI_SP = "55555555-0000-4000-8000-000000000001"


def _managed_identity(resource, explicit=False):
    """The routes of a tenant whose managed identity, on ``resource``, holds Application.ReadWrite.All."""
    sps = copy.deepcopy(ROUTES["/v1.0/servicePrincipals"])
    sps["value"].append({"id": MI_SP, "appId": "mi-1", "displayName": "fn-billing", "servicePrincipalType": "ManagedIdentity",
                         "accountEnabled": True, "appOwnerOrganizationId": TENANT, "owners": [], "passwordCredentials": [], "keyCredentials": [],
                         "alternativeNames": [f"isExplicit={explicit}", resource]})
    return {"/v1.0/servicePrincipals": sps, f"/v1.0/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo": {"value": [
        {"id": "ara-1", "principalId": MI_SP, "principalType": "ServicePrincipal", "appRoleId": ROLE_ID}]}}


def _identity_routes(*subs):
    return {f"/subscriptions/{s}/providers/Microsoft.ManagedIdentity/userAssignedIdentities": {"value": []} for s in subs}


@pytest.mark.parametrize("listed", [("sub-a",), ()])
def test_a_subscription_azure_does_not_list_is_a_partial_read(monkeypatch, listed):
    """Reader on some subscriptions only, or on none: Azure answers 200 and names nothing of what it left out."""
    resource = "/subscriptions/SUB-hidden/resourcegroups/rg/providers/Microsoft.Web/sites/fn-billing"
    _backend(monkeypatch, routes=_managed_identity(resource) | _sub_routes(*listed) | _identity_routes(*listed))
    snap = collector.collect()
    assert snap.partial_reads == {"azure_role_assignments"}  # system-assigned: it has no federated credentials to miss
    assert snap.mi_federated_credentials == {}
    assert any("1 subscription(s) this scan cannot see" in w and "sub-hidden" in w for w in snap.warnings)
    payload = run_scan(snap)
    assert not any(f.rule_id.startswith("NHI-CHAIN") for f in payload.findings)
    assert any(w.startswith(CHAINS_NOT_SEARCHED) for w in payload.metadata.collection_warnings)


def test_a_user_assigned_identity_in_a_hidden_subscription_also_hides_its_federated_credentials(monkeypatch):
    resource = "/subscriptions/sub-hidden/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/x"
    _backend(monkeypatch, routes=_managed_identity(resource, explicit=True))
    assert collector.collect().partial_reads == {"azure_role_assignments", "mi_federated_credentials"}


def test_only_a_visible_subscription_gets_no_chain_warning(monkeypatch, fake_backend):
    def chain_warnings():
        return [w for w in run_scan(collector.collect()).metadata.collection_warnings if w.startswith(CHAINS_NOT_SEARCHED)]

    [warning] = chain_warnings()  # no subscription listed: no Azure or no access, and the scan cannot tell which
    assert "azure_role_assignments" in warning and "mi_federated_credentials" not in warning
    resource = "/subscriptions/SUB-A/resourcegroups/rg/providers/Microsoft.Web/sites/fn-billing"  # case differs
    _backend(monkeypatch, routes=_managed_identity(resource) | _sub_routes("sub-a") | _identity_routes("sub-a"))
    assert chain_warnings() == []


def test_no_subscription_listed_is_never_a_pass(fake_backend, tmp_path):
    """An account without Reader gets 200 and an empty list, like a tenant without Azure."""
    snap = collector.collect()
    assert snap.azure_role_assignments is None and snap.ai_accounts is None
    assert snap.mi_federated_credentials == {}  # Entra shows no user-assigned identity: nothing to read there
    assert not {collector.SRC_AZURE_RBAC, collector.SRC_AI_ACCOUNTS} & set(snap.read_at)
    assert any(w.startswith("Azure RBAC not scanned: Azure listed no subscription of this tenant") and "Reader" in w for w in snap.warnings)
    payload = run_scan(snap)
    assert not {"NHI-RBAC-001", "NHI-RBAC-002", "NHI-SEC-007"} & set(payload.metadata.rules_evaluated)
    # nobody's Azure roles look read: "not_applicable" is what an app without a service principal has
    assert {e.record.azure_roles.status.value for e in payload.entities} <= {"not_read", "not_applicable"}
    assert any(e.record.azure_roles.status == "not_read" for e in payload.entities)
    write_pdf_report(payload, tmp_path / "r.pdf")
    text = " ".join(" ".join(p.extract_text() for p in PdfReader(tmp_path / "r.pdf").pages).split())
    assert "Skipped: Azure RBAC not scanned" in text and "Skipped: Azure AI accounts not read" in text


def test_a_subscription_listed_and_empty_is_a_pass(monkeypatch):
    _backend(monkeypatch, routes=_sub_routes("sub-a") | _identity_routes("sub-a") | {
        "/subscriptions/sub-a/providers/Microsoft.CognitiveServices/accounts": {"value": []},
        "/subscriptions/sub-a/providers/Microsoft.Authorization/roleAssignments": {"value": []}})
    snap = collector.collect()
    assert snap.azure_role_assignments == [] and snap.ai_accounts == [] and not snap.partial_reads
    assert {"NHI-RBAC-001", "NHI-RBAC-002", "NHI-SEC-007"} <= set(run_scan(snap).metadata.rules_evaluated)


def test_no_subscription_with_a_user_assigned_identity_leaves_its_federation_unread(monkeypatch):
    resource = "/subscriptions/sub-hidden/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/x"
    _backend(monkeypatch, routes=_managed_identity(resource, explicit=True))
    snap = collector.collect()
    assert snap.azure_role_assignments is None and snap.mi_federated_credentials is None
    assert any("sub-hidden" in w for w in snap.warnings)


def test_a_hidden_subscription_leaves_the_ai_accounts_partly_read(monkeypatch):
    resource = "/subscriptions/sub-hidden/resourcegroups/rg/providers/Microsoft.Web/sites/fn-billing"
    _backend(monkeypatch, routes=_managed_identity(resource) | _sub_routes("sub-a") | _identity_routes("sub-a") | {
        "/subscriptions/sub-a/providers/Microsoft.CognitiveServices/accounts": {"value": []}})
    assert "ai_accounts" in partial_reads(run_scan(collector.collect()).metadata.collection_warnings)


def test_a_refused_subscription_leaves_the_ai_accounts_partly_read(monkeypatch):
    """Azure can refuse the roles of a subscription and still list the few accounts the scanner can see."""
    _backend(monkeypatch, forbidden=("/subscriptions/sub-b/providers/Microsoft.Authorization",),
             routes=_sub_routes("sub-a", "sub-b") | _identity_routes("sub-a", "sub-b") | {
                 f"/subscriptions/{s}/providers/Microsoft.CognitiveServices/accounts": {"value": []} for s in ("sub-a", "sub-b")})
    snap = collector.collect()
    assert snap.ai_accounts == [] and "ai_accounts" in partial_reads(snap.warnings)


def test_the_record_of_an_identity_in_a_hidden_subscription_does_not_say_none(monkeypatch):
    resource = "/subscriptions/sub-hidden/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/x"
    _backend(monkeypatch, routes=_managed_identity(resource, explicit=True) | _sub_routes("sub-a") | _identity_routes("sub-a"))
    record = next(e for e in run_scan(collector.collect()).entities if e.entity_id == MI_SP).record
    assert record.federated_credentials.status == "not_read"
    assert "may hold more roles" in record.azure_roles.note


def test_subscriptions_of_other_tenants_are_left_out_and_counted(monkeypatch):
    routes = _sub_routes("sub-a") | _identity_routes("sub-a")
    routes["/subscriptions"] = {"value": [{"subscriptionId": "sub-a", "tenantId": TENANT.upper()},
                                          {"subscriptionId": "sub-customer", "tenantId": "another-tenant"}]}
    _backend(monkeypatch, routes=routes)  # reading sub-customer would fail: it has no route
    snap = collector.collect()
    assert [a["scope"] for a in snap.azure_role_assignments] == ["/subscriptions/sub-a"]
    assert "1 Azure subscription(s) of other tenants left out of this scan" in snap.warnings


def test_a_refused_list_of_subscriptions_does_not_name_hidden_ones(monkeypatch):
    """Azure did not answer: that says nothing about which subscriptions the account can see."""
    resource = "/subscriptions/sub-x/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/x"
    _backend(monkeypatch, forbidden=("/subscriptions",), routes=_managed_identity(resource, explicit=True))
    snap = collector.collect()
    assert snap.azure_role_assignments is None and snap.mi_federated_credentials is None and snap.ai_accounts is None
    assert not any("cannot see" in w for w in snap.warnings) and not snap.partial_reads


def test_a_tenant_given_as_a_domain_keeps_its_subscriptions(monkeypatch):
    """When the organization cannot be read the tenant id is what the user typed: it matches no tenantId."""
    routes = _sub_routes("sub-a") | _identity_routes("sub-a")
    routes["/subscriptions"] = {"value": [{"subscriptionId": "sub-a", "tenantId": TENANT}]}
    _backend(monkeypatch, forbidden=("/v1.0/organization",), routes=routes)
    snap = collector.collect(tenant_id="contoso.onmicrosoft.com")
    assert snap.tenant_id == "contoso.onmicrosoft.com" and len(snap.azure_role_assignments) == 1


def test_a_subscription_that_refuses_everything_is_named_once_for_the_ai_accounts(monkeypatch):
    _backend(monkeypatch, forbidden=("/subscriptions/sub-b/",), routes=_sub_routes("sub-a", "sub-b") | _identity_routes("sub-a") | {
        "/subscriptions/sub-a/providers/Microsoft.CognitiveServices/accounts": {"value": []}})
    assert len([w for w in collector.collect().warnings if w.startswith("AI accounts not read for")]) == 1


def _many_owners():
    apps = copy.deepcopy(ROUTES["/v1.0/applications"])
    first = [{"@odata.type": "#microsoft.graph.user", "id": f"u{i}"} for i in range(collector.EXPAND_LIMIT)]
    apps["value"][0]["owners"] = first
    rest = [*first, {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "build-bot"}]
    return {"/v1.0/applications": apps, "/v1.0/applications/app-obj-1/owners": {"value": rest}}


def test_owners_beyond_the_expanded_list_are_read(monkeypatch):
    _backend(monkeypatch, routes=_many_owners())
    snap = collector.collect()
    assert snap.applications[0]["owners"][-1]["id"] == "build-bot" and "owner_lists" not in snap.partial_reads


def test_owners_that_cannot_be_completed_are_a_partial_read(monkeypatch):
    _backend(monkeypatch, routes=_many_owners(), forbidden=("/app-obj-1/owners",))
    snap = collector.collect()
    assert len(snap.applications[0]["owners"]) == collector.EXPAND_LIMIT and "owner_lists" in snap.partial_reads
    assert any("Owners beyond the first 20 not read" in w for w in snap.warnings)


def test_one_refused_owner_list_keeps_the_others(monkeypatch):
    routes = _many_owners()
    routes["/v1.0/servicePrincipals"] = copy.deepcopy(ROUTES["/v1.0/servicePrincipals"])
    routes["/v1.0/servicePrincipals"]["value"][1]["owners"] = [{"id": f"u{i}"} for i in range(collector.EXPAND_LIMIT)]
    _backend(monkeypatch, routes=routes, forbidden=(f"/servicePrincipals/{APP_SP}/owners",))
    snap = collector.collect()
    assert snap.applications[0]["owners"][-1]["id"] == "build-bot"
    assert "owner_lists" in snap.partial_reads and any("not read for 1 identities" in w for w in snap.warnings)


def test_owners_are_read_without_select_when_graph_refuses_it(monkeypatch):
    _backend(monkeypatch, routes=_many_owners())
    plain = collector._Http.get

    def get(self, url, params=None):
        if url.endswith("/owners") and "$select" in (params or {}):
            raise collector.CollectionError(f"GET {url} -> 400: Bad Request")
        return plain(self, url, params)

    monkeypatch.setattr(collector._Http, "get", get)
    snap = collector.collect()
    assert snap.applications[0]["owners"][-1]["id"] == "build-bot" and "owner_lists" not in snap.partial_reads


def test_a_hidden_subscription_is_named_even_when_the_visible_ones_are_refused(monkeypatch):
    resource = "/subscriptions/sub-hidden/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/x"
    _backend(monkeypatch, forbidden=("/subscriptions/sub-a/",), routes=_managed_identity(resource, explicit=True) | _sub_routes("sub-a"))
    snap = collector.collect()
    assert snap.azure_role_assignments is None and "mi_federated_credentials" in snap.partial_reads
    assert any("sub-hidden" in w for w in snap.warnings)


def test_an_agent_identity_without_app_id_does_not_stop_the_scan(monkeypatch):
    agents = copy.deepcopy(ROUTES[collector.AGENT_IDENTITIES])
    for a in agents["value"]:
        del a["appId"]
    _backend(monkeypatch, routes={collector.AGENT_IDENTITIES: agents})
    assert "hr-onboarding" in _agents(run_scan(collector.collect()))


def _console_without_findings(warnings, rules_evaluated=None):
    payload = run_scan(build_demo_snapshot(datetime.now(timezone.utc)))
    md = payload.metadata.model_copy(update={
        "collection_warnings": warnings, "rules_evaluated": rules_evaluated or [r.rule_id for r in RULES]})
    out = io.StringIO()
    render(payload.model_copy(update={"findings": [], "metadata": md}), Console(file=out, width=200))
    return " ".join(out.getvalue().split())


def test_the_console_says_every_check_ran_only_when_it_did():
    assert "No findings. Every check ran." in _console_without_findings([])
    partly = _console_without_findings(["Azure RBAC not read for subscription x. [403]"])
    skipped = _console_without_findings([], ["NHI-SEC-001"])
    assert "No findings in what was read. 0 of" in partly and f"{len(RULES) - 1} of {len(RULES)} checks were skipped" in skipped
    assert "Every check ran" not in partly + skipped
