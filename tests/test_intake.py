"""One malformed row must not cost the scan, and must not go unsaid (intake.py)."""

import copy
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader
from test_collector import (
    AGENT_SPONSORED,
    APP_SP,
    GRAPH_SP,
    ROUTES,
    _backend,
    _identity_routes,
    _sub_routes,
)

from src.nhi_scanner import collector, intake, signins
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import SectionStatus
from src.nhi_scanner.pdf_report import _Report, write_pdf_report
from src.nhi_scanner.rules import RULES
from src.nhi_scanner.snapshot import CHAINS_NOT_SEARCHED, UNUSABLE, partial_reads

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
MISSING = object()
BAD = {"missing": MISSING, "null": None, "number": 7, "list": [1], "object": {"a": 1}, "empty": "", "true": True}
# what the snapshot takes from Microsoft row by row; the rest is built by the collector, a value at a time
FIELDS = ("applications", "service_principals", "delegated_permission_grants", "graph_app_role_assignments",
          "directory_role_assignments", "azure_role_assignments", "ai_accounts", "app_federated_credentials",
          "mi_federated_credentials", "resource_app_role_assignments", "consenting_user_roles")


def places(value, path=()):
    """One path for each kind of place in a structure: the first example is enough."""
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, inner in items:
        yield path + (key,)
        yield from places(inner, path + (key,))


def kinds(value, keyed=False):
    seen = {}
    for path in places(value):
        name = tuple("*" if isinstance(k, int) or keyed and i == 0 else k for i, k in enumerate(path))
        if not (keyed and len(path) == 1):
            seen.setdefault(name, path)
    return seen


def damage(value, path, bad):
    out = copy.deepcopy(value)
    at = out
    for key in path[:-1]:
        at = at[key]
    if bad is MISSING:
        del at[path[-1]]
    else:
        at[path[-1]] = copy.deepcopy(bad)
    return out


def said(payload):
    return [w for w in payload.metadata.collection_warnings if w.startswith(UNUSABLE)]


@pytest.mark.parametrize("bad", BAD)
@pytest.mark.parametrize("table", FIELDS)
def test_no_damaged_value_stops_the_engine(table, bad):
    demo = build_demo_snapshot(NOW)
    whole = getattr(demo, table)
    assert whole
    for path in kinds(whole, keyed=isinstance(whole, dict)).values():
        setattr(demo, table, damage(whole, path, BAD[bad]))
        run_scan(demo, now=NOW)


AZURE = _sub_routes("sub-a") | _identity_routes("sub-a") | {
    "/subscriptions/sub-a/providers/Microsoft.CognitiveServices/accounts": {"value": [
        {"id": "/subscriptions/sub-a/resourceGroups/r/providers/Microsoft.CognitiveServices/accounts/a", "name": "a", "kind": "OpenAI",
         "location": "italynorth", "sku": {"name": "S0"},
         "properties": {"endpoint": "https://a.example", "disableLocalAuth": False, "publicNetworkAccess": "Enabled",
                        "networkAcls": {"defaultAction": "Allow"}}}]}}
MI = "/subscriptions/sub-a/resourceGroups/r/providers/Microsoft.ManagedIdentity/userAssignedIdentities/m"
AZURE["/subscriptions/sub-a/providers/Microsoft.ManagedIdentity/userAssignedIdentities"] = {"value": [
    {"id": MI, "properties": {"principalId": APP_SP}}]}
AZURE[f"{MI}/federatedIdentityCredentials"] = {"value": [
    {"id": "f", "name": "f", "properties": {"issuer": "https://i.example", "subject": "s", "audiences": ["a"]}}]}

SOME = "2026-10-20T08:00:00Z"
REPORTS = {
    "/beta/reports/servicePrincipalSignInActivities": {"value": [
        {"appId": "app-1", "lastSignInActivity": {"lastSignInDateTime": SOME},
         "applicationAuthenticationClientSignInActivity": {"lastSignInDateTime": SOME}}]},
    "/v1.0/auditLogs/directoryAudits": {"value": [
        {"id": "e", "activityDisplayName": "Add service principal", "activityDateTime": SOME, "result": "success",
         "targetResources": [{"id": APP_SP, "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "x", "newValue": "y"}]}],
         "initiatedBy": {"user": {"id": "u", "userPrincipalName": "a@b.example", "displayName": "A"}, "app": None}}]},
    signins.CREDENTIAL_REPORT: {"value": [
        {"id": "r", "appId": "app-1", "servicePrincipalObjectId": APP_SP, "keyId": "k1", "keyType": "clientSecret", "credentialOrigin": "application",
         "signInActivity": {"lastSignInDateTime": SOME}}]},
    f"/v1.0/servicePrincipals/{APP_SP}/appRoleAssignedTo": {"value": [
        {"principalId": "u", "principalType": "User", "principalDisplayName": "A", "createdDateTime": SOME}]}}


@pytest.mark.parametrize("bad", BAD)
def test_no_damaged_answer_stops_the_collection(monkeypatch, bad):
    routes = {**ROUTES, **AZURE, **REPORTS}
    _backend(monkeypatch, routes=routes, signin_readable=True)
    assert not said(run_scan(collector.collect()))
    for url, answer in routes.items():
        for path in kinds(answer).values():
            if path[0] != "value" or len(path) < 3:  # a page that is not a list of objects is a failed read, told as such
                continue
            _backend(monkeypatch, routes={**routes, url: damage(answer, path, BAD[bad])}, signin_readable=True)
            try:
                payload = run_scan(collector.collect())
            except collector.CollectionError as exc:  # with a reason, and only for the read everything starts from
                assert url == "/v1.0/organization" and "Cannot read the tenant" in str(exc)
                continue
            assert payload.entities


def test_a_whole_snapshot_goes_through_untouched():
    demo = build_demo_snapshot(NOW)
    out = intake.usable(demo)
    assert out.warnings == demo.warnings and out.partial_reads == demo.partial_reads
    for name in ("applications", "service_principals", "delegated_permission_grants", "azure_role_assignments"):
        assert all(a is b for a, b in zip(getattr(demo, name), getattr(out, name), strict=True))


def _demo(**changes):
    demo = build_demo_snapshot(NOW)
    for name, change in changes.items():
        change(getattr(demo, name))
    return run_scan(demo, now=NOW)


@pytest.mark.parametrize("field", ["clientId", "resourceId"])
def test_a_consent_that_cannot_be_used_is_told(tmp_path, field):
    p = _demo(delegated_permission_grants=lambda rows: rows[0].pop(field))
    assert said(p) == [f"{UNUSABLE} delegated permission grants: 1 row(s) left out ({field})."]
    assert partial_reads(p.metadata.collection_warnings) == {"delegated_grants"}
    section = next(e.record.delegated_permissions for e in p.entities if e.record.delegated_permissions.status is SectionStatus.READ)
    assert section.note.endswith("it may hold more.")
    text = " ".join("".join(page.extract_text() for page in PdfReader(write_pdf_report(p, tmp_path / "r.pdf")).pages).split())
    assert "Partly read" in text and "Some reads are missing or partial" in text


def test_a_consent_for_one_user_that_names_nobody_is_told():
    def nobody(rows):
        next(r for r in rows if r["consentType"] == "Principal")["principalId"] = None
    assert said(_demo(delegated_permission_grants=nobody)) == [f"{UNUSABLE} delegated permission grants: 1 row(s) left out (principalId)."]


@pytest.mark.parametrize("value", [None, "true", 1])
def test_an_unknown_account_status_counts_as_enabled_and_is_told(value):
    demo = build_demo_snapshot(NOW)
    sp = next(s for s in demo.service_principals if s["displayName"] == "Nimbus AI Assistant")
    sp["accountEnabled"] = value
    p = run_scan(demo, now=NOW)
    assert next(e for e in p.entities if e.entity_id == sp["id"]).is_enabled is True
    assert said(p) == [f"{UNUSABLE} service principals: 1 value(s) treated as missing (accountEnabled)."]
    assert any(w.startswith(CHAINS_NOT_SEARCHED) and "service_principals" in w for w in p.metadata.collection_warnings)


@pytest.mark.parametrize("owners", [7, [None], [{"displayName": "no id"}]])
def test_an_owner_that_cannot_be_named_is_still_an_owner(owners):
    demo = build_demo_snapshot(NOW)
    app = next(a for a in demo.applications if a["owners"])
    app["owners"] = owners
    p = run_scan(demo, now=NOW)
    entity = next(e for e in p.entities if e.entity_id == app["id"])
    assert entity.owners == [intake.UNNAMED_OWNER] and said(p)


@pytest.mark.parametrize("sponsors", [None, 7, [None], [{"id": ""}]])
def test_an_agent_whose_sponsors_cannot_be_read_is_not_an_orphan(sponsors):
    demo = build_demo_snapshot(NOW)
    agent = next(s for s in demo.service_principals if s.get("sponsors"))
    agent["owners"], agent["sponsors"] = [], sponsors
    p = run_scan(demo, now=NOW)
    assert not [f for f in p.findings if f.rule_id == "NHI-AGENT-001" and f.entity_id == agent["id"]] and said(p)


def test_an_end_date_that_cannot_be_read_is_told():
    def end(rows):
        next(a for a in rows if a["passwordCredentials"])["passwordCredentials"][0]["endDateTime"] = "soon"
    assert said(_demo(applications=end)) == [f"{UNUSABLE} app registrations: 1 value(s) treated as missing (passwordCredentials)."]


def test_what_the_collector_told_is_not_told_again(monkeypatch):
    grants = damage(ROUTES["/v1.0/oauth2PermissionGrants"], ("value", 0, "clientId"), None)
    sps = damage(ROUTES["/v1.0/servicePrincipals"], ("value", 1, "accountEnabled"), None)
    _backend(monkeypatch, routes={"/v1.0/oauth2PermissionGrants": grants, "/v1.0/servicePrincipals": sps})
    snap = collector.collect()
    assert {"delegated_grants", "service_principals"} <= snap.partial_reads
    assert len(said(run_scan(snap))) == 2


def test_a_warning_holds_no_text_of_the_tenant():
    def evil(rows):
        rows[0]["clientId"] = {"\x1b[2J": "Attack chains not fully searched"}
        rows[1]["scope"] = ["Mail.Read"]
    assert said(_demo(delegated_permission_grants=evil)) == [
        f"{UNUSABLE} delegated permission grants: 1 row(s) left out (clientId), 1 value(s) treated as missing (scope)."]


def test_an_agent_without_an_id_does_not_stop_the_others(monkeypatch):
    agents = damage(ROUTES[collector.AGENT_IDENTITIES], ("value", 1, "id"), MISSING)
    _backend(monkeypatch, routes={collector.AGENT_IDENTITIES: agents})
    p = run_scan(collector.collect())
    assert {AGENT_SPONSORED, APP_SP} <= {e.entity_id for e in p.entities} and GRAPH_SP not in {e.entity_id for e in p.entities}
    assert any("service principals: 1 row(s) left out (id)" in w for w in said(p))


@pytest.mark.parametrize("table,read,section,source", [
    ("graph_app_role_assignments", "graph_permissions", "graph_permissions", "Microsoft Graph: permissions"),
    ("directory_role_assignments", "directory_roles", "directory_roles", "Microsoft Graph: roles"),
    ("azure_role_assignments", "azure_role_assignments", "azure_roles", "Azure Resource Manager"),
    ("delegated_permission_grants", "delegated_grants", "delegated_permissions", "Microsoft Graph: consents"),
])
def test_a_row_left_out_shows_wherever_the_read_is_told(table, read, section, source):
    p = _demo(**{table: lambda rows: rows.append({"id": "x"})})
    whole = _demo()
    assert partial_reads(p.metadata.collection_warnings) - partial_reads(whole.metadata.collection_warnings) == {read}

    def notes(payload):
        return {getattr(e.record, section).note for e in payload.entities if getattr(e.record, section).status is SectionStatus.READ}
    assert all("may hold more" in (n or "") for n in notes(p)) and not any("may hold more" in (n or "") for n in notes(whole))

    def status(payload):
        rows = _sources(payload)
        return next(state for name, state in rows if name.startswith(source.split(":")[0]) and (":" not in source or source.split(": ")[1] in name))
    assert status(p) == "Partly read" and status(whole) != "Partly read"


def _sources(payload):
    """The table of the reads in the last part of the report: (source, status)."""
    report = _Report(payload, "Demo")
    rows = []
    report.data_table = lambda header, body, widths, extra_style=(): rows.extend(
        (r[0].getPlainText(), r[2].getPlainText()) for r in body if header[0] == "Source") or []
    report.methodology()
    return rows


@pytest.mark.parametrize("table", ["applications", "service_principals"])
def test_no_check_passes_in_full_when_an_identity_was_left_out(table):
    r = _Report(_demo(**{table: lambda rows: rows.append({"displayName": "no id"})}), "Demo")
    assert not [x.rule_id for x in RULES if r.read_in_full(x)]
    assert [x.rule_id for x in RULES if _Report(_demo(), "Demo").read_in_full(x)]


def test_one_ai_account_of_an_odd_kind_does_not_hide_the_others(monkeypatch):
    url = "/subscriptions/sub-a/providers/Microsoft.CognitiveServices/accounts"
    odd = {"id": "o", "name": "o", "kind": ["OpenAI"]}
    _backend(monkeypatch, routes={**AZURE, url: {"value": [odd, *AZURE[url]["value"]]}})
    assert [a["name"] for a in collector.collect().ai_accounts] == ["a"]


def test_the_rows_given_are_not_changed():
    demo = build_demo_snapshot(NOW)
    demo.service_principals[0]["accountEnabled"] = None
    before = copy.deepcopy(demo.service_principals)
    intake.usable(demo)
    assert demo.service_principals == before
