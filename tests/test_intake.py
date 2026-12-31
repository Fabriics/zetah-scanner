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
from src.nhi_scanner.models import EntityType, SectionStatus
from src.nhi_scanner.pdf_report import _Report, write_pdf_report
from src.nhi_scanner.rules import RULES
from src.nhi_scanner.snapshot import CHAINS_NOT_SEARCHED, EXCHANGE_ONLINE_APP_ID, UNUSABLE, partial_reads

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
MISSING = object()
BAD = {"missing": MISSING, "null": None, "number": 7, "list": [1], "object": {"a": 1}, "empty": "", "true": True, "blank": " \u00a0"}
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


# What Microsoft can answer: a finding less is then the truth, or another warning tells it
MEANT = {("delegated_permission_grants", "scope", "empty"),  # a consent to nothing
         ("ai_accounts", "disable_local_auth", "true"),
         ("service_principals", "displayName", "blank"),  # its publisher called it so: _words
         ("service_principals", "sponsors", "missing")}  # the collector leaves them out and warns


def found(payload):
    return {(f.rule_id, f.entity_id) for f in payload.findings}


@pytest.mark.parametrize("bad", BAD)
@pytest.mark.parametrize("table", FIELDS)
def test_no_finding_disappears_in_silence(table, bad):
    """The same value damaged in every row of a table: if a finding is lost, a warning says why."""
    demo = build_demo_snapshot(NOW)
    before = run_scan(demo, now=NOW)
    whole = getattr(demo, table)
    keyed = isinstance(whole, dict)
    same = {}
    for path in places(whole):
        if not (keyed and len(path) == 1) and not (bad == "missing" and isinstance(path[-1], int)):  # nobody can know of a row that is not there
            same.setdefault(tuple("*" if isinstance(k, int) or keyed and i == 0 else k for i, k in enumerate(path)), []).append(path)
    for name, paths in same.items():
        broken = whole
        for path in paths:
            try:
                broken = damage(broken, path, BAD[bad])
            except (KeyError, IndexError):  # it went with the one before it
                continue
        setattr(demo, table, broken)
        after = run_scan(demo, now=NOW)
        lost = found(before) - found(after)
        assert (table, name[-1], bad) in MEANT or not lost or said(after), (name, lost)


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
    whole = run_scan(collector.collect())
    assert not said(whole) and {"NHI-RBAC-001", "NHI-PERM-001", "NHI-SEC-006", "NHI-SEC-007", "NHI-AGENT-006"} <= {r for r, _ in found(whole)}
    # a consent to nothing, keys turned off, one credential less in a list
    legit = {("scope", "empty"), ("disableLocalAuth", "true"), *((n, "missing") for n in range(9))}
    known = set(whole.metadata.collection_warnings)
    for url, answer in routes.items():
        for path in kinds(answer).values():
            if path[0] not in ("value", "appRoles") or path[0] == "value" and len(path) < 3:  # a page that is not a list of objects is a failed read, told as such
                continue
            _backend(monkeypatch, routes={**routes, url: damage(answer, path, BAD[bad])}, signin_readable=True)
            try:
                payload = run_scan(collector.collect())
            except collector.CollectionError as exc:  # with a reason, and only for the read everything starts from
                assert url == "/v1.0/organization" and "Cannot read the tenant" in str(exc)
                continue
            assert payload.entities
            lost = found(whole) - found(payload)
            assert not lost or set(payload.metadata.collection_warnings) - known or (path[-1], bad) in legit, (url, path, lost)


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
    p = run_scan(collector.collect())
    assert [e.display_name for e in p.entities if e.entity_type is EntityType.API_KEY] == ["a (keys)"]
    assert said(p) == [f"{UNUSABLE} Azure OpenAI and AI Services accounts: 1 row(s) left out (kind)."]


def test_the_rows_given_are_not_changed():
    demo = build_demo_snapshot(NOW)
    demo.service_principals[0]["accountEnabled"] = None
    before = copy.deepcopy(demo.service_principals)
    intake.usable(demo)
    assert demo.service_principals == before


@pytest.mark.parametrize("definition", [{"name": "r1", "properties": None}, {"name": "r1", "properties": {"roleName": None}},
                                        {"name": None, "properties": {"roleName": "Owner"}}])
def test_an_azure_role_without_a_name_may_be_owner(monkeypatch, definition):
    url = "/subscriptions/sub-a/providers/Microsoft.Authorization/roleDefinitions"
    _backend(monkeypatch, routes={**AZURE, url: {"value": [definition]}})
    p = run_scan(collector.collect())
    assert any("Azure role definitions: 1 row(s) left out" in w for w in said(p))
    assert "azure_role_assignments" in partial_reads(p.metadata.collection_warnings)
    assert "NHI-RBAC-001" not in [x.rule_id for x in RULES if _Report(p, "Demo").read_in_full(x)]


def test_a_permission_without_a_name_is_told_only_when_somebody_holds_it(monkeypatch):
    url = f"/v1.0/servicePrincipals/{GRAPH_SP}"
    role = ROUTES[url]["appRoles"][0]
    spare = {"id": "spare", "value": None}
    _backend(monkeypatch, routes={url: {"appRoles": [role, spare]}})
    assert not said(run_scan(collector.collect()))
    for broken in ({**role, "value": None}, None, {"value": "Mail.Send"}):
        _backend(monkeypatch, routes={url: {"appRoles": [broken, spare]}})
        p = run_scan(collector.collect())
        assert [w for w in said(p) if "permissions Microsoft Graph offers: 1 row(s) left out" in w]
        assert "graph_permissions" in partial_reads(p.metadata.collection_warnings)


@pytest.mark.parametrize("kind", [None, "", 7, "Robot", ["User"]])
def test_who_holds_a_permission_without_a_known_type_may_be_an_identity(monkeypatch, kind):
    url = f"/v1.0/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo"
    azure = "/subscriptions/sub-a/providers/Microsoft.Authorization/roleAssignments"
    _backend(monkeypatch, routes={**AZURE, url: damage(ROUTES[url], ("value", 0, "principalType"), kind),
                                  azure: damage(AZURE[azure], ("value", 0, "properties", "principalType"), kind)})
    assert {("NHI-PERM-001", APP_SP), ("NHI-RBAC-001", APP_SP)} <= found(run_scan(collector.collect()))


@pytest.mark.parametrize("identity", [{"id": MI, "properties": None}, {"id": None, "properties": {"principalId": APP_SP}}])
def test_a_managed_identity_whose_trusts_cannot_be_looked_for_is_told(monkeypatch, identity):
    url = "/subscriptions/sub-a/providers/Microsoft.ManagedIdentity/userAssignedIdentities"
    _backend(monkeypatch, routes={**AZURE, url: {"value": [identity]}})
    p = run_scan(collector.collect())
    assert any("user-assigned managed identities: 1 row(s) left out" in w for w in said(p))
    assert "mi_federated_credentials" in partial_reads(p.metadata.collection_warnings)


def test_keys_nobody_turned_off_are_on_and_an_odd_setting_is_told(monkeypatch):
    url = "/subscriptions/sub-a/providers/Microsoft.CognitiveServices/accounts"
    for value, told in ((None, 0), (MISSING, 0), (False, 0), ("true", 1), (1, 1)):
        _backend(monkeypatch, routes={**AZURE, url: damage(AZURE[url], ("value", 0, "properties", "disableLocalAuth"), value)})
        p = run_scan(collector.collect())
        assert "NHI-SEC-007" in {r for r, _ in found(p)} and len(said(p)) == told


def test_an_agent_owned_only_by_an_app_without_an_id_is_still_nobodys():
    demo = build_demo_snapshot(NOW)
    agent = next(s for s in demo.service_principals if s.get("sponsors"))
    agent["owners"], agent["sponsors"] = [{"@odata.type": "#microsoft.graph.servicePrincipal"}], []
    p = run_scan(demo, now=NOW)
    assert ("NHI-AGENT-001", agent["id"]) in found(p) and said(p)


def test_what_is_empty_by_nature_is_not_told():
    demo = build_demo_snapshot(NOW)
    managed = next(s for s in demo.service_principals if s["servicePrincipalType"] == "ManagedIdentity")
    managed["appOwnerOrganizationId"] = None
    app = next(s for s in demo.service_principals if s["servicePrincipalType"] == "Application")
    app["alternativeNames"] = []
    demo.delegated_permission_grants[0]["scope"] = ""
    assert not said(run_scan(demo, now=NOW))


def test_a_name_of_spaces_is_no_name_and_does_not_make_the_scan_partial():
    demo = build_demo_snapshot(NOW)
    demo.applications[0].update(displayName=" ", description="\t", notes="\u3000")
    demo.service_principals[0]["displayName"] = "\u00a0"
    p = run_scan(demo, now=NOW)
    assert not said(p) and {demo.applications[0]["id"], demo.service_principals[0]["id"]} <= {e.entity_id for e in p.entities}


def test_a_service_principal_without_its_app_is_told():
    def lose(rows):
        rows[0]["appId"] = None
    assert said(_demo(service_principals=lose)) == [f"{UNUSABLE} service principals: 1 value(s) treated as missing (appId)."]


def test_a_permission_of_exchange_without_a_name_is_told(monkeypatch):
    sps = copy.deepcopy(ROUTES["/v1.0/servicePrincipals"])
    sps["value"].append({**sps["value"][0], "id": "sp-exo", "appId": EXCHANGE_ONLINE_APP_ID, "displayName": "Office 365 Exchange Online"})
    held = {"value": [{"id": "ara-x", "principalId": APP_SP, "principalType": "ServicePrincipal", "appRoleId": "full"}]}
    for name, told in (("full_access_as_app", 0), (None, 1)):
        _backend(monkeypatch, routes={"/v1.0/servicePrincipals": sps, "/v1.0/servicePrincipals/sp-exo/appRoleAssignedTo": held,
                                      "/v1.0/servicePrincipals/sp-exo": {"appRoles": [{"id": "full", "value": name}]}})
        p = run_scan(collector.collect())
        assert len(said(p)) == told and ("resource_permissions" in partial_reads(p.metadata.collection_warnings)) == bool(told)
        assert (("NHI-PERM-001", APP_SP) in found(p)) or told
