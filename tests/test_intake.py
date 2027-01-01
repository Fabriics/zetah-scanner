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
from src.nhi_scanner.record import MAY_HOLD_MORE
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
         ("delegated_permission_grants", "scope", "blank"),
         *(("service_principals", "displayName", bad) for bad in ("blank", "empty", "null", "missing")),  # its publisher gave it no name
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
    legit = {("scope", "empty"), ("scope", "blank"), ("disableLocalAuth", "true"), *((n, "missing") for n in range(9))}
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
        assert len(said(p)) == told
        f = next(f for f in p.findings if f.rule_id == "NHI-SEC-007")
        sure = ("has local authentication enabled: two" in f.description, "accepts static" in f.title, "local_auth_read" not in f.evidence)
        doubt = ("could not be read, so it is treated as enabled: if it is not, two" in f.description, "may accept" in f.title,
                 f.evidence.get("local_auth_read") is False)
        assert (sure, doubt) == (((True,) * 3, (False,) * 3) if not told else ((False,) * 3, (True,) * 3))
        note = next(e for e in p.entities if e.entity_id == f.entity_id).record.credentials.note
        assert note.startswith("Whether" if told else "Two account keys")


@pytest.mark.parametrize("path, values, title, evidence", [
    (("properties",), (None, MISSING, 7, "x", [1]), "may accept", {"local_auth_read": False, "network_read": False}),
    (("properties", "networkAcls"), (7, "x", [1]), "accepts static API keys, perhaps from the internet", {"network_read": False}),
])
def test_azure_answers_without_the_settings_of_an_account(monkeypatch, path, values, title, evidence):
    """From Azure's own answer: the keys and the networks are not stated as open, and the scan is partial."""
    url = "/subscriptions/sub-a/providers/Microsoft.CognitiveServices/accounts"
    for value in values:
        _backend(monkeypatch, routes={**AZURE, url: damage(AZURE[url], ("value", 0, *path), value)})
        p = run_scan(collector.collect())
        assert len(said(p)) == 1 and "AI Services accounts" in said(p)[0]
        f = next(f for f in p.findings if f.rule_id == "NHI-SEC-007")
        assert title in f.title and "could not be read" in f.description and "Public network access is open" not in f.description
        assert {k: v for k, v in f.evidence.items() if k in ("local_auth_read", "network_read")} == evidence
    for value in (None, MISSING, {}):  # what Azure writes when nobody set a rule
        _backend(monkeypatch, routes={**AZURE, url: damage(AZURE[url], ("value", 0, "properties", "networkAcls"), value)})
        p = run_scan(collector.collect())
        assert said(p) == [] and "network_read" not in next(f for f in p.findings if f.rule_id == "NHI-SEC-007").evidence


def test_the_keys_of_an_account_that_does_not_say_whether_they_work_are_not_listed():
    demo = build_demo_snapshot(NOW)
    account = demo.ai_accounts[0]
    account["disable_local_auth"] = "x"
    keys = next(e.record.credentials for e in run_scan(demo, now=NOW).entities if e.entity_id == account["id"])
    assert (keys.status, keys.items) == (SectionStatus.NOT_READ, []) and "two account keys" in keys.note


def test_the_secrets_of_a_vendor_app_that_could_not_be_read_are_said():
    demo = build_demo_snapshot(NOW)
    vendor = next(e.entity_id for e in run_scan(demo, now=NOW).entities if e.raw_metadata.get("is_external_app"))
    managed = next(e.entity_id for e in run_scan(demo, now=NOW).entities if e.raw_metadata.get("servicePrincipalType") == "ManagedIdentity")
    next(sp for sp in demo.service_principals if sp["id"] == vendor)["passwordCredentials"] = 7
    notes = {e.entity_id: e.record.credentials.note for e in run_scan(demo, now=NOW).entities}
    assert "publisher's app registration" in notes[vendor] and MAY_HOLD_MORE in notes[vendor]
    assert "handled by Azure" in notes[managed] and [i for i, n in notes.items() if MAY_HOLD_MORE in (n or "")] == [vendor]  # of it alone


def test_only_the_identity_that_lost_an_owner_may_have_more():
    demo = build_demo_snapshot(NOW)
    app = next(a for a in demo.applications if a.get("owners") and any(s.get("appId") == a["appId"] for s in demo.service_principals))
    app["owners"] = [*app["owners"], 7]
    sp = next(s for s in demo.service_principals if s.get("appId") == app["appId"])
    p = run_scan(demo, now=NOW)
    assert said(p) and {e.entity_id for e in p.entities if MAY_HOLD_MORE in (e.record.owners.note or "")} == {app["id"], sp["id"]}


def test_an_application_whose_service_principal_was_left_out_is_not_said_to_work_elsewhere():
    here, elsewhere = "could not be read", "it signs in to other tenants only"
    for damage_, told in ((lambda sp: sp.update(id=None), here), (lambda sp: sp.update(appId=7), here), (lambda sp: sp.update(description=7), None)):
        demo = build_demo_snapshot(NOW)
        app = next(a for a in demo.applications if a["displayName"] == "payments-api")
        damage_(next(s for s in demo.service_principals if s.get("appId") == app["appId"]))
        p = run_scan(demo, now=NOW)
        e = next(e for e in p.entities if e.entity_id == app["id"])
        note = e.record.activity.note or ""
        assert _Report(p, "Demo").activity(e) != "elsewhere"
        assert elsewhere not in note and (here in note) == (told is not None)
    demo.service_principals = [s for s in demo.service_principals if s.get("appId") != app["appId"]]
    assert elsewhere in next(e.record.activity.note for e in run_scan(demo, now=NOW).entities if e.entity_id == app["id"])


def test_a_name_that_was_lost_does_not_make_a_list_incomplete(monkeypatch):
    def notes(routes):
        _backend(monkeypatch, routes=routes)
        p = run_scan(collector.collect())
        return said(p), next(e.record for e in p.entities if e.entity_id == APP_SP)
    url = "/v1.0/roleManagement/directory/roleDefinitions"
    told, record = notes({url: {"value": [{**r, "displayName": 7} for r in ROUTES[url]["value"]]}})
    assert told and "an id stands in their place" in record.directory_roles.note and MAY_HOLD_MORE not in record.directory_roles.note
    held = "/v1.0/roleManagement/directory/roleAssignments"
    told, record = notes({held: {"value": [*ROUTES[held]["value"], {"id": 7}]}})
    assert told and MAY_HOLD_MORE in record.directory_roles.note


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


# what an administrator, the owner of an app or its publisher can write: it must not hold open every problem of the tenant
@pytest.mark.parametrize("table, of, change", [
    *(("service_principals", "Application", {"alternativeNames": v}) for v in ([""], [" "], [], None)),
    *(("service_principals", "Application", {"displayName": v, "preferredSingleSignOnMode": v}) for v in ("", " ", None)),
    ("service_principals", "Application", {"verifiedPublisher": {"displayName": " "}}),
    ("service_principals", "ManagedIdentity", {"alternativeNames": [" ", "isExplicit=False"]}),
    *(("applications", None, {"displayName": v, "publisherDomain": v, "notes": v}) for v in ("", " ", None)),
    ("delegated_permission_grants", None, {"scope": " "}),
    ("app_federated_credentials", None, {"name": " "}),
    ("azure_role_assignments", None, {"condition": " "}),
])
def test_an_empty_text_somebody_wrote_does_not_make_the_scan_partial(table, of, change):
    demo = build_demo_snapshot(NOW)
    rows = getattr(demo, table)
    rows = [r for group in rows.values() for r in group or []] if isinstance(rows, dict) else rows
    next(r for r in rows if of is None or r["servicePrincipalType"] == of).update(change)
    assert not said(run_scan(demo, now=NOW))


def test_a_subject_of_spaces_is_not_a_flexible_credential():
    demo = build_demo_snapshot(NOW)
    trust = next(rows for rows in demo.app_federated_credentials.values() if rows)[0]
    trust.update(issuer="https://token.actions.githubusercontent.com", subject=" ")
    p = run_scan(demo, now=NOW)
    risks = [c["risk"] for f in p.findings if f.rule_id == "NHI-SEC-006" for c in f.evidence["credentials"] if c["name"] == trust["name"]]
    assert not said(p) and risks and not any("flexible" in r for r in risks)


@pytest.mark.parametrize("table, field", [
    ("ai_accounts", "public_network_access"), ("ai_accounts", "network_default_action"), ("directory_role_assignments", "directoryScopeId"),
    ("graph_app_role_assignments", "principalType"), ("service_principals", "agentIdentityBlueprintId")])
def test_a_value_of_microsoft_made_of_spaces_is_told(table, field):
    demo = build_demo_snapshot(NOW)
    getattr(demo, table)[0][field] = " "
    assert f"({field})" in "".join(said(run_scan(demo, now=NOW)))


@pytest.mark.parametrize("names", [[" "], [], None])
def test_a_managed_identity_without_its_names_is_told(names):
    demo = build_demo_snapshot(NOW)
    next(s for s in demo.service_principals if s["servicePrincipalType"] == "ManagedIdentity")["alternativeNames"] = names
    assert "alternativeNames" in "".join(said(run_scan(demo, now=NOW)))


def test_an_owner_that_cannot_be_read_is_noted_where_the_owners_are():
    demo = build_demo_snapshot(NOW)
    app = next(s for s in demo.service_principals if s["displayName"] == "Nimbus AI Assistant")
    own = demo.applications[0]
    own["owners"] = [{"displayName": "no id"}]
    records = {e.entity_id: e.record for e in run_scan(demo, now=NOW).entities}
    assert "it may hold more" in records[own["id"]].owners.note
    assert "it may hold more" not in (records[app["id"]].owners.note or "")  # of another organization: its owners are not here
    demo = build_demo_snapshot(NOW)
    agent = next(s for s in demo.service_principals if s.get("sponsors"))
    agent["owners"] = [{"displayName": "no id"}]
    records = {e.entity_id: e.record for e in run_scan(demo, now=NOW).entities}
    assert "it may hold more" in records[agent["id"]].owners.note


def test_a_verified_publisher_without_a_name_is_none():
    demo = build_demo_snapshot(NOW)
    demo.service_principals[0]["verifiedPublisher"] = {"displayName": " ", "verifiedPublisherId": "1"}
    assert "verifiedPublisher" not in intake.usable(demo).service_principals[0]


def test_an_agent_identity_that_does_not_say_whether_it_is_on_is_told():
    demo = build_demo_snapshot(NOW)
    del next(s for s in demo.service_principals if s.get("@odata.type") == "#microsoft.graph.agentIdentity")["accountEnabled"]
    assert "(accountEnabled)" in "".join(said(run_scan(demo, now=NOW)))


def test_an_agent_identity_as_microsoft_documents_it_does_not_make_the_scan_partial():
    demo = build_demo_snapshot(NOW)
    demo.service_principals.append({
        "@odata.type": "#microsoft.graph.agentIdentity", "id": "00000000-0000-4000-8000-0000000000aa", "displayName": "My Agent Identity",
        "accountEnabled": True, "agentIdentityBlueprintId": "bp", "servicePrincipalType": "ServiceIdentity", "owners": [], "sponsors": []})
    demo.service_principals.append({k: v for k, v in demo.service_principals[-1].items() if k != "@odata.type"} | {"id": "sp-untyped"})
    assert not said(run_scan(demo, now=NOW))


@pytest.mark.parametrize("secrets", [{}, {"passwordCredentials": None, "keyCredentials": None}])
def test_the_principal_of_a_blueprint_has_no_secrets_of_its_own(secrets):
    """Microsoft: "some properties are not applicable and return null or default values", and these two are not in its table."""
    demo = build_demo_snapshot(NOW)
    row = {"@odata.type": "#microsoft.graph.agentIdentityBlueprintPrincipal", "id": "sp-bp", "appId": "bp", "displayName": "bp",
           "accountEnabled": True, "servicePrincipalType": "Application", "appOwnerOrganizationId": demo.tenant_id, "owners": [], **secrets}
    demo.service_principals.append(row)
    assert not said(run_scan(demo, now=NOW))
    del row["appOwnerOrganizationId"]
    assert "(appOwnerOrganizationId)" in "".join(said(run_scan(demo, now=NOW)))


def test_a_value_lost_elsewhere_says_nothing_of_the_owners():
    demo = build_demo_snapshot(NOW)
    demo.applications[0]["signInAudience"] = None
    p = run_scan(demo, now=NOW)
    assert said(p) and not any(SAYS in (n or "") for e in p.entities for n in (e.record.owners.note, e.record.credentials.note))
    assert not any(e.raw_metadata.get("owners_unknown") for e in p.entities)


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


SAYS = "Some rows came in a shape that cannot be used: it may hold more."


def _without_registration(name):
    """The demo with the app registration of this identity left out, and the record of its service principal."""
    demo = build_demo_snapshot(NOW)
    next(a for a in demo.applications if a["displayName"] == name)["id"] = None
    p = run_scan(demo, now=NOW)
    return p, next(e for e in p.entities if e.display_name == name)


def test_an_identity_whose_registration_was_left_out_is_not_called_ownerless():
    p, sp = _without_registration("ci-deploy-pipeline")
    assert not sp.is_orphaned and not sp.owners and sp.raw_metadata["owners_unknown"] is True
    assert sp.record.owners.note == sp.record.credentials.note == SAYS
    assert sp.record.federated_credentials.status.value == "not_read" and SAYS in sp.record.federated_credentials.note
    r = _Report(p, "Demo")
    assert r.owner_cell(sp, 100) == "Owners not read" and "owners not read" in r.involved(sp)
    whole = next(e for e in run_scan(build_demo_snapshot(NOW), now=NOW).entities if e.display_name == "ci-deploy-pipeline")
    assert "owners_unknown" not in whole.raw_metadata and whole.record.credentials.note is None


def test_only_the_identities_of_this_tenant_can_have_lost_a_registration():
    p, _ = _without_registration("ci-deploy-pipeline")
    kinds = {(e.raw_metadata.get("servicePrincipalType"), e.raw_metadata.get("is_external_app")) for e in p.entities if e.raw_metadata.get("owners_unknown")}
    assert kinds == {("Application", False)}
    assert not any("could not be read" in (e.record.federated_credentials.note or "") for e in p.entities if not e.raw_metadata.get("owners_unknown")
                   and e.raw_metadata.get("servicePrincipalType") == "Application")


def test_the_trusts_and_secrets_of_a_registration_say_when_some_were_not_usable():
    demo = build_demo_snapshot(NOW)
    next(rows for rows in demo.app_federated_credentials.values() if rows)[0]["subject"] = 7
    next(rows for rows in demo.mi_federated_credentials.values() if rows)[0]["subject"] = 7
    demo.applications[0]["keyCredentials"] = 7
    records = [e.record for e in run_scan(demo, now=NOW).entities if e.record]
    assert {i.held_on for r in records if r.federated_credentials.note == SAYS for i in r.federated_credentials.items} == {"application", "managed_identity"}
    assert next(e.record for e in run_scan(demo, now=NOW).entities if e.entity_id == demo.applications[0]["id"]).credentials.note == SAYS


@pytest.mark.parametrize("field, bad", [(f, b) for f in ("appId", "servicePrincipalType", "appOwnerOrganizationId") for b in (7, " ", None, MISSING)])
def test_an_identity_that_cannot_be_matched_with_its_registration_is_not_called_ownerless(field, bad):
    """Whatever does not let the scan find the registration, or say what the identity is: no owner and no secret is then "none"."""
    whole = {e.entity_id: e for e in run_scan(build_demo_snapshot(NOW), now=NOW).entities}
    for n in range(len(build_demo_snapshot(NOW).service_principals)):
        demo = build_demo_snapshot(NOW)
        sp = demo.service_principals[n]
        if sp["id"] not in whole or not sp.get(field):
            continue
        if bad is MISSING:
            del sp[field]
        else:
            sp[field] = bad
        p = run_scan(demo, now=NOW)
        e, was = next(e for e in p.entities if e.entity_id == sp["id"]), whole[sp["id"]]
        assert e.is_orphaned <= was.is_orphaned
        assert not {f.rule_id for f in p.findings if f.entity_id == sp["id"]} - {f.rule_id for f in whole_findings(sp["id"])} & {"NHI-AGENT-001", "NHI-OWN-001"}
        if len(e.record.credentials.items) < len(was.record.credentials.items) or len(e.record.owners.items) < len(was.record.owners.items):
            assert e.raw_metadata["owners_unknown"] is True and MAY_HOLD_MORE in e.record.credentials.note and MAY_HOLD_MORE in e.record.owners.note
            assert e.record.federated_credentials.status is SectionStatus.NOT_READ


def whole_findings(entity_id):
    return [f for f in run_scan(build_demo_snapshot(NOW), now=NOW).findings if f.entity_id == entity_id]


def test_a_managed_identity_that_does_not_say_its_kind():
    for bad in (7, [], None, MISSING):
        demo = build_demo_snapshot(NOW)
        managed = [sp for sp in demo.service_principals if sp.get("servicePrincipalType") == "ManagedIdentity"]
        trusted = {sp["id"] for sp in managed if (demo.mi_federated_credentials or {}).get(sp["id"])}
        for sp in managed:
            sp["alternativeNames"] = bad
            if bad is MISSING:
                del sp["alternativeNames"]
        ids = {sp["id"] for sp in managed}
        found_ = {e.entity_id: e for e in run_scan(demo, now=NOW).entities if e.entity_id in ids}
        assert trusted and len(found_) > len(trusted)
        for i, e in found_.items():
            section = e.record.federated_credentials
            if i in trusted:  # Azure says what it is
                assert section.items and e.raw_metadata["managed_identity_kind"] == "user_assigned"
            elif i not in demo.mi_federated_credentials:
                assert section.status is SectionStatus.NOT_READ and "could not be read" in section.note and e.raw_metadata["managed_identity_kind"] is None


def test_an_identity_without_a_registration_is_ownerless_when_everything_was_read():
    demo = build_demo_snapshot(NOW)
    demo.applications = [a for a in demo.applications if a["displayName"] != "ci-deploy-pipeline"]
    sp = next(e for e in run_scan(demo, now=NOW).entities if e.display_name == "ci-deploy-pipeline")
    assert sp.is_orphaned and "owners_unknown" not in sp.raw_metadata


def test_a_managed_identity_never_lost_a_registration():
    demo = build_demo_snapshot(NOW)
    demo.applications[0]["id"] = None
    managed = next(s for s in demo.service_principals if s["servicePrincipalType"] == "ManagedIdentity")
    managed["appOwnerOrganizationId"] = demo.tenant_id
    assert "owners_unknown" not in next(e for e in run_scan(demo, now=NOW).entities if e.entity_id == managed["id"]).raw_metadata


def test_owners_that_were_not_read_do_not_make_an_identity_of_nobody():
    demo = build_demo_snapshot(NOW)
    before = {(f.rule_id, f.entity_id) for f in run_scan(demo, now=NOW).findings}
    owned = [a for a in demo.applications if a["owners"]]
    for a in owned:
        a["owners"] = None
    p = run_scan(demo, now=NOW)
    ids = {a["id"] for a in owned}
    assert "(owners)" in "".join(said(p)) and not [e.entity_id for e in p.entities if e.entity_id in ids and e.is_orphaned]
    assert not {k for k in {(f.rule_id, f.entity_id) for f in p.findings} - before if k[0].startswith("NHI-OWN")}


def test_a_condition_of_spaces_is_no_condition_and_not_one_that_was_not_read():
    chains = lambda d: [(f.rule_id, f.entity_id, f.severity) for f in run_scan(d, now=NOW).findings if "CHAIN" in f.rule_id]  # noqa: E731
    demo = build_demo_snapshot(NOW)
    whole = chains(demo)
    for r in demo.azure_role_assignments:
        r["condition"] = " "
    assert whole and chains(demo) == whole


@pytest.mark.parametrize("field, title", [
    ("disable_local_auth", "may accept static API keys from the internet"),
    ("public_network_access", "accepts static API keys, perhaps from the internet"),
    ("network_default_action", "accepts static API keys, perhaps from the internet")])
def test_what_was_not_read_of_an_ai_account_is_not_stated(field, title):
    demo = build_demo_snapshot(NOW)
    account = next(a for a in demo.ai_accounts if a["name"] == "oai-finance-copilot")
    account[field] = 7
    p = run_scan(demo, now=NOW)
    found = next(f for f in p.findings if f.rule_id == "NHI-SEC-007" and f.entity_id == account["id"])
    record = next(e.record for e in p.entities if e.entity_id == account["id"])
    assert title in found.title and "could not be read" in found.description and "is open, so" not in found.description * (title.count("perhaps"))
    assert "could not be read" in record.profile.note + record.credentials.note and False in found.evidence.values()


def test_an_identity_that_does_not_say_whether_it_is_on_says_so_in_its_record():
    demo = build_demo_snapshot(NOW)
    sp = demo.service_principals[0]
    sp["accountEnabled"] = "yes"
    record = next(e.record for e in run_scan(demo, now=NOW).entities if e.entity_id == sp["id"])
    assert "counts as enabled" in record.profile.note


def test_the_report_and_the_evidence_do_not_say_enabled_when_it_was_not_read(tmp_path):
    demo = build_demo_snapshot(NOW)
    before = run_scan(demo, now=NOW)
    ids = {f.entity_id for f in before.findings if "account_enabled" in f.evidence}
    assert ids and all(f.evidence["account_enabled"] is not None for f in before.findings if f.entity_id in ids and "account_enabled" in f.evidence)
    for sp in demo.service_principals:
        if sp["id"] in ids:
            del sp["accountEnabled"]
    demo.ai_accounts[0]["disable_local_auth"] = "x"
    p = run_scan(demo, now=NOW)
    assert all(f.evidence["account_enabled"] is None for f in p.findings if "account_enabled" in f.evidence)
    unread = [e for e in p.entities if e.raw_metadata.get("enabled_read") is False or e.raw_metadata.get("local_auth_read") is False]
    assert len(unread) > len(ids)
    cells = {e.entity_id: _Report(p, "x").status_cell(e) for e in p.entities}
    assert all(cells[e.entity_id].startswith("Perhaps disabled: not read") for e in unread)
    assert sum(c.startswith("Perhaps") for c in cells.values()) == len(unread)
