"""Third-party apps consented for every user (NHI-PERM-005): the vendor can hold the tokens of whoever signed in."""

import json
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader

from src.nhi_scanner import rules
from src.nhi_scanner.commands import BLOCKED, is_safe_held, is_safe_live, safe_remediation
from src.nhi_scanner.demo import DEMO_TENANT_ID, build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import Severity, ZetahScanPayload
from src.nhi_scanner.pdf_report import write_pdf_report
from src.nhi_scanner.vendors import summary_line, vendor_view

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
VENDOR = "99999999-0000-4000-8000-00000000beef"
GRAPH, EXCHANGE, SHAREPOINT, AZURE = (
    "00000003-0000-0000-c000-000000000000", "00000002-0000-0ff1-ce00-000000000000",
    "00000003-0000-0ff1-ce00-000000000000", "797f4846-ba00-4fd7-ba43-dac1f8f63013")
RULE = "NHI-PERM-005"


def snapshot(scope="Mail.Read", *, api=GRAPH, owner=VENDOR, enabled=True, user=None, required=False, assigned=(), name="crm"):
    snap = build_demo_snapshot(NOW)
    snap.delegated_permission_grants = []
    snap.service_principals.append({
        "id": "sp-crm", "appId": "app-crm", "displayName": name, "servicePrincipalType": "Application", "accountEnabled": enabled,
        "appOwnerOrganizationId": owner, "tags": [], "verifiedPublisher": {"displayName": None}, "passwordCredentials": [],
        "keyCredentials": [], "owners": [], "appRoleAssignmentRequired": required})
    if not any(sp["appId"] == api for sp in snap.service_principals):
        snap.service_principals.append({"id": f"sp-{api}", "appId": api, "displayName": "an API", "servicePrincipalType": "Application",
                                        "accountEnabled": True, "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
                                        "tags": [], "passwordCredentials": [], "keyCredentials": [], "owners": []})
    snap.app_assignments["sp-crm"] = [{"principalId": f"p-{i}", "principalType": kind, "principalDisplayName": f"p{i}",
                                       "createdDateTime": "2026-01-01T00:00:00Z"} for i, kind in enumerate(assigned)]
    consent(snap, scope, api=api, user=user)
    return snap


def consent(snap, scope, *, api=GRAPH, user=None, gid=None):
    resource = next(sp["id"] for sp in snap.service_principals if sp["appId"] == api)
    snap.delegated_permission_grants.append({
        "id": gid or f"g-{len(snap.delegated_permission_grants)}", "clientId": "sp-crm", "resourceId": resource,
        "consentType": "Principal" if user else "AllPrincipals", "principalId": user, "scope": scope})


def found(snap):
    return next((f for f in run_scan(snap, now=NOW).findings if f.rule_id == RULE and f.entity_id == "sp-crm"), None)


def test_the_demo_tells_the_vendor_that_holds_no_permission_of_its_own():
    fs = [f for f in run_scan(build_demo_snapshot(NOW), now=NOW).findings if f.rule_id == RULE]
    assert [(f.entity_name, f.severity) for f in fs] == [("Orbit Sales Engagement", Severity.HIGH)]
    f = fs[0]
    assert "Mail.ReadWrite (Microsoft Graph)" in f.title and "every user" in f.title
    assert "read and change their mail; send mail in their name; read and change their calendars" in f.description
    assert f.evidence["write_permissions"] and f.owasp == ["NHI3:2025", "NHI5:2025"]


@pytest.mark.parametrize("api, scope, severity", [
    (GRAPH, "Mail.Read", Severity.HIGH), (GRAPH, "mail.readwrite.shared", Severity.HIGH), (GRAPH, "IMAP.AccessAsUser.All", Severity.HIGH),
    (GRAPH, "SMTP.Send", Severity.HIGH), (GRAPH, "MailboxSettings.ReadWrite", Severity.HIGH), (GRAPH, "Files.Read", Severity.HIGH),
    (GRAPH, "Sites.FullControl.All", Severity.HIGH), (GRAPH, "ChatMessage.Send", Severity.HIGH), (GRAPH, "Chat.Read", Severity.HIGH),
    (GRAPH, "OnlineMeetingTranscript.Read.All", Severity.HIGH), (GRAPH, "Notes.Read", Severity.HIGH),
    (GRAPH, "Directory.AccessAsUser.All", Severity.HIGH), (GRAPH, "RoleManagement.ReadWrite.Directory", Severity.HIGH),
    (GRAPH, "Policy.ReadWrite.ConditionalAccess", Severity.HIGH),
    (GRAPH, "DeviceManagementConfiguration.ReadWrite.All", Severity.HIGH),
    (GRAPH, "Calendars.Read", Severity.MEDIUM), (GRAPH, "Contacts.ReadWrite", Severity.MEDIUM),
    (EXCHANGE, "EWS.AccessAsUser.All", Severity.HIGH), (SHAREPOINT, "AllSites.Read", Severity.HIGH),
    (AZURE, "user_impersonation", Severity.HIGH),
])
def test_what_opens_data_or_power_counts(api, scope, severity):
    f = found(snapshot(scope, api=api))
    assert f and f.severity is severity and scope in f.title


@pytest.mark.parametrize("scope", [
    "openid profile email offline_access User.Read", "User.ReadBasic.All", "Files.Read.Selected", "Files.ReadWrite.AppFolder",
    "Sites.Selected", "Mail.ReadBasic", "Calendars.ReadBasic", "MailboxSettings.Read", "Notes.ReadWrite.CreatedByApp",
    "XMail.Read", "Mail.Read.Everything", "", "   ",
])
def test_what_only_signs_in_or_is_limited_does_not(scope):
    assert found(snapshot(scope)) is None


def test_reading_is_not_told_as_changing():
    assert "the app can read their mail. " in found(snapshot("Mail.Read")).description
    assert "the app can read and change their mail. " in found(snapshot("Mail.Read Mail.ReadWrite")).description


def test_offline_access_does_not_have_to_be_there():
    """Microsoft: "You can assume that the application has offline_access if there are any delegated permissions granted"."""
    a, b = found(snapshot("Mail.Read")), found(snapshot("Mail.Read offline_access"))
    assert a.severity is b.severity is Severity.HIGH and a.description == b.description


@pytest.mark.parametrize("kw", [{"user": "u-1"}, {"owner": "f8cdef31-a31e-4b4a-93e4-5f571e91255a"}])
def test_single_users_and_microsoft_are_not_reported(kw):
    assert found(snapshot(**kw)) is None


def test_an_app_of_this_tenant_is_not_a_vendor():
    snap = snapshot()
    next(sp for sp in snap.service_principals if sp["id"] == "sp-crm")["appOwnerOrganizationId"] = DEMO_TENANT_ID
    assert found(snap) is None


def test_an_unknown_api_is_named_and_not_judged():
    snap = snapshot("user_impersonation", api="aaaaaaaa-0000-4000-8000-000000000001")
    assert found(snap) is None
    consent(snap, "Mail.Read Tasks.Read")
    f = found(snap)
    assert [{k: p[k] for k in ("api", "permission")} for p in f.evidence["permissions_not_judged"]] == [{"api": "Microsoft Graph", "permission": "Tasks.Read"},
                                                     {"api": "an API", "permission": "user_impersonation"}]
    assert f.evidence["permissions_not_judged_count"] == 2 and all(p["api_id"] for p in f.evidence["permissions_not_judged"])


@pytest.mark.parametrize("required, assigned, severity, words", [
    (False, ["User"], Severity.HIGH, "every user of the tenant can sign in"),
    (True, ["User"] * 3, Severity.MEDIUM, "3 user(s) hold one"),
    (True, [], Severity.MEDIUM, "only Global Administrators can sign in"),
    (True, ["User"] * 100, Severity.MEDIUM, "100 user(s) hold one"),
    (True, ["User"] * 101, Severity.HIGH, "101 user(s) hold one"),
    (True, ["User", "Group"], Severity.HIGH, "1 user(s) and the members of 1 group(s)"),
    (None, ["User"], Severity.HIGH, "was not read"),
    (True, ["User", "Something new"], Severity.HIGH, "not all of those who hold one could be read"),
    (True, ["User", "ServicePrincipal"], Severity.MEDIUM, "1 user(s) hold one"),
])
def test_who_can_sign_in_is_told_and_counts(required, assigned, severity, words):
    f = found(snapshot(required=required, assigned=assigned))
    assert f.severity is severity and words in f.description


def test_an_assignment_that_was_not_read_never_lowers():
    snap = snapshot(required=True, assigned=["User"])
    snap.app_assignments = None
    f = found(snap)
    assert f.severity is Severity.HIGH and f.evidence["assignment_required"] is None and "was not read" in f.description


@pytest.mark.parametrize("api, scope", [(GRAPH, "RoleManagement.ReadWrite.Directory"), (AZURE, "user_impersonation"), (EXCHANGE, "Exchange.Manage"),
                                        (SHAREPOINT, "AllSites.FullControl"), (GRAPH, "DeviceLocalCredential.Read.All")])
def test_few_administrators_are_not_a_smaller_risk(api, scope):
    """What the app takes is the rights of who signs in: a tool for three administrators is the worst case."""
    snap = snapshot(scope, api=api, required=True, assigned=["User"] * 3)
    assert found(snap).severity is Severity.HIGH
    consent(snap, "Mail.Read")
    assert found(snap).severity is Severity.HIGH


def test_a_mail_client_on_the_device_is_told_as_one():
    def client(app_id, scope="IMAP.AccessAsUser.All offline_access"):
        snap = snapshot(scope)
        next(sp for sp in snap.service_principals if sp["id"] == "sp-crm")["appId"] = app_id
        return found(snap)
    thunderbird = client("9E5F94BC-e8a4-4e73-b8be-63364c29d753")
    assert thunderbird.severity is Severity.MEDIUM and "runs on the user's device" in thunderbird.attack_path_context and thunderbird.evidence["device_mail_client"]
    assert "vendor's servers, a breach" not in thunderbird.attack_path_context
    assert client("e9a7fea1-1cc0-4cd9-a31b-9137ca5deedd").severity is Severity.HIGH  # eM Client: attackers can copy a compromised mailbox with it
    other = client("app-crm")
    assert other.severity is Severity.HIGH and "If it keeps them on the vendor's servers, a breach" in other.attack_path_context
    assert client("9e5f94bc-e8a4-4e73-b8be-63364c29d753", "Mail.Read Directory.AccessAsUser.All").severity is Severity.HIGH


def test_what_is_not_known_is_told_even_alone():
    payload = run_scan(snapshot("Tasks.Read"), now=NOW)
    told = [w for w in payload.metadata.collection_warnings if w.startswith("Consented for every user, and not judged:")]
    assert len(told) == 1 and "1 third-party app(s)" in told[0] and "app-crm" in told[0]
    assert not [w for w in run_scan(snapshot("openid User.Read"), now=NOW).metadata.collection_warnings if "not judged" in w]


@pytest.mark.parametrize("assigned", [["User"], []])
@pytest.mark.parametrize("nobody", [None, "", " ", 7])
def test_an_assignment_that_names_nobody_never_lowers(assigned, nobody):
    snap = snapshot(required=True, assigned=assigned)
    snap.app_assignments["sp-crm"].append({"principalId": nobody, "principalType": "Group"})
    f = found(snap)
    assert f.severity is Severity.HIGH and "not all of those who hold one could be read" in f.description
    assert f.evidence["assignment_required"] is True and f.evidence["assigned_users"] is None and f.evidence["assigned_groups"] is None


def test_without_the_consents_the_rule_does_not_run():
    snap = snapshot()
    snap.delegated_permission_grants = None
    p = run_scan(snap, now=NOW)
    assert RULE not in p.metadata.rules_evaluated and not [f for f in p.findings if f.rule_id == RULE]


def test_a_disabled_app_and_the_consents_of_single_users_are_told():
    snap = snapshot(enabled=False)
    consent(snap, "Mail.Read", user="u-1")
    f = found(snap)
    assert "nobody can sign in to it until" in f.description and "every user of the tenant can" not in f.description
    assert "disabled" in f.attack_path_context and f.evidence["users_with_own_consent"] == 1 and "consent of their own to this app: 1." in f.remediation_cli


def test_the_commands_are_held_and_only_take_away():
    snap = snapshot("openid User.Read Mail.Read Tasks.Read")
    consent(snap, "AllSites.Read", api=SHAREPOINT, gid="g-spo")
    lines = found(snap).remediation_cli.splitlines()
    assert all(line.startswith("#") for line in lines) and not any(BLOCKED in line for line in lines)
    commands = [line[2:] for line in lines if line.startswith("# az ")]
    assert commands[0].endswith("""--body '{"scope":"openid User.Read"}'""") and "PATCH" in commands[0]
    assert "DELETE" in commands[1] and "g-spo" in commands[1]
    assert commands[2].endswith("appRoleAssignmentRequired=true") and all(is_safe_held(c) for c in commands)


@pytest.mark.parametrize("body", [
    '{"scope":"Directory.ReadWrite.All"}', '{"scope":"openid Mail.Read"}', '{"scope":"openid","consentType":"AllPrincipals"}',
    '{"scope":""}', '{"scope":"User.ReadBasic.All"}', '{"scope":"https://graph.microsoft.com/v1.0/openid"}',
    '{"scope":"openid  profile"}', '{"scope":"openid\\u0020Mail.Read"}', "",
])
def test_a_changed_payload_cannot_have_a_permission_given(body):
    command = f"az rest --method PATCH --url https://graph.microsoft.com/v1.0/oauth2PermissionGrants/g-1 --body '{body}'"
    assert not is_safe_held(command) and safe_remediation("# " + command).startswith(BLOCKED)


def test_the_new_commands_are_never_live():
    for c in ("""az rest --method PATCH --url https://graph.microsoft.com/v1.0/oauth2PermissionGrants/g-1 --body '{"scope":"openid"}'""",
              "az ad sp update --id sp-1 --set appRoleAssignmentRequired=true"):
        assert is_safe_held(c) and not is_safe_live(c) and safe_remediation(c).startswith(BLOCKED)
    assert not is_safe_held("az ad sp update --id sp-1 --set appRoleAssignmentRequired=false")
    assert not is_safe_held("""az rest --method PATCH --url https://graph.microsoft.com/v1.0/servicePrincipals/g-1 --body '{"scope":"openid"}'""")


def test_hostile_text_stays_text(tmp_path):
    evil = "x\n az ad sp delete --id all #<script>`$(id)`"
    snap = snapshot("Mail.Read Mail.Read$(id) ';id;'", name=evil)
    consent(snap, "Files.Read.All <b>x</b>", gid="g'; az ad sp delete --id all #")
    payload = run_scan(snap, now=NOW)
    f = next(f for f in payload.findings if f.rule_id == RULE and f.entity_id == "sp-crm")
    assert all(line.startswith("#") for line in f.remediation_cli.splitlines()) and "$(" not in f.remediation_cli
    assert "$(" not in f.title
    write_pdf_report(ZetahScanPayload.model_validate_json(payload.model_dump_json()), tmp_path / "r.pdf")


def test_a_tampered_finding_does_not_break_the_view(tmp_path):
    data = json.loads(run_scan(snapshot(), now=NOW).model_dump_json())
    for f in data["findings"]:
        if f["rule_id"] == RULE:
            f["evidence"]["permissions"] = [None, 7, {"api": 1}, {"api": "<b>", "permission": "<i>", "severity": "HIGH"}]
    payload = ZetahScanPayload.model_validate(data)
    app = next(a for v in vendor_view(payload) for a in v.apps if a.entity.entity_id == "sp-crm")
    assert [p.permission for p in app.consented] == ["<i>"] and app.worst is Severity.HIGH
    write_pdf_report(payload, tmp_path / "r.pdf")


def test_the_same_consent_twice_is_told_once():
    snap = snapshot("Mail.Read Mail.Read")
    consent(snap, "Mail.Read")
    f = found(snap)
    assert f.title.count("Mail.Read") == 1 and len(f.evidence["permissions"]) == 2


@pytest.mark.parametrize("broken", [{"scope": None}, {"id": None}, {"id": "g-0", "scope": None}])
@pytest.mark.parametrize("missing", [True, False])
def test_a_consent_in_a_shape_graph_does_not_write_loses_no_scan(broken, missing):
    snap = snapshot("openid Mail.Read")
    consent(snap, "Files.Read.All")
    g = snap.delegated_permission_grants[-1]
    g.update(broken)
    if missing:
        for k in [k for k, v in broken.items() if v is None]:
            del g[k]
    f = found(snap)
    assert "Mail.Read" in f.title and all(is_safe_held(line[2:]) for line in f.remediation_cli.splitlines() if line.startswith("# az "))
    assert ("Files.Read.All" in f.title) is ("scope" not in broken) and "/unknown" not in f.remediation_cli


def test_two_spellings_are_one_permission():
    snap = snapshot("Mail.Read mail.read Tasks.Read")
    consent(snap, "tasks.read MAIL.READ")
    f = found(snap)
    assert "1 delegated permission(s) that open data or power" in f.description and f.evidence["permissions_not_judged_count"] == 1


def test_a_scan_of_a_version_without_the_rule_says_so(tmp_path, monkeypatch):
    with monkeypatch.context() as older:
        older.setattr(rules, "RULES", [r for r in rules.RULES if r.rule_id != RULE])
        payload = ZetahScanPayload.model_validate_json(run_scan(snapshot(), now=NOW).model_dump_json())
    assert RULE not in payload.metadata.rules_evaluated
    assert "was not judged in this scan" in summary_line(vendor_view(payload))
    write_pdf_report(payload, tmp_path / "r.pdf")
    text = " ".join(" ".join(page.extract_text() for page in PdfReader(tmp_path / "r.pdf").pages).split())
    assert "not in the version that made this scan" in text and "Not judged in this scan" in text
    assert "delegated consents not available" not in text


def test_a_vendor_with_a_thousand_apps_does_not_write_a_million_names():
    snap = snapshot()
    crm = next(sp for sp in snap.service_principals if sp["id"] == "sp-crm")
    snap.service_principals += [{**crm, "id": f"sp-{i}", "appId": f"app-{i}", "displayName": f"other {i:03}"} for i in range(60)]
    f = found(snap)
    assert len(f.evidence["other_apps_from_vendor"]) == 50 and f.evidence["other_apps_from_vendor_count"] == 60
    assert "other 049 and 10 more in this tenant" in f.attack_path_context and "other 050" not in f.attack_path_context
