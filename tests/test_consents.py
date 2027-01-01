"""Delegated consents to AI clients: NHI-AGENT-006 (read and send) and NHI-AGENT-008 (access while users are offline)."""

from datetime import datetime, timezone

import pytest

from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import EntityType, SectionStatus, Severity

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)


def sp_id(snap, name):
    return next(sp["id"] for sp in snap.service_principals if sp["displayName"] == name)


def grant(snap, client, scope, user=None, resource="Microsoft Graph", gid=None):
    return {"id": gid or f"g-{client}-{user or 'all'}-{resource}", "clientId": sp_id(snap, client),
            "resourceId": sp_id(snap, resource), "consentType": "Principal" if user else "AllPrincipals",
            "principalId": user, "scope": scope}


def findings(payload, rule_id):
    return {f.entity_name: f for f in payload.findings if f.rule_id == rule_id}


def scan_with(*grants_of):
    snap = build_demo_snapshot(NOW)
    snap.delegated_permission_grants = [g(snap) for g in grants_of]
    return run_scan(snap, now=NOW)


@pytest.fixture(scope="module")
def demo():
    return run_scan(build_demo_snapshot(NOW), now=NOW)


def test_third_party_ai_client_with_read_and_send(demo):
    f = findings(demo, "NHI-AGENT-006")["Nimbus AI Assistant"]
    # consented by users for themselves (medium), one of them a Global Administrator (one level up)
    assert f.severity is Severity.HIGH
    assert (f.evidence["all_users"], f.evidence["user_count"]) == (False, 3)
    assert [(a["user"], a["roles"]) for a in f.evidence["admin_consenters"]] == [
        ("it-admin@demo-corp.example", ["Global Administrator"])]
    assert "acts with administrator rights" in f.attack_path_context
    assert f.evidence["read_scopes"] == ["Files.Read.All", "Mail.Read"]
    assert f.evidence["egress_scopes"] == ["Mail.Send"]
    assert f.evidence["external_app"] is True
    assert "third party" in f.attack_path_context
    # the Azure consent is not part of this path, so it is not revoked here
    assert len(f.evidence["grant_ids"]) == 3 and f.remediation_cli.count("--method DELETE") == 3


def test_offline_access_on_sensitive_scopes(demo):
    hits = findings(demo, "NHI-AGENT-008")
    nimbus = hits["Nimbus AI Assistant"]
    assert nimbus.severity is Severity.CRITICAL  # another organization's app (high), and an admin consented
    assert nimbus.evidence["user_count"] == 3  # the calendar-only user is not counted
    assert "Azure Resource Manager user_impersonation" in nimbus.evidence["scopes"]
    assert len(nimbus.evidence["grant_ids"]) == 4
    assert nimbus.evidence["offline_access_consented"] is True and "offline_access is among" in nimbus.description

    helpdesk = hits["Helpdesk Assistant"]
    assert helpdesk.severity is Severity.HIGH and helpdesk.evidence["all_users"] is True
    assert helpdesk.evidence["scopes"] == ["offline_access", "Sites.Read.All"]
    assert "Helpdesk Assistant" not in findings(demo, "NHI-AGENT-006")  # it reads, but cannot send


@pytest.mark.parametrize("user", [None, "u-1"])
@pytest.mark.parametrize("scope", ["Mail.Read", "openid mail.read", "Files.ReadWrite.All", "Mail.Send User.Read"])
def test_offline_access_does_not_have_to_be_in_the_consent(scope, user):
    """Microsoft: "If any delegated permission is granted, offline_access is implicitly granted"."""
    without = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", scope, user=user)), "NHI-AGENT-008")["Nimbus AI Assistant"]
    written = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", scope + " OFFLINE_ACCESS", user=user)), "NHI-AGENT-008")["Nimbus AI Assistant"]
    assert (without.severity, without.finding_id, without.remediation_cli) == (written.severity, written.finding_id, written.remediation_cli)
    assert "offline_access is not among" in without.description and "offline_access is among" in written.description
    # what the consent says stays as it is written: the permission that nobody gave is not in the list
    assert (without.evidence["offline_access_consented"], written.evidence["offline_access_consented"]) == (False, True)
    assert written.evidence["scopes"] == ["offline_access", *without.evidence["scopes"]]
    assert "is not known from here" in without.attack_path_context


@pytest.mark.parametrize("scope", ["openid profile email offline_access User.Read", "Calendars.Read", "", "offline_access", None])
def test_a_consent_that_opens_no_data_is_no_finding(scope):
    assert "Nimbus AI Assistant" not in findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", scope)), "NHI-AGENT-008")


@pytest.mark.parametrize("missing", [True, False])
def test_a_consent_without_an_id_does_not_take_the_scan_with_it(missing):
    snap = build_demo_snapshot(NOW)
    broken = grant(snap, "Nimbus AI Assistant", "Mail.Read Mail.Send", user="u-1") | {"id": None}
    if missing:
        del broken["id"]
    snap.delegated_permission_grants = [broken]
    p = run_scan(snap, now=NOW)
    for rule in ("NHI-AGENT-006", "NHI-AGENT-008"):
        f = findings(p, rule)["Nimbus AI Assistant"]
        assert f.evidence["user_count"] == 1 and f.evidence["grant_ids"] == [] and "oauth2PermissionGrants/" not in f.remediation_cli
        assert "# 1 more came without an id: read them again" in f.remediation_cli and "consented for 1 user" in f.description


@pytest.mark.parametrize("scope", ["Mail.Send", "Mail.Send offline_access"])
def test_a_disabled_app_renews_nothing_until_someone_enables_it(scope):
    snap = build_demo_snapshot(NOW)
    next(sp for sp in snap.service_principals if sp["displayName"] == "Nimbus AI Assistant")["accountEnabled"] = False
    snap.delegated_permission_grants = [grant(snap, "Nimbus AI Assistant", scope)]
    p = run_scan(snap, now=NOW)
    off = findings(p, "NHI-AGENT-008")["Nimbus AI Assistant"]
    assert "cannot be renewed until someone enables it" in off.description and "It can keep renewing" not in off.description
    assert "no token can be renewed" in off.attack_path_context
    assert "disabled" in findings(p, "NHI-PERM-005")["Nimbus AI Assistant"].attack_path_context  # the two say the same
    on = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", scope)), "NHI-AGENT-008")["Nimbus AI Assistant"]
    assert "It can keep renewing" in on.description and "disabled" not in on.description + on.attack_path_context


@pytest.mark.parametrize("api, scope, told", [
    ("Office 365 Exchange Online", "ews.accessasuser.all", "Office 365 Exchange Online ews.accessasuser.all"),
    ("Office 365 SharePoint Online", "AllSites.FullControl", "Office 365 SharePoint Online AllSites.FullControl"),
    ("Microsoft Graph", "Notes.Read", "Notes.Read"), ("Microsoft Graph", "Policy.ReadWrite.ConditionalAccess", "Policy.ReadWrite.ConditionalAccess"),
    ("Office 365 Exchange Online", "Calendars.Read", None), ("Office 365 SharePoint Online", "User.Read", None),
    ("Microsoft Graph", "Mail.ReadBasic", None), ("Microsoft Graph", "Files.ReadWrite.AppFolder", None), ("Microsoft Graph", "AllSites.Read", None),
    ("Microsoft Graph", "Calendars.ReadWrite", "Calendars.ReadWrite"),
])
def test_the_api_of_a_permission_counts(api, scope, told):
    f = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", scope, user="u-1", resource=api)), "NHI-AGENT-008").get("Nimbus AI Assistant")
    assert (f.evidence["scopes"] if f else None) == ([told] if told else None)


OWN_RIGHTS = "The administrative permissions among these give only what each user's own rights allow."


@pytest.mark.parametrize("api, scope, administrative", [
    ("Microsoft Graph", "Policy.ReadWrite.ConditionalAccess", True), ("Microsoft Graph", "Mail.Read BitlockerKey.Read.All", True),
    ("Windows Azure Service Management API", "user_impersonation", True), ("Office 365 Exchange Online", "Exchange.Manage", True),
    ("Microsoft Graph", "Mail.Read Calendars.ReadWrite", False), ("Office 365 SharePoint Online", "AllSites.Read", False),
])
def test_an_administrative_permission_promises_no_more_than_the_user_can_do(api, scope, administrative):
    """"the application can't access anything the signed-in user couldn't access" (learn.microsoft.com/graph/permissions-overview)"""
    f = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", scope, user="u-1", resource=api)), "NHI-AGENT-008")["Nimbus AI Assistant"]
    assert (OWN_RIGHTS in f.attack_path_context) is administrative
    assert "user's data" not in f.title + f.attack_path_context and "acts with each user's rights" in f.attack_path_context


def test_a_long_list_of_permissions_is_cut_in_the_text_and_whole_in_the_evidence():
    many = [f"Policy.ReadWrite.{chr(65 + n // 26)}{chr(65 + n % 26)}" for n in range(500)]
    f = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", " ".join(many)),
                           lambda s: grant(s, "Nimbus AI Assistant", "Mail.Read", user="u-1")), "NHI-AGENT-008")["Nimbus AI Assistant"]
    assert len(f.evidence["scopes"]) == 501 and len(f.evidence["scopes_for_all_users"]) == 500
    assert "and 481 more)" in f.description and "and 480 more) and for 1 user (the others)" in f.description and len(f.description) < 2500


@pytest.mark.parametrize("api, name, told", [
    ("Microsoft Graph", "MailboxSettings.ReadWrite", "MailboxSettings.ReadWrite"), ("Microsoft Graph", "Mail.Read", "Mail.Read"),
    ("Office 365 Exchange Online", "EWS.AccessAsUser.All", "Office 365 Exchange Online EWS.AccessAsUser.All"),
])
def test_a_permission_written_in_two_ways_is_one(api, name, told):
    for first, second in ((name, name.lower()), (name.lower(), name)):
        f = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", first, resource=api),
                               lambda s: grant(s, "Nimbus AI Assistant", second, user="u-3", resource=api)), "NHI-AGENT-008")["Nimbus AI Assistant"]
        assert f.evidence["scopes"] == f.evidence["scopes_for_all_users"] == [told]
        assert "the others" not in f.description


def test_the_spelling_of_another_app_changes_nothing_here():
    f = findings(scan_with(lambda s: grant(s, "Nimbus AI Assistant", "IMAP.AccessAsUser.All", user="u-1"),
                           lambda s: grant(s, "Helpdesk Assistant", "IMAP.ACCESSASUSER.ALL", user="u-1")), "NHI-AGENT-008")
    assert f["Nimbus AI Assistant"].evidence["scopes"] == ["IMAP.AccessAsUser.All"]
    assert f["Helpdesk Assistant"].evidence["scopes"] == ["IMAP.ACCESSASUSER.ALL"]


@pytest.mark.parametrize("without_id", [True, False])
def test_the_read_of_the_consents_can_be_copied_as_it_is(without_id):
    snap = build_demo_snapshot(NOW)
    many = [grant(snap, "Nimbus AI Assistant", "Mail.Read", user=f"u-{n}", gid=f"g{n:03}") for n in range(1 if without_id else 60)]
    if without_id:
        many[0]["id"] = None
    snap.delegated_permission_grants = many
    said = findings(run_scan(snap, now=NOW), "NHI-AGENT-008")["Nimbus AI Assistant"].remediation_cli
    url = f"https://graph.microsoft.com/v1.0/servicePrincipals/{sp_id(snap, 'Nimbus AI Assistant')}/oauth2PermissionGrants"
    assert [line.split("az rest --url ")[1] for line in said.splitlines() if "az rest --url " in line] == [url]


def test_the_evidence_says_which_permissions_are_for_every_user():
    p = scan_with(lambda s: grant(s, "Nimbus AI Assistant", "openid offline_access Mail.Read"),
                  lambda s: grant(s, "Nimbus AI Assistant", "Mail.Send Files.Read", user="u-1"))
    f8, f6 = (findings(p, r)["Nimbus AI Assistant"] for r in ("NHI-AGENT-008", "NHI-AGENT-006"))
    assert f8.evidence["scopes_for_all_users"] == f6.evidence["scopes_for_all_users"] == ["Mail.Read"]
    assert (f8.evidence["all_users"], f6.evidence["all_users"]) == (True, False)  # only that user has both


EVERYBODY = "consented by an administrator for every user of the tenant"


@pytest.mark.parametrize("rule", ["NHI-AGENT-006", "NHI-AGENT-008"])
@pytest.mark.parametrize("for_all, for_some, told", [
    ("Mail.Read Mail.Send", {}, EVERYBODY),
    ("Mail.Read Mail.Send", {"u-1": "User.Read", "u-2": "mail.read"}, EVERYBODY),  # they add nothing to what everybody has
    ("Mail.Read Mail.Send", {"u-1": "Files.Read", "u-2": "User.Read"}, f"{EVERYBODY} (Mail.Read, Mail.Send) and for 1 user (the others)"),
    ("Mail.Read", {"u-1": "Mail.Send", "u-2": "Mail.Send"}, f"{EVERYBODY} (Mail.Read) and for 2 users (the others)"),
    ("User.Read", {"u-1": "Mail.Read Mail.Send"}, "consented for 1 user"),
])
def test_the_text_says_for_whom_each_permission_is(rule, for_all, for_some, told):
    p = scan_with(lambda s: grant(s, "Nimbus AI Assistant", for_all),
                  *[lambda s, u=u, scope=scope: grant(s, "Nimbus AI Assistant", scope, user=u) for u, scope in for_some.items()])
    said = findings(p, rule)["Nimbus AI Assistant"].description
    assert f", {told}." in said and said.count("consented by") + said.count("consented for") == 1


def test_only_the_consents_that_open_data_are_revoked():
    p = scan_with(lambda s: grant(s, "Nimbus AI Assistant", "openid offline_access User.Read"),
                  lambda s: grant(s, "Nimbus AI Assistant", "Mail.Read", user="u-1"),
                  lambda s: grant(s, "Nimbus AI Assistant", "offline_access User.Read", user="u-2"))
    f = findings(p, "NHI-AGENT-008")["Nimbus AI Assistant"]
    assert f.evidence["user_ids"] == ["u-1"] and f.evidence["grant_ids"] == ["g-Nimbus AI Assistant-u-1-Microsoft Graph"]
    assert f.evidence["offline_access_consented"] is True  # for every user, so for this one too


def test_clients_that_are_not_ai_agents_are_recorded_not_judged(demo):
    payments = next(e for e in demo.entities
                    if e.display_name == "payments-api" and e.entity_type is EntityType.SERVICE_PRINCIPAL)
    assert [(d.resource, d.scope, d.all_users) for d in payments.record.delegated_permissions.items] == [
        ("Microsoft Graph", "User.Read", True)]
    assert not [f for f in demo.findings if f.entity_id == payments.entity_id and f.rule_id.startswith("NHI-AGENT")]


def test_tenant_wide_read_and_send_is_high():
    p = scan_with(lambda s: grant(s, "Nimbus AI Assistant", "Mail.Read Mail.Send"))
    f = findings(p, "NHI-AGENT-006")["Nimbus AI Assistant"]
    assert f.severity is Severity.HIGH and f.evidence["all_users"] is True
    assert "every user of the tenant" in f.description


def test_a_user_path_can_combine_tenant_and_personal_consents():
    p = scan_with(
        lambda s: grant(s, "Nimbus AI Assistant", "Mail.Read"),
        lambda s: grant(s, "Nimbus AI Assistant", "Mail.Send", user="u-1"),
        lambda s: grant(s, "Nimbus AI Assistant", "User.Read", user="u-2"),
    )
    f = findings(p, "NHI-AGENT-006")["Nimbus AI Assistant"]
    assert (f.evidence["all_users"], f.evidence["user_ids"]) == (False, ["u-1"])
    # both grants make the path; the other user's User.Read grant does not
    assert sorted(f.evidence["grant_ids"]) == ["g-Nimbus AI Assistant-all-Microsoft Graph",
                                               "g-Nimbus AI Assistant-u-1-Microsoft Graph"]


def test_scope_names_are_case_insensitive_and_other_apis_do_not_count():
    p = scan_with(lambda s: grant(s, "Nimbus AI Assistant", "mail.read MAIL.SEND", user="u-1"))
    assert findings(p, "NHI-AGENT-006")["Nimbus AI Assistant"].evidence["read_scopes"] == ["Mail.Read"]
    # same scope names on an API that is not Microsoft Graph
    p = scan_with(lambda s: grant(s, "Nimbus AI Assistant", "Mail.Read Mail.Send offline_access", user="u-1",
                                  resource="Acme Cloud Backup"))
    assert not findings(p, "NHI-AGENT-006") and not findings(p, "NHI-AGENT-008")


def test_admins_matter_only_when_they_are_on_the_path():
    snap = build_demo_snapshot(NOW)
    admin = next(iter(snap.consenting_user_roles))
    snap.delegated_permission_grants = [grant(snap, "Nimbus AI Assistant", "Mail.Read Mail.Send", user="u-1"),
                                        grant(snap, "Nimbus AI Assistant", "User.Read", user=admin)]
    f = findings(run_scan(snap, now=NOW), "NHI-AGENT-006")["Nimbus AI Assistant"]
    assert f.severity is Severity.MEDIUM and f.evidence["admin_consenters"] == []  # the admin only signed in


def test_roles_scoped_to_an_administrative_unit_do_not_count():
    snap = build_demo_snapshot(NOW)
    for assignments in snap.consenting_user_roles.values():
        for a in assignments:
            a["directoryScopeId"] = "/administrativeUnits/au-1"
    f = findings(run_scan(snap, now=NOW), "NHI-AGENT-006")["Nimbus AI Assistant"]
    assert f.severity is Severity.MEDIUM


def test_unread_roles_leave_the_findings_as_they_were():
    snap = build_demo_snapshot(NOW)
    snap.consenting_user_roles = None
    f = findings(run_scan(snap, now=NOW), "NHI-AGENT-006")["Nimbus AI Assistant"]
    assert f.severity is Severity.MEDIUM and f.evidence["admin_consenters"] == []


@pytest.mark.parametrize("owners, severity", [(["it-ops@demo-corp.example"], Severity.MEDIUM), ([], Severity.HIGH)])
def test_in_house_agent_severity_depends_on_its_owner(owners, severity):
    snap = build_demo_snapshot(NOW)
    for obj in snap.applications + snap.service_principals:
        if obj["displayName"] == "Helpdesk Assistant":
            obj["owners"] = [{"@odata.type": "#microsoft.graph.user", "id": o, "userPrincipalName": o} for o in owners]
    snap.delegated_permission_grants = [grant(snap, "Helpdesk Assistant", "offline_access Files.Read", user="u-1")]
    f = findings(run_scan(snap, now=NOW), "NHI-AGENT-008")["Helpdesk Assistant"]
    assert f.severity is severity and f.evidence["orphaned"] is (not owners)


def test_remediation_lists_at_most_fifty_grants_and_never_disables_the_app():
    p = scan_with(*[
        (lambda i: lambda s: grant(s, "Nimbus AI Assistant", "Mail.Read Mail.Send", user=f"u-{i:03}", gid=f"g{i:03}"))(i)
        for i in range(60)
    ])
    f = findings(p, "NHI-AGENT-006")["Nimbus AI Assistant"]
    assert f.evidence["user_count"] == 60 and len(f.evidence["user_ids"]) == 50
    live = [line for line in f.remediation_cli.splitlines() if not line.startswith("#")]
    assert len(live) == 50 and all("oauth2PermissionGrants/g0" in line for line in live)
    assert "...and 10 more" in f.remediation_cli
    assert "# az ad sp update" in f.remediation_cli and "accountEnabled=false" not in "\n".join(live)


def test_record_aggregates_consents_per_scope(demo):
    nimbus = next(e for e in demo.entities if e.display_name == "Nimbus AI Assistant").record.delegated_permissions
    assert nimbus.status is SectionStatus.READ and "own access" in nimbus.note
    by_scope = {(d.resource, d.scope): (d.all_users, d.user_count) for d in nimbus.items}
    assert by_scope[("Microsoft Graph", "offline_access")] == (False, 4)
    assert by_scope[("Microsoft Graph", "Files.Read.All")] == (False, 1)
    assert by_scope[("Windows Azure Service Management API", "user_impersonation")] == (False, 1)
    app = next(e for e in demo.entities
               if e.display_name == "Helpdesk Assistant" and e.entity_type is EntityType.APP_REGISTRATION)
    assert app.record.delegated_permissions.status is SectionStatus.NOT_APPLICABLE


EXO, SPO = "Office 365 Exchange Online", "Office 365 SharePoint Online"


def exfiltration(*consents, user="u-1"):
    grants = [(lambda s, r=resource, c=scope, i=i: grant(s, "Nimbus AI Assistant", c, user=user, resource=r, gid=f"g{i}"))
              for i, (resource, scope) in enumerate(consents)]
    return findings(scan_with(*grants), "NHI-AGENT-006").get("Nimbus AI Assistant")


@pytest.mark.parametrize("consents,read,send", [
    ([("Microsoft Graph", "IMAP.AccessAsUser.All SMTP.Send")], ["IMAP.AccessAsUser.All"], ["SMTP.Send"]),
    ([("Microsoft Graph", "ews.accessasuser.all")], ["ews.accessasuser.all"], ["ews.accessasuser.all"]),  # the whole mailbox, alone
    ([(EXO, "EAS.AccessAsUser.All")], [f"{EXO} EAS.AccessAsUser.All"], [f"{EXO} EAS.AccessAsUser.All"]),
    ([(EXO, "Mail.Read"), ("Microsoft Graph", "ChannelMessage.Send")], [f"{EXO} Mail.Read"], ["ChannelMessage.Send"]),
    ([(SPO, "AllSites.FullControl"), (EXO, "Mail.Send")], [f"{SPO} AllSites.FullControl"], [f"{EXO} Mail.Send"]),
    ([("Microsoft Graph", "OnlineMeetingTranscript.Read.All Mail.Send.Shared")], ["OnlineMeetingTranscript.Read.All"], ["Mail.Send.Shared"]),
    ([("Microsoft Graph", "Group-Conversation.ReadWrite.All")], *[["Group-Conversation.ReadWrite.All"]] * 2),
    ([("Microsoft Graph", "Mail.Read MailboxSettings.ReadWrite")], ["Mail.Read"], ["MailboxSettings.ReadWrite"]),
    ([("Microsoft Graph", "Group.ReadWrite.All")], *[["Group.ReadWrite.All"]] * 2),
    ([("Microsoft Graph", "Files.Read Group.ReadWrite.All")], ["Files.Read", "Group.ReadWrite.All"], ["Group.ReadWrite.All"]),
    ([("Microsoft Graph", "Group.Read.All Mail.Send")], ["Group.Read.All"], ["Mail.Send"]),
])
def test_every_way_to_read_and_send_is_told(consents, read, send):
    f = exfiltration(*consents)
    assert (f.evidence["read_scopes"], f.evidence["egress_scopes"]) == (read, send)
    assert f.severity is Severity.MEDIUM and exfiltration(*consents, user=None).severity is Severity.HIGH
    told = {"MailboxSettings.ReadWrite": f"reads that user's mail via {read[0]} and gets it out via {send[0]}, with a rule"}.get(send[0])
    both = f"sends it out via {send[0]}, which allows both"
    assert (told or (both if read == send else f"via {read[0]} and sends it out via {send[0]}")) in f.attack_path_context
    assert f.remediation_cli.count("--method DELETE") == len(consents)


@pytest.mark.parametrize("consents", [
    [("Microsoft Graph", "IMAP.AccessAsUser.All POP.AccessAsUser.All")],  # they only read
    [("Microsoft Graph", "Chat.ReadWrite.All")],  # Microsoft: "Does not allow sending messages"
    [("Microsoft Graph", "Mail.ReadWrite Files.ReadWrite.All Calendars.ReadWrite")],
    [("Microsoft Graph", "Calendars.Read Contacts.Read User.Read Mail.Send")],  # nothing that opens content
    [("Microsoft Graph", "Mail.ReadBasic SMTP.Send")],
    [(SPO, "Mail.Read Mail.Send")],  # not permissions of that API
    [("Azure Resource Manager", "Mail.Read"), ("Microsoft Graph", "Mail.Send")],
    [("Microsoft Graph", "Mail.ReadX Mail.Sendx")],
    [("Microsoft Graph", "Directory.AccessAsUser.All Mail.Send")],
    # a rule forwards mail, not files or chats
    *[[("Microsoft Graph", f"{n} MailboxSettings.ReadWrite")] for n in ("Files.Read.All", "Notes.Read", "Chat.Read", "Group.Read.All")],
])
def test_reading_without_sending_or_sending_without_reading_is_no_path(consents):
    snap = build_demo_snapshot(NOW)
    if not any(sp["displayName"] == "Azure Resource Manager" for sp in snap.service_principals):
        consents = [("Windows Azure Service Management API" if r == "Azure Resource Manager" else r, c) for r, c in consents]
    assert exfiltration(*consents) is None


def test_a_forwarding_rule_is_not_told_as_sending_mail():
    """Microsoft on MailboxSettings.ReadWrite: "Does not include permission to send mail". A rule still forwards it."""
    text = exfiltration(("Microsoft Graph", "Files.Read.All Mail.Read mailboxsettings.readwrite")).attack_path_context
    assert ("reads that user's mail via Mail.Read and gets it out via mailboxsettings.readwrite, with a rule that forwards what the user "
            "receives (outside the organization only where its outbound mail policy allows it).") in text
    both = exfiltration(("Microsoft Graph", "Mail.Read MailboxSettings.ReadWrite SMTP.Send")).attack_path_context
    assert "sends it out via SMTP.Send." in both


def test_two_permissions_are_told_when_there_are_two():
    text = exfiltration(("Microsoft Graph", "Notes.Read Group.ReadWrite.All")).attack_path_context
    assert "via Notes.Read and sends it out via Group.ReadWrite.All." in text


def test_exchange_web_services_are_told_last_and_as_ending():
    def told(*scopes):
        grants = [lambda s, c=c, i=i: grant(s, "Nimbus AI Assistant", c, user=f"u-{i}", gid=f"g{i}") for i, c in enumerate(scopes)]
        return findings(scan_with(*grants), "NHI-AGENT-006")["Nimbus AI Assistant"].attack_path_context
    ends = "for good on April 1, 2027"
    assert ends in told("EWS.AccessAsUser.All") and ends in told("Chat.Read ews.accessasuser.all")
    for live in (["EWS.AccessAsUser.All Mail.Read Mail.Send"], ["EWS.AccessAsUser.All", "Mail.Read Mail.Send"]):
        assert "via Mail.Read and sends it out via Mail.Send." in told(*live) and ends not in told(*live)
    # the other way can be one permission alone, or a mailbox rule: waiting for the end of Exchange Web Services would not close it
    for both in ("Group.ReadWrite.All", "Chat.ReadWrite", "EAS.AccessAsUser.All"):
        assert f"sends it out via {both}, which allows both." in told(f"EWS.AccessAsUser.All {both}")
    rule = "Mail.Read MailboxSettings.ReadWrite"
    for live in ([f"EWS.AccessAsUser.All {rule}"], ["EWS.AccessAsUser.All", rule]):
        assert "gets it out via MailboxSettings.ReadWrite, with a rule" in told(*live) and "EWS" not in told(*live)
    assert ends in told("EWS.AccessAsUser.All Mail.Send") and "News.Read" not in told("News.Read EWS.AccessAsUser.All")


def test_a_mailbox_rule_counts_only_with_the_mail():
    f = exfiltration(("Microsoft Graph", "Files.Read.All Mail.Send"), ("Microsoft Graph", "MailboxSettings.ReadWrite"), user=None)
    assert f.evidence["egress_scopes"] == ["Mail.Send"] and f.evidence["scopes_for_all_users"] == ["Files.Read.All", "Mail.Send"]
    assert f.evidence["grant_ids"] == ["g0"] and f.remediation_cli.count("--method DELETE") == 1


def test_the_path_told_is_one_that_a_single_user_opened():
    a = lambda s: grant(s, "Nimbus AI Assistant", "Chat.Read Mail.Send", user="u-1", gid="a")  # noqa: E731
    b = lambda s: grant(s, "Nimbus AI Assistant", "Files.Read ChannelMessage.Send", user="u-2", gid="b")  # noqa: E731
    f = findings(scan_with(a, b), "NHI-AGENT-006")["Nimbus AI Assistant"]
    assert f.evidence["read_scopes"] == ["Chat.Read", "Files.Read"] and f.evidence["egress_scopes"] == ["ChannelMessage.Send", "Mail.Send"]
    assert any(f"via {r} and sends it out via {e}." in f.attack_path_context for r, e in (("Chat.Read", "Mail.Send"), ("Files.Read", "ChannelMessage.Send")))


def test_a_disabled_app_has_no_open_path():
    def off(s):
        next(x for x in s.service_principals if x["displayName"] == "Nimbus AI Assistant")["accountEnabled"] = False
        return grant(s, "Nimbus AI Assistant", "Mail.Read Mail.Send")
    text = findings(scan_with(off), "NHI-AGENT-006")["Nimbus AI Assistant"].attack_path_context
    assert "The app is disabled, so Microsoft issues it no new tokens" in text
    assert "disabled" not in exfiltration(("Microsoft Graph", "Mail.Read Mail.Send")).attack_path_context


def test_what_006_judges_is_judged_by_008_too():
    from src.nhi_scanner import rules
    names = [f"{api}{n}" for api in ("", f"{EXO} ", f"{SPO} ") for n in (
        *rules.DELEGATED_READ_SCOPES, *rules.DELEGATED_EGRESS_SCOPES, "SMTP.Send", "MailboxSettings.ReadWrite", "EWS.AccessAsUser.All",
        "EAS.AccessAsUser.All", "full_access_as_user", "Group-Conversation.ReadWrite.All", "AllSites.Read", "MyFiles.Write", "Notes.Read")]
    names += ["Group.Read.All", "Group.ReadWrite.All"]
    judged = [n for n in names if rules._reads(n) or rules._sends(n) or "MailboxSettings" in n and "SharePoint" not in n]
    assert len(judged) > 30 and all(map(rules._opens_data, judged))
    assert all(rules._reads(n) for n in rules.DELEGATED_READ_SCOPES) and all(rules._sends(n) for n in rules.DELEGATED_EGRESS_SCOPES)
