"""Attacks on the delegated consents of AI clients (NHI-AGENT-006 and NHI-AGENT-008): a consent that opens mail, chats or files
and is not told, a finding that gets worse and reads the same, and a command that does not close the road."""

import re

import pytest

from test_consents import NOW, build_demo_snapshot, findings, grant, run_scan, scan_with

AI = "Nimbus AI Assistant"
GRAPH, EXCHANGE, SHAREPOINT = "Microsoft Graph", "Office 365 Exchange Online", "Office 365 SharePoint Online"


# NHI-PERM-005 judges each of these as mail, chats or files when it is consented for every user. One user is enough here: for an
# AI client every user who consents is a road to their data, and no other rule tells it
@pytest.mark.parametrize("api, scope", [
    (GRAPH, "IMAP.AccessAsUser.All"), (GRAPH, "POP.AccessAsUser.All"), (GRAPH, "EWS.AccessAsUser.All"), (GRAPH, "SMTP.Send"),
    (GRAPH, "MailboxSettings.ReadWrite"), (GRAPH, "MailboxItem.Read"), (GRAPH, "Chat.Read.All"), (GRAPH, "Chat.ReadWrite.All"),
    (GRAPH, "ChatMessage.Read"), (EXCHANGE, "EWS.AccessAsUser.All"), (EXCHANGE, "Mail.Read"), (SHAREPOINT, "AllSites.Read"),
])
def test_an_ai_client_with_mail_chats_or_files_is_told_by_whatever_name_and_api(api, scope):
    p = scan_with(lambda s: grant(s, AI, scope, user="u-1", resource=api))
    assert AI in findings(p, "NHI-AGENT-008"), f"{scope} on {api}: nothing says that this AI client can keep reading"


# an accepted risk opens again when the evidence says more: who gave the consent and the ids of the grants are left out there
@pytest.mark.parametrize("rule, first, second", [
    ("NHI-AGENT-008", "Mail.Read", "Files.Read.All"), ("NHI-AGENT-008", "Mail.Read", "Directory.AccessAsUser.All"),
    ("NHI-AGENT-006", "Mail.Read Mail.Send", "Files.Read.All"),
])
def test_a_permission_that_goes_from_one_user_to_everybody_changes_the_evidence(rule, first, second):
    def evidence(user):
        f = findings(scan_with(lambda s: grant(s, AI, first), lambda s: grant(s, AI, second, user=user, gid="g-2"),
                               lambda s: grant(s, AI, "Mail.Read", user="u-1", gid="g-3")), rule)[AI]
        return {k: v for k, v in f.evidence.items() if k not in ("user_ids", "grant_ids")}
    assert evidence("u-1") != evidence(None), f"{second} for one user or for the whole tenant: the evidence is the same"


def test_the_commands_close_the_road_and_leave_the_sign_in():
    give = [("openid offline_access User.Read", None), ("Mail.Read offline_access", None), ("files.read", "u-1"), ("Calendars.Read", "u-2"),
            ("Chat.ReadWrite User.Read", "u-3")]
    snap = build_demo_snapshot(NOW)
    snap.delegated_permission_grants = [grant(snap, AI, scope, user=user, gid=f"g-{n}") for n, (scope, user) in enumerate(give)]
    f = findings(run_scan(snap, now=NOW), "NHI-AGENT-008")[AI]
    gone = set(re.findall(r"^(?:# )?az rest --method DELETE --url \S+/oauth2PermissionGrants/(\S+)", f.remediation_cli, re.M))
    assert gone == {"g-1", "g-2", "g-4"}
    # the consent for every user is commented out: without it the app stops for the whole tenant
    assert re.findall(r"^az rest --method DELETE --url \S+/oauth2PermissionGrants/(\S+)", f.remediation_cli, re.M) == ["g-2", "g-4"]
    snap.delegated_permission_grants = [g for g in snap.delegated_permission_grants if g["id"] not in gone]
    assert AI not in findings(run_scan(snap, now=NOW), "NHI-AGENT-008")


@pytest.mark.parametrize("bad", ["x; az ad sp delete --id all\naz group delete -n x", "$(id)", "../applications/abc", "a?b=c&x", "a b"])
def test_the_id_of_a_consent_never_makes_a_live_command(bad):
    f = findings(scan_with(lambda s: grant(s, AI, "Mail.Read", gid=bad)), "NHI-AGENT-008")[AI]
    assert not [line for line in f.remediation_cli.splitlines() if line.strip() and not line.startswith("#")]
