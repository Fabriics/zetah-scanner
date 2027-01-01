"""What an AI agent can send with its own application permissions, and what only looks like it.

For a message in Teams, the tables of Microsoft's API list one application permission valid across the tenant, Teamwork.Migrate.All.
Chat.ReadWrite.All is not there, and ChannelMessage.Send exists only as a delegated permission. What is not counted is in the README."""

import pytest

from src.nhi_scanner import chains, rules
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from test_chains import NOW, add_app, chains as chains_of, grant, scan, secret, snap  # noqa: F401


def of(payload, rule_id, name="Helpdesk AI Agent"):
    return next((f for f in payload.findings if f.rule_id == rule_id and f.entity_name == name), None)


def agent_with(snap, *permissions):  # noqa: F811
    grant(snap, add_app(snap, "Helpdesk AI Agent"), *permissions)
    return scan(snap)


@pytest.mark.parametrize("permissions", (["Chat.ReadWrite.All"], ["Chat.ReadWrite.All", "Mail.Read", "Files.Read.All"]))
def test_changing_the_chats_is_not_sending(snap, permissions):  # noqa: F811
    found = agent_with(snap, *permissions)
    assert of(found, "NHI-AGENT-003") is None
    # it still changes the chats: that stays a problem, told for what it is
    acts = of(found, "NHI-AGENT-002")
    assert acts.evidence["action_permissions"] == ["Chat.ReadWrite.All"]
    assert acts.attack_path_context.endswith("tenant-wide rights. It can read and modify every Teams chat.")


def test_every_permission_to_act_says_what_it_allows(snap):  # noqa: F811
    f = of(agent_with(snap, *sorted(rules.AGENT_ACTION_PERMISSIONS)), "NHI-AGENT-002")
    assert f.attack_path_context.count("it can ") == len(rules.AGENT_ACTION_PERMISSIONS) - 1 and "can can" not in f.attack_path_context


def test_a_chat_that_an_agent_reads_still_counts_when_it_can_send_mail(snap):  # noqa: F811
    f = of(agent_with(snap, "Chat.ReadWrite.All", "Mail.Send"), "NHI-AGENT-003")
    assert (f.evidence["read_permissions"], f.evidence["egress_permissions"]) == (["Chat.ReadWrite.All"], ["Mail.Send"])
    assert "Chat.ReadWrite.All" not in f.remediation_cli and "Mail.Send" in f.remediation_cli


def test_no_chain_goes_out_through_teams(snap):  # noqa: F811
    agent = add_app(snap, "Helpdesk AI Agent")
    grant(snap, agent, "Mail.Read", "Chat.ReadWrite.All", "Application.ReadWrite.OwnedBy")
    admin = add_app(snap, "role-sync", owners=[agent])
    grant(snap, admin, "RoleManagement.ReadWrite.Directory")
    assert "Helpdesk AI Agent" not in chains_of(scan(snap))
    grant(snap, agent, "Mail.Send")
    assert "Helpdesk AI Agent" in chains_of(scan(snap))


def test_the_lists_hold_only_application_permissions_that_exist_and_send():
    for names in (rules.AGENT_EGRESS_PERMISSIONS, chains.EGRESS_PERMISSIONS):
        assert not {"Chat.ReadWrite.All", "ChannelMessage.Send"} & set(names) and "Mail.Send" in names
    assert "ChannelMessage.Send" not in rules.AGENT_ACTION_PERMISSIONS  # no application can hold it
    assert "ChannelMessage.Send" in rules.DELEGATED_EGRESS_SCOPES  # a user can
    assert "post" not in rules.HIGH_IMPACT_GRAPH_PERMISSIONS["Chat.ReadWrite.All"]


@pytest.mark.parametrize("permissions,limited", (
    (["Files.Read.All", "Mail.Send"], True), (["Mail.Read", "Mail.Send"], True),
    (["Files.Read.All", "RoleManagement.ReadWrite.Directory"], False)))
def test_the_limit_exchange_can_put_on_mail_is_said_to_be_unread(snap, permissions, limited):  # noqa: F811
    f = of(agent_with(snap, *permissions), "NHI-AGENT-003")
    assert ("policy in Exchange can limit which mailboxes" in f.attack_path_context) is limited


def test_the_demo_keeps_its_two_exfiltration_paths():
    found = run_scan(build_demo_snapshot(NOW), now=NOW).findings
    assert sum(f.rule_id == "NHI-AGENT-003" for f in found) == 2
