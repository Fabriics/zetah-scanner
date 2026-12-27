"""Attacks on NHI-PERM-005: a vendor that stays out of the findings, and a severity lowered by what was not read."""

import pytest

from src.nhi_scanner.commands import is_safe_held
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import Severity

from test_vendor_consents import NOW, RULE, consent, found, snapshot

# Delegated permissions in Microsoft Graph's permissions reference that give the power of whoever signs in, as those already judged do
POWER = ["DelegatedPermissionGrant.ReadWrite.All", "User-PasswordProfile.ReadWrite.All", "PrivilegedAccess.ReadWrite.AzureAD",
         "PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup", "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
         "RoleManagementPolicy.ReadWrite.Directory"]


@pytest.mark.parametrize("scope", POWER)
def test_a_permission_that_gives_the_power_of_an_administrator_is_judged(scope):
    f = found(snapshot(scope))
    assert f and f.severity is Severity.HIGH


@pytest.mark.parametrize("api, scope", [("00000003-0000-0000-c000-000000000000", "DeviceLocalCredential.Read.All"),
                                        ("aaaaaaaa-0000-4000-8000-000000000001", "user_impersonation")])
def test_a_vendor_with_only_permissions_not_judged_is_told_somewhere(api, scope):
    """"Listed as not judged" must hold also when there is nothing else to report."""
    payload = run_scan(snapshot(scope, api=api), now=NOW)
    told = [f for f in payload.findings if f.rule_id == RULE and f.entity_id == "sp-crm"]
    assert told or any("not judged" in w for w in payload.metadata.collection_warnings)


@pytest.mark.parametrize("row", [{"principalId": None, "principalType": "Group"}, {"principalId": "p-9", "principalType": "NewKind"},
                                 {"principalId": "p-9", "principalType": None}])
def test_an_assignment_that_cannot_be_told_never_lowers(row):
    snap = snapshot(required=True, assigned=["User"])
    snap.app_assignments["sp-crm"].append(row)
    f = found(snap)
    assert f.severity is Severity.HIGH and "only they can sign in" not in f.description


def test_the_apps_of_one_vendor_do_not_multiply_each_other():
    def size(n):
        snap = snapshot()
        app, grant = next(sp for sp in snap.service_principals if sp["id"] == "sp-crm"), snap.delegated_permission_grants[0]
        snap.service_principals += [{**app, "id": f"sp-{i}", "appId": f"app-{i}", "displayName": f"Vendor app {i}"} for i in range(n)]
        snap.delegated_permission_grants += [{**grant, "id": f"gg-{i}", "clientId": f"sp-{i}"} for i in range(n)]
        return sum(len(f.model_dump_json()) for f in run_scan(snap, now=NOW).findings if f.rule_id == RULE)
    assert size(800) < 3 * size(400)


@pytest.mark.parametrize("tail", [
    """--body '{"scope":"openid"}' --body '{"scope":"Mail.Read"}'""", """--body='{"scope":"Mail.Read"}'""", """-b '{"scope":"Mail.Read"}'""",
    """--body '{"scope":"openid"}' --url https://graph.microsoft.com/v1.0/x""", """--body '{"scope":"openid\tMail.Read"}'""",
    """--body '{"scope":"User.ReadXBasic.All"}'""", "--body @f", """--body '{"scope":"openid"}' ; x""", """--body '{"scope":"openid"}' && x"""])
def test_a_consent_cannot_be_widened_around_the_filter(tail):
    assert not is_safe_held(f"az rest --method PATCH --url https://graph.microsoft.com/v1.0/oauth2PermissionGrants/g-1 {tail}")


def test_a_vendor_cannot_hide_by_case_or_by_splitting():
    snap = snapshot("openid")
    consent(snap, "FILES.READ.ALL")
    consent(snap, "mail.read")
    assert found(snap).evidence["permissions"][0]["severity"] == "HIGH" and len(found(snap).evidence["permissions"]) == 2
