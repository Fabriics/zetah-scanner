"""Workload identity federation: federated credentials in the record, and NHI-SEC-006 on loose GitHub trusts."""

from datetime import datetime, timezone

import pytest
from pypdf import PdfReader

from src.nhi_scanner import collector
from src.nhi_scanner.commands import safe_remediation
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import EntityType, SectionStatus, Severity
from src.nhi_scanner.pdf_report import write_pdf_report
from src.nhi_scanner.rules import github_subject_risk, imitates_github, is_github_issuer

from test_collector import _backend

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def demo():
    return run_scan(build_demo_snapshot(NOW), now=NOW)


def finding(payload, name):
    return next((f for f in payload.findings if f.rule_id == "NHI-SEC-006" and f.entity_name == name), None)


def record(payload, name, etype):
    return next(e for e in payload.entities if e.display_name == name and e.entity_type is etype).record


@pytest.mark.parametrize("subject, severity", [
    ("repo:org/app:pull_request", Severity.HIGH),
    ("repo:org/app", Severity.HIGH),
    (None, Severity.HIGH),
    ("repo:org/app:environment:production", Severity.MEDIUM),
    ("repo:org/app:ref:refs/heads/feature-x", Severity.MEDIUM),
    ("repo:org/app:ref:refs/tags/v1.0", Severity.MEDIUM),
    ("repository_owner_id:1234:repository_id:5678", Severity.MEDIUM),
    ("repo:org/app:ref:refs/heads/main", None),
    ("repo:org/app:ref:refs/heads/master", None),
])
def test_github_subjects_are_judged_by_how_much_they_admit(subject, severity):
    risk = github_subject_risk(subject)
    assert (risk[0] if risk else None) is severity


def test_demo_findings_and_escalation_on_privileged_identities(demo):
    ci = finding(demo, "ci-deploy-pipeline")
    assert ci.severity is Severity.CRITICAL and ci.evidence["privileged"] is True  # pull_request on an Azure admin
    assert [c["subject"] for c in ci.evidence["credentials"]] == ["repo:demo-corp/infra:pull_request"]  # main is fine
    ida = finding(demo, "Identity Automation")
    assert ida.severity is Severity.HIGH  # an environment, raised one level by Privileged Role Administrator
    poc = finding(demo, "marketing-analytics-poc")
    assert poc.severity is Severity.HIGH and "flexible" in poc.description
    mi = finding(demo, "id-foundry-research-agent")
    assert mi.severity is Severity.MEDIUM and "--identity-name id-foundry-research-agent --resource-group rg-ai" in mi.remediation_cli
    assert finding(demo, "payments-api") is None and finding(demo, "id-aks-workload") is None


def test_remediation_never_runs_by_itself(demo):
    for f in demo.findings:
        if f.rule_id == "NHI-SEC-006":
            assert all(line.startswith("#") for line in f.remediation_cli.splitlines()), f.entity_name
    poc = finding(demo, "marketing-analytics-poc").remediation_cli
    assert "federated-credential create" in poc and "federated-credential delete" in poc  # flexible: replace it


def test_the_record_shows_every_trust_and_where_it_lives(demo):
    app = record(demo, "payments-api", EntityType.APP_REGISTRATION).federated_credentials
    sp = record(demo, "payments-api", EntityType.SERVICE_PRINCIPAL).federated_credentials
    assert app.status is SectionStatus.READ and [f.subject for f in app.items] == ["repo:demo-corp/payments:ref:refs/heads/main"]
    assert sp.items == app.items and sp.items[0].held_on == "application"
    aks = record(demo, "id-aks-workload", EntityType.MANAGED_IDENTITY).federated_credentials
    assert aks.items[0].issuer.startswith("https://oidc.prod-aks") and aks.items[0].held_on == "managed_identity"
    func = record(demo, "func-invoice-processor", EntityType.MANAGED_IDENTITY).federated_credentials
    assert func.status is SectionStatus.NOT_APPLICABLE  # system-assigned
    ext = next(e for e in demo.entities if e.display_name == "Acme Cloud Backup").record.federated_credentials
    assert ext.status is SectionStatus.NOT_APPLICABLE
    agent = record(demo, "Procurement Agent", EntityType.AI_AGENT).federated_credentials
    assert agent.status is SectionStatus.NOT_READ and "blueprint" in agent.note


def test_unread_credentials_are_unknown_and_skip_the_rule():
    snap = build_demo_snapshot(NOW)
    snap.app_federated_credentials = snap.mi_federated_credentials = None
    p = run_scan(snap, now=NOW)
    assert "NHI-SEC-006" not in p.metadata.rules_evaluated
    assert record(p, "payments-api", EntityType.APP_REGISTRATION).federated_credentials.status is SectionStatus.NOT_READ
    snap = build_demo_snapshot(NOW)
    snap.mi_federated_credentials = None  # apps read, Azure not: the rule still runs on app registrations
    p = run_scan(snap, now=NOW)
    assert "NHI-SEC-006" in p.metadata.rules_evaluated and finding(p, "id-foundry-research-agent") is None


SUB = "sub-1"
MI_ID = f"/subscriptions/{SUB}/resourceGroups/rg-ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-deployer"
ARM_ROUTES = {
    "/subscriptions": {"value": [{"subscriptionId": SUB}]},
    f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions": {"value": []},
    f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments": {"value": []},
    f"/subscriptions/{SUB}/providers/Microsoft.ManagedIdentity/userAssignedIdentities": {"value": [
        {"id": MI_ID, "name": "id-deployer", "properties": {"principalId": "mi-sp-1", "clientId": "mi-app-1"}}]},
    f"{MI_ID}/federatedIdentityCredentials": {"value": [
        {"id": f"{MI_ID}/federatedIdentityCredentials/gh", "name": "gh", "properties": {
            "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:contoso/deploy:pull_request",
            "audiences": ["api://AzureADTokenExchange"]}}]},
}


def test_collector_reads_app_and_managed_identity_trusts(monkeypatch):
    _backend(monkeypatch, routes=ARM_ROUTES)
    snap = collector.collect()
    assert [f["subject"] for f in snap.app_federated_credentials["app-obj-1"]] == ["repo:contoso/etl:pull_request"]
    [mi] = snap.mi_federated_credentials["mi-sp-1"]
    assert (mi["name"], mi["subject"], mi["identity_id"]) == ("gh", "repo:contoso/deploy:pull_request", MI_ID)
    assert {collector.SRC_FEDERATED_APPS, collector.SRC_FEDERATED_MI} <= set(snap.read_at)
    assert finding(run_scan(snap), "etl-runner").severity is Severity.CRITICAL  # Application.ReadWrite.All holder


def test_unreadable_app_trusts_are_a_warning(monkeypatch):
    _backend(monkeypatch, forbidden=("/federatedIdentityCredentials",))
    snap = collector.collect()
    assert snap.app_federated_credentials is None
    assert any("Federated credentials of app registrations not read" in w for w in snap.warnings)


GH = "https://token.actions.githubusercontent.com"


@pytest.mark.parametrize("issuer, github, imitation", [
    (GH, True, False),
    (f"{GH}/contoso", True, False),  # an enterprise's own issuer
    (f"{GH}/", True, False),
    (f"{GH}.attacker.example", False, True),
    (f"{GH}.attacker.example/contoso", False, True),
    (f"{GH}@attacker.example", False, True),
    (f"{GH}:443@attacker.example/", False, True),
    (f"{GH}\\@attacker.example", False, True),
    (f"{GH}-ci.example", False, True),
    (f"{GH}\n", True, False), (f"{GH}?x=1", True, False),  # GitHub's host, oddly written: shown with a doubt, never left out
    ("https://token.actions.octocorp.ghe.com", True, False),  # enterprise with data residency
    ("https://token.actions.octocorp.ghe.com/octocorp", True, False),
    ("https://token.actions.octocorp.ghe.com.attacker.example", False, True),
    (f"{GH}:443", True, False), (f"{GH}:443/", True, False), (f"{GH}.", True, False), (f"{GH}.:443", True, False),
    (f"{GH}@", True, False),  # names no host at all, but nothing else either
    ("https://token.actions.a.b.ghe.com", False, False),
    ("https://token.actions.githubu\u017fercontent.com", False, False),  # a long s is not an s
    (f"{GH.upper().replace('HTTPS', 'https')}.attacker.example", False, True),
    ("http://token.actions.githubusercontent.com", False, False),
    ("https://oidc.prod-aks.azure.com/x", False, False),
    ("", False, False), (None, False, False), (7, False, False), (["x"], False, False),
])
def test_only_githubs_own_host_is_github(issuer, github, imitation):
    assert (is_github_issuer(issuer), imitates_github(issuer)) == (github, imitation)


def _with_issuer(issuer, subject="repo:demo-corp/payments:ref:refs/heads/main", name="payments-api"):
    snap = build_demo_snapshot(NOW)
    app = next(a for a in snap.applications if a["displayName"] == name)
    snap.app_federated_credentials[app["id"]] = [
        {"id": "fic-x", "name": "github", "issuer": issuer, "subject": subject, "audiences": ["api://AzureADTokenExchange"]}]
    app["passwordCredentials"] = []  # GitHub is the only door left
    return run_scan(snap, now=NOW)


def test_an_issuer_that_imitates_github_is_reported_even_on_the_main_branch():
    assert finding(_with_issuer(GH), "payments-api") is None  # GitHub, bound to main: fine
    f = finding(_with_issuer(f"{GH}.attacker.example"), "payments-api")
    assert f.severity is Severity.HIGH and "imitate GitHub" in f.title and "attacker.example" in f.description
    privileged = finding(_with_issuer(f"{GH}.attacker.example", name="ci-deploy-pipeline"), "ci-deploy-pipeline")
    assert privileged.severity is Severity.CRITICAL
    assert "GitHub Actions can sign in" not in f.title  # it is not GitHub that signs in
    assert "federated-credential delete" in f.remediation_cli and "update" not in f.remediation_cli
    assert all(line.startswith("#") for line in f.remediation_cli.splitlines())


def test_the_owner_of_a_long_imitation_is_not_cut_away():
    f = finding(_with_issuer(f"{GH}.{'a' * 60}.{'b' * 60}.evil.example"), "payments-api")
    assert ".evil.example'" in f.description


def test_the_pdf_does_not_advise_to_bind_an_imitation(tmp_path):
    p = _with_issuer(f"{GH}.attacker.example")
    p = p.model_copy(update={"findings": [finding(p, "payments-api")]})
    text = " ".join(" ".join(x.extract_text() for x in PdfReader(str(write_pdf_report(p, tmp_path / "r.pdf"))).pages).split())
    assert "emove a trust in an issuer that is not GitHub's" in text


def test_an_imitation_on_a_managed_identity_is_removed_there():
    snap = build_demo_snapshot(NOW)
    sid = next(s["id"] for s in snap.service_principals if s["displayName"] == "id-foundry-research-agent")
    snap.mi_federated_credentials[sid][0]["issuer"] = f"{GH}.attacker.example"
    fix = finding(run_scan(snap, now=NOW), "id-foundry-research-agent").remediation_cli
    assert "# az identity federated-credential delete --name" in fix and "Azure activity log" in fix
    assert "--resource-group rg-ai --subscription 00000000-0000-4000-8000-0000000000a1" in fix


@pytest.mark.parametrize("written, copied", [
    ("https://token.actions.octocorp.ghe.com/octocorp", "https://token.actions.<ENTERPRISE>.ghe.com/<ENTERPRISE>"),
    (f"{GH}:443/contoso/", f"{GH}/<ENTERPRISE>"), (f"{GH}.", GH), (f"{GH}?x='; id; '", GH), (f"{GH}/'; id; '", f"{GH}/<ENTERPRISE>"),
    (f"{GH}/", GH), ("HTTPS://Token.Actions.GitHubUserContent.com", GH)])
def test_the_replacement_of_a_flexible_credential_keeps_its_issuer_well_written(written, copied):
    assert f'"issuer":"{copied}"' in finding(_with_issuer(written, None), "payments-api").remediation_cli


@pytest.mark.parametrize("issuer, rewritten", [
    ("https://token.actions.evil.ghe.com", "https://token.actions.<ENTERPRISE>.ghe.com"), (f"{GH}/evil", f"{GH}/<ENTERPRISE>"), (GH, None)])
def test_a_narrower_subject_does_not_leave_somebody_elses_enterprise_trusted(issuer, rewritten):
    # an update keeps the issuer it does not name, and on their own ghe.com anybody can have a repository with your names
    snap = build_demo_snapshot(NOW)
    sid = next(s["id"] for s in snap.service_principals if s["displayName"] == "id-foundry-research-agent")
    snap.mi_federated_credentials[sid][0] |= {"issuer": issuer, "subject": "repo:demo-corp/x:pull_request"}
    app = finding(_with_issuer(issuer, "repo:demo-corp/payments:pull_request"), "payments-api").remediation_cli
    identity = finding(run_scan(snap, now=NOW), "id-foundry-research-agent").remediation_cli
    assert (f'"issuer":"{rewritten}"' in app and f'--issuer "{rewritten}"' in identity) if rewritten else "issuer" not in app + identity
    for fix in (app, identity):
        assert "evil" not in fix and "blocked" not in fix and ("# ENTERPRISE is the name of your own" in fix) is bool(rewritten)
        assert safe_remediation(fix) == fix


def _chains(issuer, subject="repo:demo-corp/infra:pull_request"):
    p = _with_issuer(issuer, subject, "ci-deploy-pipeline")
    return {f.rule_id: f for f in p.findings if f.rule_id.startswith("NHI-CHAIN") and f.entity_name == "ci-deploy-pipeline"}


@pytest.mark.parametrize("odd", [f"{GH}/", GH.replace("https", "HTTPS"), GH.replace("token", "Token"), f"{GH}/a/../b", f"{GH}:443", f"{GH}."])
def test_an_issuer_not_written_as_github_writes_it_makes_the_chain_only_possible(odd):
    exact, doubtful = _chains(GH), _chains(odd)
    assert exact and exact.keys() == doubtful.keys()
    for rule_id, f in exact.items():
        assert f.evidence["proven"] is True and doubtful[rule_id].evidence["proven"] is False
        assert "not written as GitHub" in str(doubtful[rule_id].evidence["steps"][0])
        assert doubtful[rule_id].severity.rank < f.severity.rank
    assert "Entra may refuse the token" in finding(
        _with_issuer(odd, "repo:demo-corp/infra:pull_request", "ci-deploy-pipeline"), "ci-deploy-pipeline").description


@pytest.mark.parametrize("subject", ["repo:demo-corp/infra:pull_request", "repo:demo-corp/infra:ref:refs/heads/main", None])
def test_an_imitation_is_a_door_of_its_own_and_loses_no_chain(subject):
    github, fake = _chains(GH), _chains(f"{GH}.attacker.example", subject)
    assert github and github.keys() == fake.keys()
    for rule_id, f in fake.items():
        assert f.evidence["door"] == "foreign_issuer" and f.evidence["proven"] is True
        assert "First remove the trust that opens this chain" in f.remediation_cli.splitlines()[0]
        assert "First remove" not in github[rule_id].remediation_cli
        assert f.severity is github[rule_id].severity and "GitHub Actions" not in f.title
        assert "attacker.example" in f.evidence["steps"][0]["text"]
