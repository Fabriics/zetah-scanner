"""What Microsoft answered in a shape that cannot be used must leave a word, also where no finding depends on it: "nobody created it" and
"no owner" are only true when every answer was read."""

import copy
from datetime import datetime, timezone

import pytest
from test_audit_trail import _collected
from test_collector import APP_SP, ROUTES, _backend

from src.nhi_scanner import collector, signins
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import Severity
from src.nhi_scanner.snapshot import SIGN_INS_NAMELESS, UNUSABLE

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
MISSING = object()
SOME = "2026-10-20T08:00:00Z"
SIGN_INS = "/beta/reports/servicePrincipalSignInActivities"
NOT_READ = "Who created each identity and who consented to it not read"


def _set(row, field, value):
    if value is MISSING:
        row.pop(field, None)
    else:
        row[field] = value


def _said(demo):
    return [w for w in run_scan(demo, now=NOW).metadata.collection_warnings if w.startswith(UNUSABLE)]


# ------------------------------------------------------------------------------------------ the tables of the snapshot

@pytest.mark.parametrize("value", [None, "", " ", 7, MISSING])
@pytest.mark.parametrize("table", ["applications", "service_principals"])
def test_a_credential_without_its_id_is_told(table, value):
    demo = build_demo_snapshot(NOW)
    row = next(r for r in getattr(demo, table) if r["passwordCredentials"])
    _set(row["passwordCredentials"][0], "keyId", value)
    assert "(passwordCredentials)" in "".join(_said(demo))


def test_an_application_without_the_list_of_its_owners_is_not_one_without_owners():
    demo = build_demo_snapshot(NOW)
    row = next(r for r in demo.applications if r["owners"])
    del row["owners"]
    payload = run_scan(demo, now=NOW)
    assert "(owners)" in "".join(payload.metadata.collection_warnings)
    record = next(e for e in payload.entities if e.entity_id == row["id"]).record
    assert "it may hold more" in record.owners.note


@pytest.mark.parametrize("table", ["app_federated_credentials", "mi_federated_credentials"])
@pytest.mark.parametrize("field, value", [
    ("id", None), ("id", ""), ("id", " "), ("id", 7), ("id", MISSING), ("subject", ""), ("subject", 7)])
def test_a_trust_without_its_id_or_with_an_empty_subject_is_told(table, field, value):
    demo = build_demo_snapshot(NOW)
    _set(next(rows for rows in getattr(demo, table).values() if rows)[0], field, value)
    assert f"({field})" in "".join(_said(demo))


@pytest.mark.parametrize("table", ["app_federated_credentials", "mi_federated_credentials"])
@pytest.mark.parametrize("value", [None, MISSING])
def test_a_flexible_trust_has_no_subject_and_is_not_told(table, value):
    demo = build_demo_snapshot(NOW)
    _set(next(rows for rows in getattr(demo, table).values() if rows)[0], "subject", value)
    assert not _said(demo)


def _only_github(table, subject):
    """The demo where every trust is GitHub's and no identity has another door: those of ``table`` have this subject, the others a good one."""
    demo = build_demo_snapshot(NOW)
    for other in ("app_federated_credentials", "mi_federated_credentials"):
        for rows in getattr(demo, other).values():
            for trust in rows:
                trust["issuer"] = "https://token.actions.githubusercontent.com"
                trust["subject"] = "repo:o/r:ref:refs/heads/main"  # a good one: it is in no finding
    for rows in getattr(demo, table).values():
        for trust in rows:
            _set(trust, "subject", subject)
    for row in (*demo.applications, *demo.service_principals):  # no other door, or the chain would start there
        row.update(passwordCredentials=[], keyCredentials=[], owners=[])
    return demo


@pytest.mark.parametrize("table", ["app_federated_credentials", "mi_federated_credentials"])
@pytest.mark.parametrize("value, lost", [("", True), (7, True), (None, False), (MISSING, False)])
def test_a_trust_that_lost_its_subject_is_not_called_flexible(table, value, lost):
    demo = _only_github(table, value)
    payload = run_scan(demo, now=NOW)
    loose = [f for f in payload.findings if f.rule_id == "NHI-SEC-006"]
    chains = [f for f in payload.findings if f.rule_id.startswith("NHI-CHAIN") and "GitHub" in f.model_dump_json()]
    assert loose and (chains or table == "mi_federated_credentials")  # no chain of the demo starts from a managed identity
    for f in (*loose, *chains):
        text = f.model_dump_json()
        assert ("flexible" in text or "matching expression" in text) is not lost and ("could not be read" in text) is lost, text
    assert all("look at it in the portal" in f.remediation_cli for f in loose) is lost


def test_the_proof_of_a_trust_without_its_subject_is_its_issuer():
    demo = _only_github("app_federated_credentials", "")
    chains = [f for f in run_scan(demo, now=NOW).findings if f.rule_id.startswith("NHI-CHAIN")]
    items = [p["item"] for f in chains for step in f.evidence["steps"] for p in step["proofs"] if "federated credential" in p["item"]]
    assert items and all(i.endswith(": issuer https://token.actions.githubusercontent.com") for i in items), items


def test_the_mark_of_a_lost_subject_is_not_believed_when_the_subject_is_there():
    demo = _only_github("app_federated_credentials", "repo:o/r:ref:refs/heads/main")
    for rows in demo.app_federated_credentials.values():
        for trust in rows:
            trust["zetah:subject_lost"] = True
    assert not [f for f in run_scan(demo, now=NOW).findings if f.rule_id == "NHI-SEC-006"]


@pytest.mark.parametrize("table", ["app_federated_credentials", "mi_federated_credentials"])
@pytest.mark.parametrize("text", ["x\naz ad app delete --id 1", "$(id)", "`id`", "a'; id; '", 'a"; id; "', "x\u2028id", "--help"])
def test_the_command_for_a_lost_subject_stays_a_comment(table, text):
    demo = _only_github(table, "")
    for rows in getattr(demo, table).values():
        for trust in rows:
            trust.update(name=text, id=text, audiences=[text])
            if "identity_id" in trust:
                trust["identity_id"] = f"/subscriptions/{text}/resourceGroups/{text}/providers/x/{text}"
    loose = [f for f in run_scan(demo, now=NOW).findings if f.rule_id == "NHI-SEC-006"]
    assert loose
    for f in loose:
        assert f.severity in (Severity.HIGH, Severity.CRITICAL)
        assert all(line.startswith("#") for line in f.remediation_cli.splitlines()), f.remediation_cli
        assert text not in f.remediation_cli


@pytest.mark.parametrize("value", [None, "", MISSING])
def test_an_entra_role_that_does_not_say_where_it_holds_is_told(value):
    demo = build_demo_snapshot(NOW)
    _set(demo.directory_role_assignments[0], "directoryScopeId", value)
    assert "(directoryScopeId)" in "".join(_said(demo))
    demo.directory_role_assignments[0]["appScopeId"] = "/app"  # it counts for the whole tenant all the same
    assert "(directoryScopeId)" in "".join(_said(demo))


@pytest.mark.parametrize("value", [None, "", " ", 7, "Everybody", "allprincipals", MISSING])
def test_a_consent_that_does_not_say_for_whom_is_told(value):
    demo = build_demo_snapshot(NOW)
    grant = next(g for g in demo.delegated_permission_grants if g["consentType"] == "Principal")
    _set(grant, "consentType", value)
    assert "(consentType)" in "".join(_said(demo))


@pytest.mark.parametrize("names", [["isExplicit=False", ""], ["isExplicit=False", " "], ["isExplicit=False", "\u00a0", "x"]])
def test_a_name_of_a_managed_identity_that_came_empty_is_told(names):
    demo = build_demo_snapshot(NOW)
    next(s for s in demo.service_principals if s["servicePrincipalType"] == "ManagedIdentity")["alternativeNames"] = names
    assert "1 value(s) treated as missing (alternativeNames)" in "".join(_said(demo))


@pytest.mark.parametrize("value", [7, "ab", None, [1], ["displayName"], {"a": 1}])
def test_a_mark_of_the_scanner_in_the_answer_of_microsoft_does_not_stop_the_scan(value):
    demo = build_demo_snapshot(NOW)
    row = next(r for r in demo.applications if r["passwordCredentials"])
    row["zetah:secrets_lost"] = value
    row["passwordCredentials"][0]["endDateTime"] = 7
    assert "(passwordCredentials)" in "".join(_said(demo))


def test_an_ai_account_without_its_location_does_not_say_none():
    demo = build_demo_snapshot(NOW)
    demo.ai_accounts[0]["location"] = " "
    said = [e.record.profile.description for e in run_scan(demo, now=NOW).entities if e.entity_id.startswith(demo.ai_accounts[0]["id"])]
    assert said and not any("None" in s for s in said)


# ------------------------------------------------------------------------------------------ what the collector reads

def _scan(monkeypatch, routes):
    _backend(monkeypatch, routes=routes, signin_readable=SIGN_INS in routes)
    return run_scan(collector.collect())


@pytest.mark.parametrize("value", [None, "", 7, MISSING, " "])
def test_a_directory_role_without_a_name_is_told(monkeypatch, value):
    definitions = "/v1.0/roleManagement/directory/roleDefinitions"
    rows = copy.deepcopy(ROUTES[definitions])
    _set(rows["value"][0], "displayName", value)
    warnings = _scan(monkeypatch, {definitions: rows}).metadata.collection_warnings
    assert any(w.startswith(f"{UNUSABLE} Entra role definitions: ") and "(displayName)" in w for w in warnings)


@pytest.mark.parametrize("app_id", [" ", "\u00a0", "", None, 7])
def test_a_sign_in_of_an_app_named_with_spaces_is_of_nobody(monkeypatch, app_id):
    report = {SIGN_INS: {"value": [
        {"appId": "app-1", "lastSignInActivity": {"lastSignInDateTime": SOME}}, {"appId": app_id, "lastSignInActivity": {"lastSignInDateTime": SOME}}]}}
    assert any(w.startswith(f"{SIGN_INS_NAMELESS}: 1 ") for w in _scan(monkeypatch, report).metadata.collection_warnings)


@pytest.mark.parametrize("activity, told", [(7, True), ([1], True), ("x", True), ("", True), (None, False), (MISSING, False), ({}, False)])
def test_a_use_of_a_credential_that_cannot_be_read_is_not_no_use(activity, told):
    row = {"id": "r", "servicePrincipalObjectId": APP_SP, "keyId": "k"}
    _set(row, "signInActivity", activity)
    assert signins.credential_report([row], NOW, {})[1] == int(told)


def _event(**changes):
    event = {"id": "e", "activityDisplayName": "Add service principal", "activityDateTime": SOME, "result": "success",
             "targetResources": [{"id": APP_SP, "type": "ServicePrincipal", "modifiedProperties": []}],
             "initiatedBy": {"user": {"id": "u", "userPrincipalName": "a@b.example"}, "app": None}}
    for field, value in changes.items():
        _set(event, field, value)
    return event


def _audit(monkeypatch, *events):
    _collected(monkeypatch, [])
    get = collector._Http.get
    monkeypatch.setattr(collector._Http, "get", lambda self, url, params=None: {"value": list(events)}
                        if "'Add service principal'" in (params or {}).get("$filter", "") else get(self, url, params))
    payload = run_scan(collector.collect())
    told = [w for w in payload.metadata.collection_warnings if w.startswith(NOT_READ)]
    return told, next(e for e in payload.entities if e.entity_id == APP_SP).record.audit_trail


TARGET = {"id": APP_SP, "type": "ServicePrincipal"}


@pytest.mark.parametrize("changes", [
    *({"result": v} for v in (None, "", 7, "succes", MISSING)),
    {"result": "timeout"}, {"result": "unknownFutureValue"},
    *({"activityDisplayName": v} for v in (None, "", " ", 7, MISSING, "add service principal", "Add service principal ")),
    *({"targetResources": v} for v in (None, [], 7, "x", {}, [7], [None], [{}], MISSING)),
    *({"targetResources": [{**TARGET, "id": v}]} for v in (None, "", " ", 7)),
    *({"targetResources": [{**TARGET, "type": v}]} for v in (None, "", " ", 7, "serviceprincipal", "unknownFutureValue", "User")),
    {"targetResources": [{"id": None, "type": "Other"}, 7]},
])
def test_an_event_of_the_log_that_cannot_be_placed_is_told(monkeypatch, changes):
    told, trail = _audit(monkeypatch, _event(**changes))
    assert len(told) == 1 and " 1 event(s)" in told[0], told
    assert trail.total == 0 and "could not be used" in trail.note


@pytest.mark.parametrize("changes", [
    {}, {"result": "failure"}, {"activityDisplayName": "Update service principal"},
    {"result": "failure", "targetResources": []},  # nothing was created
    {"targetResources": [{**TARGET, "id": "deleted-since"}]},
    {"targetResources": [TARGET, {"id": None, "type": "Other"}]},
    {"targetResources": [TARGET, 7, {**TARGET, "id": None}]},  # it says enough
    {"initiatedBy": None},
])
def test_an_event_that_says_what_it_is_about_is_not_told(monkeypatch, changes):
    told, trail = _audit(monkeypatch, _event(**changes))
    assert not told and "could not be used" not in trail.note


def test_an_event_in_the_record_is_not_counted_among_the_lost(monkeypatch):
    told, trail = _audit(monkeypatch, _event(targetResources=[TARGET, 7]), _event(id="f", result=7), _event(id="g", result=7))
    assert " 2 event(s)" in told[0] and trail.total == 1


def test_a_lost_event_says_nothing_of_the_tenant(monkeypatch):
    told, _ = _audit(monkeypatch, _event(result="<img src=x>\u202e", id="secret-name"))
    assert told and "img" not in told[0] and "secret" not in told[0]
