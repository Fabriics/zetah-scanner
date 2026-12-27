"""Attacks on the audit trail and the kinds of sign-in that the scanner holds against."""

import copy
import itertools
import json
import re
import time
from datetime import timedelta

import pytest
from pypdf import PdfReader

from src.nhi_scanner import collector
from src.nhi_scanner.commands import is_safe_held, looks_held, safe_remediation
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import EntityType, SectionStatus
from src.nhi_scanner.pdf_report import write_pdf_report

from test_audit_trail import LOG, NOW, _collected, event, record, sp_id
from test_collector import APP_SP, _backend

CONSENT = "Consent to application"
SP = EntityType.SERVICE_PRINCIPAL
GITHUB = "https://token.actions.githubusercontent.com"


@pytest.mark.parametrize("over", [
    {"id": {"a": 1}}, {"activityDateTime": [1]}, {"initiatedBy": [1]}, {"initiatedBy": {"user": [1], "app": 5}}, {"targetResources": {"id": 1}},
    {"initiatedBy": {"user": {"id": {"x": 1}, "userPrincipalName": ["a"]}}}, {"targetResources": [{"id": [APP_SP], "type": "ServicePrincipal"}]}])
def test_an_event_of_another_shape_does_not_stop_the_scan(monkeypatch, over):
    snap, _ = _collected(monkeypatch, [event(APP_SP, **over)])
    assert snap.audit_events is not None and run_scan(snap).entities


@pytest.mark.parametrize("link", ["https://evil.example/v1.0/x", "http://graph.microsoft.com/v1.0/x", "https://graph.microsoft.com@evil.example/x", 7,
                                  f"https://graph.microsoft.com{LOG}?$skiptoken=again"])
def test_a_second_page_that_cannot_be_read_leaves_no_half_log(monkeypatch, link):
    _backend(monkeypatch)
    get = collector._Http.get

    def paged(self, url, params=None):
        if url == link or LOG in str(url):
            self._resolve(url)  # the real check on where a link may lead
            return {"value": [event(APP_SP)], "@odata.nextLink": link}
        return get(self, url, params)

    monkeypatch.setattr(collector._Http, "get", paged)
    snap = collector.collect()
    assert snap.audit_events is None and any(w.startswith("Who created each identity") for w in snap.warnings)
    assert "skiptoken" not in " ".join(snap.warnings)
    assert all(e.record.audit_trail.status is not SectionStatus.READ for e in run_scan(snap).entities)


def test_people_of_the_new_reads_are_only_in_their_sections(tmp_path):
    snap = build_demo_snapshot(NOW)
    for e in snap.audit_events:
        e["initiatedBy"] = {"user": {"id": "ZZid", "userPrincipalName": "ZZupn@x.example", "displayName": "ZZname"}, "app": {}}
    payload = run_scan(snap, now=NOW)
    data = json.loads(payload.model_dump_json())
    where = {f"record.{k}" for e in data["entities"] for k, v in e["record"].items() if "ZZ" in json.dumps(v)}
    where |= {k for e in data["entities"] for k, v in e.items() if k != "record" and "ZZ" in json.dumps(v)}
    where |= {k for k, v in data.items() if k != "entities" and "ZZ" in json.dumps(v)}
    assert where == {"record.audit_trail"}
    assert "ZZ" not in "".join(p.extract_text() for p in PdfReader(str(write_pdf_report(payload, tmp_path / "r.pdf"))).pages)


def test_a_flood_of_consents_hides_neither_the_creation_nor_an_administrator_and_costs_little():
    snap = build_demo_snapshot(NOW)
    target = sp_id(snap, "payments-api")
    admin = event(target, CONSENT, n=1, activityDateTime="2026-12-01T00:00:00Z")
    admin["targetResources"][0]["modifiedProperties"] = [{"displayName": "ConsentContext.IsAdminConsent", "newValue": '"True"'}]
    snap.audit_events = [event(target, activityDateTime="2026-11-30T00:00:00Z"), admin] + [event(target, CONSENT, n=i) for i in range(2, 60_000)]
    started = time.perf_counter()
    items = record(snap, "payments-api", EntityType.SERVICE_PRINCIPAL).audit_trail.items
    assert time.perf_counter() - started < 15
    assert [items[0].action.value, items[1].as_admin] == ["created", True]


@pytest.mark.parametrize("issuer", [
    GITHUB + "/evil", GITHUB + "/evil/x", GITHUB + ":443/evil", (GITHUB + "/evil").upper(), "https://token.actions.evil.ghe.com",
    "https://token.actions.evil.ghe.com/evil", " https://TOKEN.actions.Evil.ghe.com:443/ ", GITHUB + "?/evil", GITHUB + "#evil",
    GITHUB + "/'; evil; '", GITHUB + "/$(evil)", GITHUB + "\n/evil", GITHUB + ".evil.net", "https://token.actions.evil.ghe.com@evil.net", GITHUB + "\\@evil.net"])
def test_no_command_carries_what_the_tenant_wrote_in_the_issuer(issuer):
    for subject in (None, "repo:o/r:pull_request", "repo:o/r:ref:refs/heads/dev"):
        snap = build_demo_snapshot(NOW)
        app = next(a for a in snap.applications if a["displayName"] == "payments-api")
        snap.app_federated_credentials = {app["id"]: [{"id": "c1", "name": "trust", "issuer": issuer, "subject": subject, "audiences": ["api://x"]}]}
        snap.mi_federated_credentials = {}
        fixes = [f.remediation_cli for f in run_scan(snap, now=NOW).findings if f.rule_id == "NHI-SEC-006"]
        assert fixes
        for fix in fixes:
            commands = [line for line in fix.split("\n") if looks_held(line) or not line.startswith("#")]
            assert commands and not re.search("evil", "\n".join(commands), re.IGNORECASE)
            assert "[blocked" not in fix and safe_remediation(fix) == fix


@pytest.mark.parametrize("issuer", [
    "https://token.actions.evil.ghe.com", "https://token.actions.<ENTERPRISE>.ghe.com/evil", GITHUB + "/evil", GITHUB + ".", GITHUB + "\n", [GITHUB], None,
    "https://token.actions.<ENTERPRISE>.ghe.com@evil.net", "https://token.actions.<ENTERPRISE>.ghe.com.evil.net", "https://token.actions.<EVIL>.ghe.com"])
def test_an_edited_payload_cannot_choose_the_issuer(issuer):
    command = "az ad app federated-credential update --id a --federated-credential-id c --parameters '{}'"
    good = {"subject": "repo:<ORG>/<REPO>:environment:production"}
    assert is_safe_held(command.replace("{}", json.dumps({**good, "issuer": "https://token.actions.<ENTERPRISE>.ghe.com/<ENTERPRISE>"})))
    assert not is_safe_held(command.replace("{}", json.dumps({**good, "issuer": issuer})))


# ---------------------------------------------------------------- attacks that got through once

@pytest.fixture
def snap():
    return build_demo_snapshot(NOW)


def app_id(snap, name="payments-api"):
    return next(s["appId"] for s in snap.service_principals if s["displayName"] == name)


@pytest.mark.parametrize("value", [5, True, 1.5])
def test_properties_that_are_not_a_list_do_not_stop_the_scan(monkeypatch, value):
    e = event(APP_SP)
    e["targetResources"][0]["modifiedProperties"] = value
    snap, _ = _collected(monkeypatch, [e])
    assert snap.applications


def test_with_nameless_rows_no_kind_is_proven_absent(snap):
    # a row without an appId may be this app's: "never signed in" is not proven, and neither is "in none of these ways"
    del snap.signin_activity[app_id(snap)], snap.signin_kinds[app_id(snap)]
    snap.signin_nameless = 3
    assert record(snap, "payments-api", SP).activity.uses is None


def test_an_app_that_signed_in_did_it_in_some_way(snap):
    snap.signin_kinds[app_id(snap)] = {}
    activity = record(snap, "payments-api", SP).activity
    assert activity.last_sign_in and activity.uses is None


def test_an_app_with_a_recent_use_is_not_called_dormant(snap):
    old, new = ({"lastSignInDateTime": (NOW - timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ")} for d in (200, 1))
    row = {"appId": app_id(snap), "lastSignInActivity": old, "applicationAuthenticationClientSignInActivity": new}
    snap.signin_activity |= collector._sign_ins([row], [])[0]
    assert not [f for f in run_scan(snap, now=NOW).findings if f.rule_id == "NHI-DORM-001" and f.entity_name == "payments-api"]


def test_a_consent_said_both_ways_is_not_told_as_the_harmless_one(snap):
    target = sp_id(snap, "payments-api")
    e = event(target, CONSENT)
    e["targetResources"] = [{"id": target, "type": "ServicePrincipal", "modifiedProperties": [
        {"displayName": "ConsentContext.IsAdminConsent", "newValue": v}]} for v in ('"True"', '"False"')]
    snap.audit_events = [e]
    assert record(snap, "payments-api", SP).audit_trail.items[0].as_admin is not False


def test_two_events_with_one_id_do_not_hide_who_created_it(snap):
    target = sp_id(snap, "payments-api")
    made, consent = event(target), event(target, CONSENT, initiatedBy={"user": {"id": "u-2", "userPrincipalName": "other@x.example"}})
    consent["id"] = made["id"]
    snap.audit_events = [made, consent]
    trail = record(snap, "payments-api", SP).audit_trail
    assert "created" in [i.action.value for i in trail.items] or "more event(s)" in trail.note
