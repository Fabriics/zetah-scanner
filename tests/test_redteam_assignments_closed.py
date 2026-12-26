"""Attacks on who is assigned to an app and on the GitHub issuer check that once worked: each test was red until its flaw
was fixed."""

import json
import re
import shlex
import threading
import time
from datetime import datetime, timezone

import pytest

from fake_graph import FakeGraph, install
from src.nhi_scanner import collector
from src.nhi_scanner.demo import build_demo_snapshot, build_scale_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import MAX_LISTED, AssignmentsSection, DelegatedPermissionsSection, SectionStatus

from test_assignments import _collect, _expanded, rows
from test_collector import AGENT_LONELY, AGENT_SPONSORED, APP_SP

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
GH = "https://token.actions.githubusercontent.com"
APP = "payments-api"


def _sp(snap, name=APP):
    return next(s for s in snap.service_principals if s["displayName"] == name)


def _record(payload, sp_id):
    return next(e.record for e in payload.entities if e.entity_id == sp_id)


def _federated(issuer, subject="repo:demo-corp/payments:pull_request", audiences=("api://AzureADTokenExchange",)):
    """The findings on GitHub trusts of an app whose only credential is this one."""
    snap = build_demo_snapshot(NOW)
    app = next(a for a in snap.applications if a["displayName"] == APP)
    snap.app_federated_credentials = {app["id"]: [
        {"id": "fic-x", "name": "github", "issuer": issuer, "subject": subject, "audiences": list(audiences)}]}
    snap.mi_federated_credentials = {}
    return [f for f in run_scan(snap, now=NOW).findings if f.rule_id == "NHI-SEC-006"]


# --- commands --------------------------------------------------------------------------------------------------------- #

def test_an_audience_cannot_put_a_command_in_the_one_the_reader_is_told_to_run():
    """The replacement of a flexible credential copies its audiences between single quotes: a quote in one closes them.
    The line is commented out, but it is there to be enabled."""
    def words(audience):
        (f,) = _federated(GH, None, [audience])
        (line,) = [x[2:] for x in f.remediation_cli.splitlines() if x.startswith("# az ad app federated-credential create")]
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)

    assert ";" not in words("api://AzureADTokenExchange")  # the test itself: a plain audience is one command
    assert ";" not in words("x' ; touch /tmp/pwned ; '"), "the enabled line runs a second command chosen by the tenant"


# --- issuers ---------------------------------------------------------------------------------------------------------- #

@pytest.mark.parametrize("issuer", [
    f"{GH}.evil.example\\@token.actions.githubusercontent.com",
    f"{GH}@evil.example\\@token.actions.githubusercontent.com",
    f"{GH}.evil.example\\@",
])
def test_a_backslash_does_not_hide_the_host_of_an_imitation(issuer):
    """URL parsers that read a backslash as a slash (browsers, .NET) go to evil.example. The scanner reads what follows
    the last "@", finds GitHub or nothing, and says nothing at all."""
    assert _federated(issuer), f"no finding for {issuer}"


@pytest.mark.parametrize("tail", [":443", ".", "?x=1", "#x", "/contoso%20", "/contoso:443", "/~contoso", " "])
def test_a_loose_trust_on_githubs_host_is_not_dropped_because_it_is_oddly_written(tail):
    """0.3.0 reported these. A final slash or a capital is still reported, with the doubt that Entra may refuse the
    token; these are neither GitHub nor an imitation, and nothing says that they were not judged."""
    assert _federated(f"{GH}/")
    assert _federated(GH + tail), f"no finding for {GH + tail!r}"


# --- not read is not "nobody" ----------------------------------------------------------------------------------------- #

def test_an_expanded_list_with_a_link_to_the_rest_is_not_whole(monkeypatch):
    listing = _expanded(**{APP_SP: rows(3), AGENT_SPONSORED: [], AGENT_LONELY: []})
    listing[0]["appRoleAssignedTo@odata.nextLink"] = f"https://graph.microsoft.com/v1.0/servicePrincipals/{APP_SP}/appRoleAssignedTo?$skiptoken=x"
    whole = {f"/v1.0/servicePrincipals/{APP_SP}/appRoleAssignedTo": {"value": rows(37)}}
    snap, _ = _collect(monkeypatch, listing, whole)
    a = _record(run_scan(snap), APP_SP).assignments
    assert a.status is SectionStatus.NOT_READ or a.total == 37, f"{a.status.value}, total {a.total} of 37"


def test_an_app_listed_twice_does_not_lose_who_is_assigned(monkeypatch):
    listing = _expanded(**{APP_SP: rows(3), AGENT_SPONSORED: [], AGENT_LONELY: []}) + _expanded(**{APP_SP: []})
    snap, _ = _collect(monkeypatch, listing, {f"/v1.0/servicePrincipals/{APP_SP}/appRoleAssignedTo": {"value": rows(3)}})
    a = _record(run_scan(snap), APP_SP).assignments
    assert a.status is SectionStatus.NOT_READ or a.total == 3, f"{a.status.value}, total {a.total}: the second row won"


def test_assignments_without_a_usable_id_are_not_nobody():
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap)
    snap.app_assignments[sp["id"]] = [{"principalId": None, "principalType": "User", "principalDisplayName": "Somebody"},
                                      {"principalType": "Group", "principalDisplayName": "Everybody"}]
    a = _record(run_scan(snap, now=NOW), sp["id"]).assignments
    assert a.status is SectionStatus.NOT_READ or a.total or re.search("not read|could not|without", a.note), \
        f"two assignments were returned, the record says total {a.total}: {a.note}"


def test_a_cut_list_says_when_roles_were_not_read_so_administrators_are_not_first():
    snap = build_demo_snapshot(NOW)
    sp, api = _sp(snap), _sp(snap, "Microsoft Graph")
    snap.delegated_permission_grants = [
        {"id": f"g{i}", "clientId": sp["id"], "resourceId": api["id"], "consentType": "Principal", "scope": "Mail.Read",
         "principalId": f"u{i:04d}"} for i in range(MAX_LISTED)] + [
        {"id": "ga", "clientId": sp["id"], "resourceId": api["id"], "consentType": "Principal", "scope": "Mail.Read", "principalId": "zz-admin"}]
    snap.consenting_users = {}
    role = {"id": "r", "principalId": "zz-admin", "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10", "directoryScopeId": "/"}
    snap.consenting_user_roles = {"zz-admin": [role]}
    assert _record(run_scan(snap, now=NOW), sp["id"]).delegated_permissions.user_consents[0].object_id == "zz-admin"
    snap.consenting_user_roles = snap.directory_role_assignments = None  # the read of the roles was refused
    d = _record(run_scan(snap, now=NOW), sp["id"]).delegated_permissions
    assert "zz-admin" in {u.object_id for u in d.user_consents} or "role" in d.note.lower(), \
        f"the administrator is cut away and the note does not say why: {d.note}"


def test_a_user_read_without_a_name_is_mentioned_in_the_note():
    """Graph answers with empty properties for objects the caller may not read in full. ``Person`` says: without a name,
    see the section's note."""
    snap = build_demo_snapshot(NOW)
    snap.consenting_users = {u: {"id": u, "userPrincipalName": None, "displayName": None, "accountEnabled": None} for u in snap.consenting_users}
    d = next(e.record.delegated_permissions for e in run_scan(snap, now=NOW).entities if e.display_name == "Nimbus AI Assistant")
    assert d.user_consent_count == 4 and all(u.user_principal_name is None for u in d.user_consents)
    assert "could not be named" in d.note, d.note


def test_the_two_counts_of_consenting_users_agree():
    """A grant with an unexpected consentType counts as a user in ``items`` and as nobody in ``user_consent_count``."""
    snap = build_demo_snapshot(NOW)
    sp, api = _sp(snap), _sp(snap, "Microsoft Graph")
    snap.delegated_permission_grants = [{"id": "g", "clientId": sp["id"], "resourceId": api["id"], "consentType": "principal",
                                         "scope": "Mail.Read", "principalId": "u1"}]
    d = _record(run_scan(snap, now=NOW), sp["id"]).delegated_permissions
    assert max((i.user_count for i in d.items), default=0) <= d.user_consent_count, (d.items, d.user_consent_count)


@pytest.mark.parametrize("change", [{"total": 0}, {"total": 0, "users": 0, "groups": 0, "service_principals": 0}])
def test_a_payload_cannot_list_people_and_count_nobody(change):
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    a = next(e["record"]["assignments"] for e in data["entities"] if e["display_name"] == APP and e["record"]["assignments"]["items"])
    a.update(change)
    with pytest.raises(ValueError):
        AssignmentsSection.model_validate(a)


# --- names ------------------------------------------------------------------------------------------------------------ #

@pytest.mark.parametrize("where", ["assigned", "consenting"])
def test_half_an_emoji_in_the_name_of_a_person_does_not_stop_the_scan(where):
    """A name cut in the middle of a surrogate pair is valid JSON and a Python string, but cannot be written as UTF-8."""
    name = json.loads('"Paola \\ud83d"')
    snap = build_demo_snapshot(NOW)
    if where == "assigned":
        snap.app_assignments[_sp(snap)["id"]] = [{"principalId": "p", "principalType": "User", "principalDisplayName": name}]
    else:
        next(iter(snap.consenting_users.values()))["displayName"] = name
    try:
        run_scan(snap, now=NOW).model_dump_json()
    except ValueError as exc:  # pydantic's serialization error is one
        pytest.fail(f"one name stops the whole scan: {str(exc)[:120]}")


# --- time ------------------------------------------------------------------------------------------------------------- #

def _waited(monkeypatch, answer, scale, size=1500):
    """Seconds a real run would wait to read the assignments, at least: the waits asked for, shared among the parallel
    reads. Each really lasts ``scale`` times less. ``answer(n)`` is the status of the n-th app read; the expanded listing
    gets the status of the first."""
    sps = FakeGraph(build_scale_snapshot(size, now=NOW)).lists["/v1.0/servicePrincipals"]
    lock, asked, waits, real_sleep = threading.Lock(), {}, {True: 0.0, False: 0.0}, time.sleep

    class Answer:
        headers: dict = {}
        text = "{}"

        def __init__(self, status):
            self.status_code = status

        def json(self):
            return {"value": []}

    def get(self, url, params=None, **_kw):
        if url.endswith("/servicePrincipals"):
            return Answer(answer(1))
        with lock:
            return Answer(answer(asked.setdefault(url, len(asked) + 1)))

    def sleep(seconds):
        with lock:
            waits[threading.current_thread() is threading.main_thread()] += seconds
        real_sleep(seconds / scale)

    monkeypatch.setattr(collector.requests.Session, "get", get)
    monkeypatch.setattr(collector._Http, "_auth_header", lambda self: {})
    monkeypatch.setattr(collector.time, "sleep", sleep)
    warnings = []
    collector._read_assignments(collector._Http(None, "", collector.GRAPH), sps, warnings)
    return waits[True] + waits[False] / collector.PARALLEL_READS, len(asked), warnings


def test_an_api_that_only_throttles_does_not_hold_the_scan_longer_than_one_read_may(monkeypatch):
    """Ten minutes for the expanded listing, then two or three rounds of ten minutes each for the apps read one by one."""
    waited, asked, warnings = _waited(monkeypatch, lambda n: 429, 2000)
    assert warnings  # it does say that they were not read
    assert waited <= 1.5 * collector.MAX_THROTTLED_WAIT, f"{waited / 60:.0f} minutes for {asked} apps, all refused"


def test_one_answer_now_and_then_does_not_keep_a_failing_api_alive_for_hours(monkeypatch):
    waited, asked, _ = _waited(monkeypatch, lambda n: 200 if n % 8 == 0 else 503, 20000)
    assert waited <= 3600, f"{waited / 3600:.1f} hours for {asked} apps"


def test_a_timeout_counts_as_time_lost(monkeypatch):
    """Sixty seconds without an answer are not a wait the scanner asked for, but the scan is held all the same."""
    http = collector._Http(None, "", collector.GRAPH)
    clock = iter(range(0, 10**6, 60))
    monkeypatch.setattr(collector._Http, "_auth_header", lambda self: {})
    monkeypatch.setattr(collector.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(collector.time, "sleep", lambda s: None)
    asked = []

    def get(self, url, **_kw):
        asked.append(url)
        raise collector.requests.ConnectionError("timed out")

    monkeypatch.setattr(collector.requests.Session, "get", get)
    with http.optional():
        for _ in range(100):
            with pytest.raises(collector.CollectionError):
                http.get("/v1.0/x")
    assert len(asked) <= collector.OPTIONAL_READS_WAIT / 60
    with pytest.raises(collector.CollectionError, match="kept failing"):  # the reads after it have their own patience
        http.get("/v1.0/x")


# --- people in the warnings ------------------------------------------------------------------------------------------- #

@pytest.mark.parametrize("how", ["network", "echo", "paging"])
def test_a_failed_read_of_names_leaves_no_id_of_a_person_in_the_warning(monkeypatch, how):
    """The ids are in the query of the request: an error that repeats the address would print them in the PDF."""
    ids = [f"0000000{i}-aaaa-4bbb-8ccc-dddddddddddd" for i in range(5)]

    class Answer:
        headers: dict = {}

        def __init__(self, status, body):
            self.status_code, self.text = status, json.dumps(body)

        def json(self):
            return json.loads(self.text)

    def get(self, url, params=None, **_kw):
        full = collector.requests.Request("GET", url, params=params).prepare().url
        if how == "network":
            raise collector.requests.ConnectionError(f"HTTPSConnectionPool(host='graph.microsoft.com', port=443): Max retries "
                                                     f"exceeded with url: {full.removeprefix(collector.GRAPH)} (Caused by X)")
        if how == "paging" and "skiptoken" not in url:
            return Answer(200, {"value": [], "@odata.nextLink": f"{full}&$skiptoken=x"})
        return Answer(400, {"error": {"message": f"Invalid filter {params}" if how == "echo" else "no"}})

    monkeypatch.setattr(collector.requests.Session, "get", get)
    monkeypatch.setattr(collector._Http, "_auth_header", lambda self: {})
    monkeypatch.setattr(collector.time, "sleep", lambda s: None)
    warnings = []
    collector._read_users(collector._Http(None, "", collector.GRAPH), ids, warnings)
    (said,) = warnings
    assert said.startswith("Names of 5 users") and not [i for i in ids if i in said], said


# --- the same flaws, one step further --------------------------------------------------------------------------------- #

def test_half_an_emoji_in_any_name_graph_returns_does_not_stop_the_scan(monkeypatch):
    tenant = build_demo_snapshot(NOW)
    half = json.loads('"Paola \\ud83d"')
    tenant.applications[0]["displayName"] = tenant.service_principals[0]["notes"] = half
    install(monkeypatch, FakeGraph(tenant))
    text = run_scan(collector.collect(include_azure_rbac=False), now=NOW).model_dump_json()
    assert "Paola \ufffd" in text


def test_the_command_that_replaces_a_credential_takes_no_quote_from_the_tenant():
    evil = "x' ; touch /tmp/pwned ; '"
    for issuer, audience in ((f"{GH}/{evil}", "api://ok"), (f"{GH}?{evil}", "api://ok"), (GH, evil), (GH, "a\n'")):
        (f,) = _federated(issuer, None, [audience])
        assert not re.search("pwned|touch", f.remediation_cli)
        (line,) = [x for x in f.remediation_cli.splitlines() if "--parameters" in x]
        assert line.count("'") == 2 and json.loads(line.split("'")[1])


def test_more_consenting_users_than_counted_are_refused():
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    d = next(e["record"]["delegated_permissions"] for e in data["entities"] if e["record"]["delegated_permissions"].get("user_consents"))
    d["user_consent_count"] = 0
    with pytest.raises(ValueError):
        DelegatedPermissionsSection.model_validate(d)


def test_one_refusal_among_other_errors_does_not_blame_the_permission_for_all():
    E = collector.CollectionError
    assert collector._why([E("GET x -> 403: no")] * 2, "P") == " (needs P). [GET x -> 403: no]"
    assert "1 of 3 reads refused: needs P" in collector._why([E("GET x -> 500: no"), E("GET x -> 403: no"), E("y")], "P")
    assert "needs" not in collector._why([E("GET x -> 500: no")], "P")
