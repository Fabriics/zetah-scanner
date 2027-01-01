"""Which credential an application signed in with, and from where. Not read is never "not used", and a hostile log
neither stops the scan nor invents a credential."""

import json
import random
import re
import tracemalloc
from datetime import datetime, timedelta, timezone

import pytest

from fake_graph import FakeGraph, install
from src.nhi_scanner import collector, signins
from src.nhi_scanner.cli import main
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import MAX_LISTED, CredentialUseSection, EntityType, SectionStatus, ZetahScanPayload
from src.nhi_scanner.snapshot import SRC_CREDENTIAL_REPORT, SRC_SIGN_IN_LOG, iso_utc

LOG, REPORT = "/beta/auditLogs/signIns", "/beta/reports/appCredentialSignInActivities"
KEY, OTHER = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(signins, "LOG_PACE", 0.0)
    monkeypatch.setattr(collector.time, "sleep", lambda _s: None)


@pytest.fixture
def tenant(monkeypatch):
    graph = FakeGraph(build_demo_snapshot())
    install(monkeypatch, graph)
    return graph


@pytest.fixture
def hourly(monkeypatch):
    monkeypatch.setattr(signins, "FIRST_SLICE", timedelta(hours=1))
    monkeypatch.setattr(signins, "LONGEST_SLICE", timedelta(hours=1))


def sp_of(graph, name="payments-api"):
    return next(s for s in graph.lists["/v1.0/servicePrincipals"] if s["displayName"] == name)


def app_of(graph, name="payments-api"):
    return next(a for a in graph.lists["/v1.0/applications"] if a["displayName"] == name)


def sign_in(graph, key=KEY, hours_ago=2.5, name="payments-api", n=0, **over):
    at = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return {"id": f"s-{key}-{hours_ago}-{n}", "createdDateTime": iso_utc(at), "servicePrincipalId": sp_of(graph, name)["id"],
            "servicePrincipalCredentialKeyId": key, "federatedCredentialId": None, "clientCredentialType": "clientSecret",
            "ipAddress": "192.0.2.10", "autonomousSystemNumber": 64496, "location": {"countryOrRegion": "IE"},
            "status": {"errorCode": 0}, "signInEventTypes": ["servicePrincipal"], **over}


def scan(hours=24):
    snap = collector.collect(sign_in_log_hours=hours)
    payload = run_scan(snap)
    ZetahScanPayload.model_validate_json(payload.model_dump_json())
    return snap, payload


def use(payload, name="payments-api"):
    return next(e.record.credential_use for e in payload.entities if e.display_name == name and e.entity_type is not EntityType.APP_REGISTRATION)


def refuse(monkeypatch, graph, path, status=403, when=lambda _q: True):
    real = graph._route
    monkeypatch.setattr(graph, "_route", lambda p, q: (status, {"error": {"code": "no", "message": "no"}})
                        if p == path and when(q) else real(p, q))


# ------------------------------------------------------------------------------------------------------------ what it says

def test_a_credential_the_application_does_not_have_stands_first(tenant):
    held = app_of(tenant)["passwordCredentials"] or app_of(tenant)["keyCredentials"]
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, held[0]["keyId"], 0.5), sign_in(tenant, KEY, 3), sign_in(tenant, KEY, 5, ipAddress="192.0.2.11")]
    _, payload = scan()
    section = use(payload)
    stranger, known = section.items
    assert (stranger.key_id, stranger.listed, stranger.sign_ins) == (KEY, False, 2)
    assert (known.key_id, known.listed, known.sign_ins) == (held[0]["keyId"], True, 1)
    (net,) = stranger.networks
    assert (net.asn, net.country, net.sign_ins, net.address_count) == (64496, "IE", 2, 2)
    assert net.addresses == ["192.0.2.10", "192.0.2.11"] and net.first < net.last
    assert section.sources == [SRC_SIGN_IN_LOG] and section.log_until - section.log_since == timedelta(hours=24)


@pytest.mark.parametrize("field", ["passwordCredentials", "keyCredentials"])
@pytest.mark.parametrize("bad", [7, None, ["x"], [{"keyId": 7, "startDateTime": "2026-01-01T00:00:00Z", "endDateTime": "2027-01-01T00:00:00Z"}]])
def test_a_secret_that_could_not_be_read_may_be_the_one_used(tenant, field, bad):
    """Only for the application that lost it: another one still says that it does not have the credential it used."""
    other = next(a["displayName"] for a in tenant.lists["/v1.0/applications"] if a["displayName"] != "payments-api" and sp_named(tenant, a["displayName"]))
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, KEY, 3), sign_in(tenant, KEY, 3, name=other, n=1)]
    for holder in (app_of, sp_of):
        held = holder(tenant)
        before, held[field] = held[field], bad
        payload = scan()[1]
        assert use(payload).items[0].listed is None and use(payload, other).items[0].listed is False
        held[field] = before
    assert use(scan()[1]).items[0].listed is False


def sp_named(graph, name):
    return any(s["displayName"] == name and s.get("servicePrincipalType") == "Application" for s in graph.lists["/v1.0/servicePrincipals"])


def test_a_trust_that_could_not_be_read_may_be_the_one_used(tenant):
    app, fic = app_of(tenant), "bbbbbbbb-0000-4000-8000-000000000009"
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, None, 2, federatedCredentialId=fic, clientCredentialType="federatedIdentityCredential")]
    for rows, listed in (([], False), (["x"], None), ([{"id": 7, "name": "x", "issuer": "https://i.example", "subject": "s", "audiences": []}], None),
                         *(([{"id": i, "name": "x", "issuer": "https://i.example", "subject": "s", "audiences": []}], None) for i in (None, " "))):
        tenant.fic[app["id"]] = rows
        assert use(scan()[1]).items[0].listed is listed


def test_the_log_is_read_only_when_asked_for(tenant):
    tenant.sign_ins = [sign_in(tenant)]
    asked = []
    real = tenant._route
    tenant._route = lambda p, q: (asked.append(p), real(p, q))[1]
    _, payload = scan(0)
    section = use(payload)
    assert LOG not in asked and section.sources == [SRC_CREDENTIAL_REPORT]
    assert section.log_since is None and all(i.sign_ins is None and i.network_count is None for i in section.items)
    assert "Networks and addresses were not read" in section.note


def test_a_federated_credential_is_told_by_its_own_id(tenant):
    app = app_of(tenant)
    fic = "bbbbbbbb-0000-4000-8000-000000000001"
    tenant.fic[app["id"]] = [{"id": fic, "name": "x", "issuer": "https://i.example", "subject": "s", "audiences": []}]
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, None, 2, federatedCredentialId=fic, clientCredentialType="federatedIdentityCredential"),
                       sign_in(tenant, None, 3, federatedCredentialId=OTHER, clientCredentialType="federatedIdentityCredential")]
    _, payload = scan()
    assert {(i.key_id, i.kind, i.listed) for i in use(payload).items} == {(fic, "federated", True), (OTHER, "federated", False)}


def test_where_it_does_not_apply(tenant):
    _, payload = scan()
    for e in payload.entities:
        section = e.record.credential_use
        if e.entity_type is EntityType.APP_REGISTRATION or "managed identity" in (section.note or ""):
            assert section.status is SectionStatus.NOT_APPLICABLE and not section.items


# -------------------------------------------------------------------------------- "does not have it" only when it is proven

def test_the_credentials_of_another_organization_are_not_judged(tenant):
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, name="Nimbus AI Assistant")]
    section = use(scan()[1], "Nimbus AI Assistant")
    assert [i.listed for i in section.items] == [None] and "publisher's app registration" in section.note


def test_a_credential_added_while_the_scan_ran_is_not_judged(tenant):
    later = datetime.now(timezone.utc) + timedelta(minutes=5)
    tenant.lists[REPORT] = [{"servicePrincipalObjectId": sp_of(tenant)["id"], "keyId": KEY, "keyType": "clientSecret",
                             "signInActivity": {"lastSignInDateTime": iso_utc(later)}}]
    assert [i.listed for i in use(scan(0)[1]).items] == [None]


def test_a_federated_credential_is_not_judged_when_they_were_not_read(tenant, monkeypatch):
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, None, federatedCredentialId=OTHER, clientCredentialType="federatedIdentityCredential")]
    monkeypatch.setattr(collector, "_read_app_federation", lambda *_: (_ for _ in ()).throw(collector.CollectionError("no")))
    assert [i.listed for i in use(scan()[1]).items] == [None]


# ----------------------------------------------------------------------------------------------------- not read, read in part

def test_neither_read_is_not_read(tenant, monkeypatch):
    refuse(monkeypatch, tenant, REPORT)
    monkeypatch.setattr(signins, "SIGN_IN_LOG", "/beta/auditLogs/none")
    snap, payload = scan()
    assert use(payload).status is SectionStatus.NOT_READ and not use(payload).items
    assert any(w.startswith("Last use of each credential not read (needs AuditLog.Read.All") for w in snap.warnings)
    assert any(w.startswith("Sign-in log of applications not read") for w in snap.warnings)


def test_an_empty_log_and_an_empty_report_prove_nothing(tenant):
    tenant.lists[REPORT] = []
    snap, payload = scan()
    assert snap.sign_in_log is None and snap.credential_report is None and use(payload).status is SectionStatus.NOT_READ


def test_an_hour_that_fails_leaves_whole_the_ones_read_before(tenant, monkeypatch, hourly):
    tenant.sign_ins = [sign_in(tenant, KEY, 0.5), sign_in(tenant, OTHER, 5.5)]
    edge = iso_utc(datetime.now(timezone.utc) - timedelta(hours=2, minutes=30))
    refuse(monkeypatch, tenant, LOG, when=lambda q: q["$filter"].split()[2] < edge)
    snap, payload = scan()
    section = use(payload)
    assert section.log_until - section.log_since == timedelta(hours=2)
    assert KEY in {i.key_id for i in section.items} and OTHER not in {i.key_id for i in section.items}
    assert any("read only from" in w for w in snap.warnings)


def test_a_second_page_that_fails_does_not_leave_half_an_hour(tenant, monkeypatch, hourly):
    tenant.sign_ins = [sign_in(tenant, KEY, 1.5, n=i) for i in range(1500)] + [sign_in(tenant, OTHER, 0.5)]
    refuse(monkeypatch, tenant, LOG, when=lambda q: "$skiptoken" in q)
    log = scan()[0].sign_in_log
    assert log.until - log.since == timedelta(hours=1) and list(next(iter(log.uses.values()))) == [OTHER]


def test_a_log_too_long_stops_and_says_so(tenant, monkeypatch):
    tenant.sign_ins = [sign_in(tenant)]
    clock = iter(range(0, 10**6, 100))
    monkeypatch.setattr(signins.time, "monotonic", lambda: float(next(clock)))
    snap, _ = scan()
    assert any("takes longer than 15 minutes" in w for w in snap.warnings)


def test_a_graph_that_refuses_the_select_is_asked_again_without(tenant, monkeypatch):
    tenant.sign_ins = [sign_in(tenant)]
    refuse(monkeypatch, tenant, LOG, 400, when=lambda q: "$select" in q)
    assert KEY in {i.key_id for i in use(scan()[1]).items}


def test_every_sign_in_is_counted_once(tenant):
    """On the edge of two hours, twice in the log, on many pages."""
    tenant.lists[REPORT] = []
    now = datetime.now(timezone.utc).replace(microsecond=0)
    rows = [{**sign_in(tenant), "id": f"e{m}", "createdDateTime": iso_utc(now - timedelta(minutes=m))} for m in range(1, 1400)]
    tenant.sign_ins = rows + rows[::3]
    log = scan()[0].sign_in_log
    assert next(iter(log.uses.values()))[KEY].count == 1399


# ---------------------------------------------------------------------------------------------------------------- hostile log

@pytest.mark.parametrize("over", [
    {"status": {"errorCode": 7000215}}, {"status": {"errorCode": "0"}}, {"status": {"errorCode": False}}, {"status": None}, {"status": []},
    {"signInEventTypes": ["managedIdentity"]}, {"signInEventTypes": "servicePrincipal"},
])
def test_only_a_sign_in_that_succeeded_counts(tenant, over):
    """Anyone can fail to sign in with a made-up key: it must not look like one that was used."""
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, KEY, **over), sign_in(tenant, OTHER)]
    assert [i.key_id for i in use(scan()[1]).items] == [OTHER]


@pytest.mark.parametrize("key", [None, "", signins.NO_ID, "x" * 5000, "<script>", {"a": 1}, 7, "aaaaaaaa-0000-4000-8000-00000000000١"])
def test_a_credential_id_that_is_not_one_is_only_counted(tenant, key):
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, key)]
    section = use(scan()[1])
    assert section.items == [] and section.sign_ins_without_credential == 1


@pytest.mark.parametrize("over", [
    {"ipAddress": "203.0.113.XXX"}, {"ipAddress": "0.0.0.0"}, {"ipAddress": "::"}, {"ipAddress": None}, {"ipAddress": "1.1.1.1; rm -rf"},
    {"ipAddress": ["192.0.2.1"]}, {"ipAddress": "fe80::1%eth0"}, {"ipAddress": "9" * 10**5},
])
def test_an_address_that_is_not_one_is_left_out(tenant, over):
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, **over)]
    (net,) = use(scan()[1]).items[0].networks
    assert net.addresses == [] and net.address_count == 0 and net.sign_ins == net.sign_ins_without_address == 1


def test_an_address_hidden_next_to_a_readable_one_is_counted(tenant):
    """One address told and one hidden: without the count, the list would look whole."""
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, n=1), sign_in(tenant, n=2, ipAddress="203.0.113.XXX"), sign_in(tenant, n=3, ipAddress=None)]
    (net,) = use(scan()[1]).items[0].networks
    assert (net.sign_ins, net.address_count, net.sign_ins_without_address) == (3, 1, 2)


@pytest.mark.parametrize("over", [
    {"autonomousSystemNumber": -1, "location": {"countryOrRegion": "<b>"}}, {"autonomousSystemNumber": True, "location": []},
    {"autonomousSystemNumber": 10**30, "location": {"countryOrRegion": ["IT"]}}, {"autonomousSystemNumber": "64496", "location": "IT"},
    {"autonomousSystemNumber": 0, "location": {"countryOrRegion": "IT\n"}},
])
def test_a_network_that_is_not_one_is_not_known(tenant, over):
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, **over)]
    (net,) = use(scan()[1]).items[0].networks
    assert net.asn is None and net.country is None


def test_the_same_address_written_in_two_ways_is_one(tenant):
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, n=1, ipAddress="::ffff:192.0.2.10"), sign_in(tenant, n=2),
                       sign_in(tenant, n=3, ipAddress="2001:DB8::1"), sign_in(tenant, n=4, ipAddress="2001:db8:0::1")]
    (net,) = use(scan()[1]).items[0].networks
    assert net.address_count == 2


def test_a_flood_of_networks_and_credentials_stays_small_and_counted(tenant):
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, n=i, autonomousSystemNumber=i + 1, ipAddress=f"10.0.{i // 250}.{i % 250}") for i in range(1300)]
    tenant.sign_ins += [sign_in(tenant, f"cccccccc-0000-4000-8000-{i:012d}", 3) for i in range(300)]
    section = use(scan()[1])
    assert len(section.items) == MAX_LISTED and section.total == 301
    flooded = next(i for i in section.items if i.key_id == KEY)
    assert flooded.sign_ins == 1300 and len(flooded.networks) == MAX_LISTED and flooded.network_count == signins.MAX_NETWORKS + 1


@pytest.mark.parametrize("row", [
    {"signInActivity": None}, {"signInActivity": "x"}, {"signInActivity": {"lastSignInDateTime": "9999-12-31T00:00:00Z"}},
    {"signInActivity": {"lastSignInDateTime": "1601-01-01T00:00:00Z"}}, {"keyId": {"x": 1}}, {"keyId": signins.NO_ID},
])
def test_a_report_row_that_cannot_be_used_says_nothing(tenant, row):
    good = {"servicePrincipalObjectId": sp_of(tenant)["id"], "keyId": OTHER, "keyType": "secret",
            "signInActivity": {"lastSignInDateTime": "2026-01-01T00:00:00Z"}}
    tenant.lists[REPORT] = [{**good, "keyId": KEY, **row}, good]
    assert [i.key_id for i in use(scan(0)[1]).items] == [OTHER]


def test_a_report_row_without_the_service_principal_is_found_by_its_application(tenant):
    tenant.lists[REPORT] = [{"appId": sp_of(tenant)["appId"], "keyId": KEY, "keyType": "certificate",
                             "signInActivity": {"lastSignInDateTime": "2026-01-01T00:00:00Z"}}]
    (item,) = use(scan(0)[1]).items
    assert (item.kind, item.listed) == ("certificate", False)


def test_a_date_that_cannot_be_read_stops_the_log_there(tenant, hourly):
    """It could be any sign-in of that hour: going on would call whole an hour that is not."""
    tenant.lists[REPORT] = []
    tenant.sign_ins = [sign_in(tenant, OTHER, 0.5)]
    real = tenant._route

    def route(path, query):
        status, body = real(path, query)
        if path == LOG and not body["value"]:
            body = {"value": [{**sign_in(tenant), "createdDateTime": "soon"}]}
        return status, body
    tenant._route = route
    snap, payload = scan()
    assert [i.key_id for i in use(payload).items] == [OTHER] and any("read only from" in w for w in snap.warnings)


def test_nothing_else_of_the_log_is_kept(tenant):
    tenant.sign_ins = [sign_in(tenant, userAgent="canary-agent", servicePrincipalName="canary-name", correlationId="canary-id",
                               resourceDisplayName="canary-resource")]
    snap, payload = scan()
    assert "canary" not in payload.model_dump_json() and "canary" not in repr(snap.sign_in_log)


# ------------------------------------------------------------------------------------------------------- payload, command line

def test_a_payload_written_before_still_loads(tenant):
    data = json.loads(scan(0)[1].model_dump_json())
    for e in data["entities"]:
        del e["record"]["credential_use"]
    assert all(e.record.credential_use is None for e in ZetahScanPayload.model_validate(data).entities)


def test_a_section_not_read_cannot_hold_a_use():
    with pytest.raises(ValueError):
        CredentialUseSection(status=SectionStatus.NOT_READ, total=0)


@pytest.mark.parametrize("args", [["--sign-in-log", "-1"], ["--sign-in-log", "721"], ["--demo", "--sign-in-log", "24"]])
def test_the_command_line_refuses_hours_that_make_no_sense(args, capsys):
    assert main(args) == 1 and "--sign-in-log" in capsys.readouterr().err


def test_the_demo_shows_a_credential_nobody_has(tenant):
    section = use(run_scan(build_demo_snapshot()), "Identity Automation")
    assert [i.listed for i in section.items] == [False, True] and section.items[0].networks[0].country == "NL"


# ---------------------------------------------------------------------------------- a quiet month, a busy minute, a slow answer

class Stopped(Exception):
    pass


def log_of(monkeypatch, events, hours, page=1000, cost=0.3):
    """The reading with a clock of its own, that sees every wait. ``events``: (moment, row), the pages as Graph would cut them."""
    now = [0.0]
    monkeypatch.setattr(signins, "LOG_PACE", 2.0)
    monkeypatch.setattr(signins.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(signins.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    calls = []

    def pages(_url, params, before_next):
        start, end = (parse(x) for x in re.findall(r"createdDateTime [gl]e (\S+)", params["$filter"]))
        rows = [r for at, r in events if start <= at <= end]
        for i in range(0, max(len(rows), 1), page):
            if i:
                before_next()
            now[0] += cost
            calls.append(now[0])
            yield from rows[i:i + page]

    until = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
    return *signins.read_sign_in_log(pages, until, hours, Stopped), now[0], calls


def parse(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def row(at, n, sp=1, key=KEY, asn=64496, address="192.0.2.1"):
    return at, {"id": f"r{n}", "createdDateTime": iso_utc(at), "servicePrincipalId": f"bbbbbbbb-0000-4000-8000-{sp:012d}",
                "servicePrincipalCredentialKeyId": key, "ipAddress": address, "autonomousSystemNumber": asn,
                "location": {"countryOrRegion": "IE"}, "status": {"errorCode": 0}, "signInEventTypes": ["servicePrincipal"]}


UNTIL = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def test_a_quiet_month_is_read_whole_and_never_faster_than_microsoft_allows(monkeypatch):
    events = [row(UNTIL - timedelta(hours=3 * n + 1), n) for n in range(239)]
    log, failed, spent, calls = log_of(monkeypatch, events, 720)
    assert failed is None and log.until - log.since == timedelta(hours=720) and spent < signins.MAX_LOG_SECONDS
    assert sum(u.count for c in log.uses.values() for u in c.values()) == 239
    assert all(sum(t <= c < t + 10 for c in calls) <= 5 for t in calls)  # 5 requests every 10 seconds


def test_a_tenant_too_busy_for_an_hour_still_gives_its_latest_minutes(monkeypatch):
    # 900,000 sign-ins an hour, told in pages of 5 rows that stand for a thousand each
    events = [row(UNTIL - timedelta(seconds=0.8 * n + 1), n) for n in range(9000)]
    log, failed, spent, _ = log_of(monkeypatch, events, 24, page=2)
    assert failed is not None and log is not None and "15 minutes" in log.cut and spent < signins.MAX_LOG_SECONDS + 10
    assert timedelta(minutes=5) <= log.until - log.since < timedelta(hours=1)
    whole = sum(log.since <= at < log.until for at, _ in events)
    assert sum(u.count for c in log.uses.values() for u in c.values()) == whole > 0  # no half slice


def test_how_the_log_is_sliced_changes_nothing_of_what_it_says(monkeypatch):
    dice = random.Random(5)
    events = [row(UNTIL - timedelta(seconds=dice.randrange(1, 48 * 3600)), n % 900, dice.randrange(4), dice.choice([KEY, OTHER, None]),
                  dice.choice([64496, 64511, None]), dice.choice([f"192.0.2.{dice.randrange(9)}", "192.0.2.XXX"])) for n in range(1000)]
    # an id repeated is one sign-in told twice: the same row
    events = list({r["id"]: (at, r) for at, r in events}.values())

    def said(first, longest):
        monkeypatch.setattr(signins, "FIRST_SLICE", first)
        monkeypatch.setattr(signins, "LONGEST_SLICE", longest)
        log, failed, *_ = log_of(monkeypatch, events + events[:50], 48)
        assert failed is None
        return dict(log.without_id), {(sp, k): (u.kind, u.first, u.last, u.count, {w: (n.first, n.last, n.count, n.address_count, n.without_address, n.latest())
                                      for w, n in u.networks.items()}) for sp, c in log.uses.items() for k, u in c.items()}

    one = said(timedelta(hours=48), timedelta(hours=48))
    assert one == said(timedelta(minutes=5), timedelta(hours=6)) == said(timedelta(minutes=30), timedelta(minutes=30))


def test_a_busy_slice_is_added_up_and_not_kept(monkeypatch):
    made = [0]

    def pages(_url, params, before_next):
        for n in range(30_000):
            made[0] += 1
            yield row(UNTIL - timedelta(seconds=1 + n % 200), n)[1] | {"resourceDisplayName": "x" * 2000}

    tracemalloc.start()
    monkeypatch.setattr(signins, "MAX_LOG_HOURS", 1)
    log, _ = signins.read_sign_in_log(pages, UNTIL, 1, Stopped)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert log is not None and made[0] >= 30_000 and peak < 12_000_000  # the rows alone are over 60 MB


def test_no_sign_in_falls_between_two_slices(monkeypatch):
    """Halving six hours again and again gives half seconds, and the filter has none."""
    monkeypatch.setattr(signins, "LONG_SLICE_PAGES", 1)
    events = [row(UNTIL - timedelta(seconds=1.3 * n + 0.1), n) for n in range(60_000)]
    for at, r in events:
        r["createdDateTime"] = at.isoformat().replace("+00:00", "Z")
    quiet = [(at - timedelta(hours=12), {**r, "createdDateTime": (at - timedelta(hours=12)).isoformat().replace("+00:00", "Z")}) for at, r in events]
    log, failed, *_ = log_of(monkeypatch, quiet, 48, page=200, cost=0)
    assert failed is None and sum(u.count for c in log.uses.values() for u in c.values()) == len(quiet)


def test_a_log_that_asks_to_slow_down_is_asked_again(tenant, monkeypatch):
    held = app_of(tenant)["passwordCredentials"] or app_of(tenant)["keyCredentials"]
    tenant.sign_ins = [sign_in(tenant, KEY, 1)]
    real, refused = tenant._route, []

    def route(path, query):
        if path == LOG and len(refused) < 2:
            refused.append(path)
            return 429, {"error": {"code": "TooManyRequests", "message": "slow down"}}
        return real(path, query)

    monkeypatch.setattr(tenant, "_route", route)
    snap, payload = scan()
    assert len(refused) == 2 and held and KEY in [i.key_id for i in use(payload).items] and not any("read only from" in w for w in snap.warnings)
