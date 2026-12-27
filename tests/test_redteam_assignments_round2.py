"""Second round of attacks on "who uses an app" and on the GitHub issuer check: the ones the scanner withstands. The ones
that once worked are in test_redteam_assignments_round2_closed.py."""

import json
import random
import time
from datetime import datetime, timezone

import pytest

from src.nhi_scanner import collector
from src.nhi_scanner.cli import main
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import MAX_LISTED, AssignmentsSection, ZetahScanPayload
from src.nhi_scanner.rules import _canonical_issuer, imitates_github, is_github_issuer

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
GH = "https://token.actions.githubusercontent.com"


def _sp(snap, name="payments-api"):
    return next(s for s in snap.service_principals if s["displayName"] == name)


def _assignments(rows):
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap)
    snap.app_assignments[sp["id"]] = rows
    p = run_scan(snap, now=NOW)
    return next(e.record.assignments for e in p.entities if e.entity_id == sp["id"]), p


# --- issuers ---------------------------------------------------------------------------------------------------------- #

def test_whatever_starts_like_github_is_one_or_the_other():
    rnd = random.Random(1)
    atoms = ["@", "\\", "/", "?", "#", ":", "443", ".", "evil.example", GH[8:], "\t", "\n", " ", "%2e", "\u3002", "\u200b", "[", "'", "\ud83d"]
    for _ in range(20_000):
        issuer = GH + "".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 6)))
        assert is_github_issuer(issuer) != imitates_github(issuer), ascii(issuer)
        if is_github_issuer(issuer):
            assert not set(_canonical_issuer(issuer)) & set("'\"\\;$`@?# \n\t"), ascii(issuer)


# --- commands --------------------------------------------------------------------------------------------------------- #

def test_what_a_saved_payload_may_say_stays_as_it_is(tmp_path):
    """The other side of checking held commands again: today's own, and a comment that quotes the tenant, are not touched."""
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    data["findings"][0]["remediation_cli"] = "# Break the chain at step 2: remove Contributor of 'Contoso HR (test)' on /subscriptions/x."
    before = [f["remediation_cli"] for f in data["findings"]]
    saved, again = tmp_path / "saved.json", tmp_path / "again.json"
    saved.write_text(json.dumps(data), encoding="utf-8")
    assert main(["--from-json", str(saved), "--quiet", "--json", str(again)]) == 0
    assert [f["remediation_cli"] for f in json.loads(again.read_text(encoding="utf-8"))["findings"]] == before


# --- the time given to the optional reads ----------------------------------------------------------------------------- #

def test_the_limit_ends_with_the_reads_even_after_an_error(monkeypatch):
    http = collector._Http(None, "", collector.GRAPH)
    for error in (collector.CollectionError, KeyError, KeyboardInterrupt):
        with pytest.raises(error), http.optional():
            http._patience.lose(10**6)
            raise error("x")
        assert http._patience is None


def test_ordinary_throttling_costs_a_large_tenant_nothing(monkeypatch):
    """One read in twenty told to wait ten seconds, on 5,000 apps read one by one."""
    count, real_sleep = [], time.sleep

    class Answer:
        text, headers = "{}", {"Retry-After": "10"}

        def __init__(self, status):
            self.status_code = status

        def json(self):
            return {"value": []}

    def get(self, url, params=None, **_kw):
        count.append(url)
        return Answer(400 if url.endswith("/servicePrincipals") else 429 if len(count) % 20 == 0 else 200)

    monkeypatch.setattr(collector.requests.Session, "get", get)
    monkeypatch.setattr(collector._Http, "_auth_header", lambda self: {})
    monkeypatch.setattr(collector.time, "sleep", lambda s: real_sleep(0))
    warnings = []
    out = collector._read_assignments(collector._Http(None, "", collector.GRAPH), [{"id": f"a{i}"} for i in range(5000)], warnings)
    assert len(out) == 5000 and warnings == []


# --- half an emoji ---------------------------------------------------------------------------------------------------- #

@pytest.mark.parametrize("text", ['1e999', '1.10', '12345678901234567890123', '-0.0', '"\\ud83d\\ude00"', '"\\u0000\\u2028\\\\ud83d"', '"?"', 'null'])
def test_the_repair_changes_nothing_that_is_whole(text):
    for beside in ('"x"', '"\\ud83d"'):  # also when something next to it is repaired
        body = json.loads(f'{{"value": [{{"v": {text}, "other": {beside}}}]}}')
        assert repr(collector._whole_text(body)["value"][0]["v"]) == repr(body["value"][0]["v"])


def test_an_answer_that_can_be_read_can_be_repaired():
    """At any depth: the check must not stop on an answer the reader took."""
    for depth in (100, 1000, 5000, 9000):
        try:
            body = json.loads('{"value":[],"x":' + "[" * depth + "]" * depth + "}")
        except RecursionError:
            continue
        assert collector._whole_text(body) is body


# --- the section ------------------------------------------------------------------------------------------------------ #

def test_no_mix_of_principals_breaks_the_section_or_its_order():
    rnd = random.Random(7)
    kinds = ["User", "Group", "ServicePrincipal", "Robot", None, 7]
    for size in (0, 1, 99, 100, 101, 130, 400):
        for mix in (kinds, ["Group"], ["User", "ServicePrincipal"], [None]):
            rows = [{"principalId": f"p{rnd.randint(0, size)}", "principalDisplayName": rnd.choice(["same", None, f"n{i}", 7])}
                    for i in range(size)]
            kind = {r["principalId"]: rnd.choice(mix) for r in rows}
            name = {r["principalId"]: r["principalDisplayName"] for r in rows}
            rows = [{**r, "principalType": kind[r["principalId"]], "principalDisplayName": name[r["principalId"]]} for r in rows]
            a, p = _assignments(rows)
            assert a.total == len(kind) and len(a.items) == min(a.total, MAX_LISTED)
            assert a.users + a.groups + a.service_principals <= a.total
            listed = {i.object_type for i in a.items}
            assert len(listed) == len({str(k).lower() if k in kinds[:3] else "other" for k in kind.values()})
            assert ZetahScanPayload.model_validate_json(p.model_dump_json()) == p
            rnd.shuffle(rows)
            assert _assignments(rows)[0].items == a.items


@pytest.mark.parametrize("size, cut", [(100, False), (101, True)])
def test_the_cut_starts_after_a_hundred(size, cut):
    a, _ = _assignments([{"principalId": f"p{i}", "principalType": "User"} for i in range(size)])
    assert len(a.items) == 100 and a.total == size and ("are listed" in a.note) is cut


def test_eleven_of_one_type_still_hide_one_but_not_from_the_count():
    """Ten places a type: who can add groups and apps fills them. The count is what cannot be hidden."""
    rows = [{"principalId": f"{t}{i}", "principalType": t, "principalDisplayName": "  a"} for t, n in (("Group", 100), ("ServicePrincipal", 10))
            for i in range(n)] + [{"principalId": "x", "principalType": "ServicePrincipal", "principalDisplayName": "zed"}]
    a, _ = _assignments(rows)
    assert "x" not in {i.object_id for i in a.items} and a.service_principals == 11 and "100 of 111" in a.note


def test_ids_that_differ_by_spaces_are_two():
    a, p = _assignments([{"principalId": i, "principalType": "User"} for i in ("p", " p", "p ")])
    assert a.total == a.users == len(a.items) == 3
    ZetahScanPayload.model_validate_json(p.model_dump_json())


@pytest.mark.parametrize("fields", [{"total": 2, "users": 1}, {"total": 1, "users": 2}, {"users": 1}, {"total": 1, "users": 0, "groups": 1}])
def test_counts_that_do_not_cover_the_list_are_refused(fields):
    with pytest.raises(ValueError):
        AssignmentsSection(status="read", sources=["GET x"], read_at=NOW, **fields,
                           items=[{"object_id": f"p{i}", "object_type": "user"} for i in range(2 if fields.get("total") == 2 else 1)])
