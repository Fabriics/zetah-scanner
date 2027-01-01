import io
import re
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from azure.core.exceptions import ClientAuthenticationError
from pypdf import PdfReader
from rich.console import Console

from src.nhi_scanner import intake
from src.nhi_scanner.cli import main
from src.nhi_scanner.commands import is_safe_live
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.models import EntityType, FindingCategory, SectionStatus
from src.nhi_scanner.pdf_report import CATEGORY_RECOMMENDATION, CODE_CHARS, _access_lines, _command_lines, _Report, write_pdf_report
from src.nhi_scanner.report import render
from src.nhi_scanner.rules import RULES, RuleConfig
from src.nhi_scanner.snapshot import _PARTIAL_WARNINGS, AGENT_ID_UNREADABLE, OTHER_TENANTS, SIGN_INS_NAMELESS, SIGN_INS_UNUSABLE, UNUSABLE
from src.nhi_scanner.vendors import summary_line, vendor_view

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)


def pdf_text(path) -> tuple[PdfReader, str]:
    reader = PdfReader(str(path))
    return reader, "\n".join(page.extract_text() for page in reader.pages)


@pytest.fixture(scope="module")
def demo_payload():
    return run_scan(build_demo_snapshot(NOW), now=NOW)


def test_demo_report_contains_every_section_and_finding(demo_payload, tmp_path):
    out = write_pdf_report(demo_payload, tmp_path / "r.pdf", "Demo Corp")
    reader, text = pdf_text(out)
    assert out.read_bytes().startswith(b"%PDF")
    for section in ("Executive summary", "Risk overview", "Remediation plan", "Detailed findings",
                    "Non-human identity inventory", "Methodology & coverage"):
        assert section in text
    assert [o.title for o in reader.outline if hasattr(o, "title")][:3] == [
        "Executive summary", "Entra Agent ID readiness", "Risk overview"]
    for f in demo_payload.findings:
        assert f.rule_id in text
    for e in demo_payload.entities:
        assert e.display_name in text
    assert f"Page {len(reader.pages)} of {len(reader.pages)}" in text
    assert "28/100" in text or f"{demo_payload.metadata.hygiene_score}/100" in text
    assert reader.metadata.title == "NHI Security Assessment - Demo Corp"


def test_clean_tenant_and_missing_data_render(tmp_path):
    snap = build_demo_snapshot(NOW)
    snap.applications, snap.graph_app_role_assignments, snap.directory_role_assignments = [], [], []
    snap.service_principals = [sp for sp in snap.service_principals if sp["servicePrincipalType"] == "ManagedIdentity"]
    snap.signin_activity = None
    snap.azure_role_assignments = None
    snap.mi_federated_credentials = None  # read through Azure, which this tenant does not scan
    snap.ai_accounts = None
    snap.warnings = ["Sign-in activity unavailable (needs AuditLog.Read.All and Entra ID P1)"]
    payload = run_scan(snap, now=NOW)
    assert payload.findings == []
    _, text = pdf_text(write_pdf_report(payload, tmp_path / "clean.pdf"))
    text = " ".join(text.split())  # narrow table columns wrap labels across lines
    assert "No findings were raised" in text
    assert "Skipped: sign-in activity not available" in text
    assert "Skipped: Azure RBAC not scanned" in text
    assert "Coverage note" in text


def test_unicode_and_markup_in_names_do_not_break_rendering(demo_payload, tmp_path):
    p = demo_payload.model_copy(deep=True)
    p.entities[0].display_name = "Agent <b>evil</b> & 日本語 → ✓"
    _, text = pdf_text(write_pdf_report(p, tmp_path / "u.pdf", "Société Générale <Test>"))
    assert "Agent <b>evil</b> &" in text
    assert "Société Générale <Test>" in text


def test_bookmarks_open_the_right_page(demo_payload, tmp_path):
    reader, _ = pdf_text(write_pdf_report(demo_payload, tmp_path / "r.pdf"))

    def flat(items):
        for item in items:
            if isinstance(item, list):
                yield from flat(item)
            else:
                yield item

    targets = {o.title: reader.get_destination_page_number(o) for o in flat(reader.outline)}
    assert targets["Executive summary"] == 1
    assert targets["Entra Agent ID readiness"] == 2  # zero-based: cover, summary, readiness
    assert targets["Methodology & coverage"] > targets["Detailed findings"] > targets["Risk overview"]


def test_identity_with_many_owners_renders(demo_payload, tmp_path):
    p = demo_payload.model_copy(deep=True)
    for e in p.entities:
        e.owners = [f"person{i}@demo-corp.example" for i in range(300)]
    _, text = pdf_text(write_pdf_report(p, tmp_path / "owners.pdf"))
    assert "and 297 more" in " ".join(text.split())


def test_report_warns_before_any_command_and_states_its_limits(demo_payload, tmp_path):
    _, text = pdf_text(write_pdf_report(demo_payload, tmp_path / "r.pdf"))
    text = " ".join(text.split())
    assert "Review every command before you run it" in text
    assert "REVIEW BEFORE RUNNING" in text
    assert "full_access_as_app" in text
    assert "role-assignable groups" in text
    assert "listed as two identities" in text


def test_skipped_permission_data_is_reported_not_shown_as_zero(tmp_path):
    snap = build_demo_snapshot(NOW)
    snap.graph_app_role_assignments = None
    snap.directory_role_assignments = None
    _, text = pdf_text(write_pdf_report(run_scan(snap, now=NOW), tmp_path / "r.pdf"))
    text = " ".join(text.split())
    assert "Skipped: Graph permissions not available" in text
    assert "Skipped: directory roles not available" in text
    assert "Graph permissions, directory roles could not be evaluated" in text


def test_cli_pdf_and_from_json_roundtrip(tmp_path):
    scan_json, first_pdf, second_pdf = tmp_path / "scan.json", tmp_path / "a.pdf", tmp_path / "b.pdf"
    assert main(["--demo", "--quiet", "--json", str(scan_json), "--pdf", str(first_pdf)]) == 0
    assert main(["--from-json", str(scan_json), "--quiet", "--pdf", str(second_pdf), "--org-name", "Acme SpA"]) == 0
    _, text = pdf_text(second_pdf)
    assert "Acme SpA" in text
    assert main(["--from-json", str(scan_json), "--demo", "--quiet"]) == 1


def test_cli_rejects_invalid_saved_payload(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"metadata": {}}')
    assert main(["--from-json", str(bad), "--quiet", "--pdf", str(tmp_path / "x.pdf")]) == 1
    assert not (tmp_path / "x.pdf").exists()


def test_report_has_the_agent_id_readiness_page(demo_payload, tmp_path):
    _, text = pdf_text(write_pdf_report(demo_payload, tmp_path / "r.pdf"))
    text = " ".join(text.split())
    assert "Entra Agent ID readiness" in text and "Bring under governance first" in text
    assert "Agents already on Entra Agent ID" in text and "Nobody" in text


def test_names_with_brackets_cannot_break_the_terminal_report(tmp_path, capsys):
    snap = build_demo_snapshot(NOW)
    snap.applications[0]["displayName"] = "x [/]"
    snap.service_principals[0]["displayName"] = "[link=https://evil.example]click[/link]"
    snap.warnings = ["Sign-in activity unavailable [/] [bold]"]
    payload = run_scan(snap, now=NOW)
    render(payload, Console(width=160), "Tenant [/x]")
    out = capsys.readouterr().out
    assert "x [/]" in out and "[link=https://evil.example]click[/link]" in out and "Tenant [/x]" in out


def test_cli_scan_survives_names_with_brackets(tmp_path, monkeypatch):
    snap = build_demo_snapshot(NOW)
    snap.applications[0]["displayName"] = "x [/]"
    monkeypatch.setattr("src.nhi_scanner.demo.build_demo_snapshot", lambda: snap)
    assert main(["--demo", "--json", str(tmp_path / "s.json")]) == 0
    assert (tmp_path / "s.json").exists()


def test_failed_sign_in_gives_one_clear_message(monkeypatch, capsys):
    def no_login(**_kwargs):
        raise ClientAuthenticationError(message="\n".join(f"credential {i} unavailable" for i in range(200)))

    monkeypatch.setattr("src.nhi_scanner.collector.collect", no_login)
    assert main(["--tenant-id", "11111111-1111-4111-8111-111111111111"]) == 1
    err = " ".join(capsys.readouterr().err.split())
    assert "Run `az login" in err and "credential 7" not in err


def test_output_files_are_utf8_on_every_platform(tmp_path, monkeypatch):
    encodings = []
    real = Path.write_text

    def spy(self, data, *args, **kwargs):
        encodings.append(kwargs.get("encoding"))
        return real(self, data, *args, **kwargs)

    real_open = Path.open

    def open_spy(self, mode="r", *args, **kwargs):
        if "w" in mode:  # the payload is written in parts, through an open file
            encodings.append(kwargs.get("encoding"))
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", spy)
    monkeypatch.setattr(Path, "open", open_spy)
    assert main(["--demo", "--quiet", "--json", str(tmp_path / "s.json"), "--schema-out", str(tmp_path / "x.json")]) == 0
    # write_text may itself go through Path.open, depending on the Python version: what counts is that no write
    # falls back to the platform encoding
    assert len(encodings) >= 2 and set(encodings) == {"utf-8"}


def test_inventory_shows_access_and_credentials_of_every_identity(tmp_path):
    from datetime import datetime, timezone

    from pypdf import PdfReader

    from src.nhi_scanner.demo import build_demo_snapshot
    from src.nhi_scanner.engine import run_scan
    from src.nhi_scanner.pdf_report import write_pdf_report

    now = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
    out = write_pdf_report(run_scan(build_demo_snapshot(now), now=now), tmp_path / "r.pdf")
    text = " ".join(" ".join(p.extract_text() for p in PdfReader(str(out)).pages).split())
    assert "ACCESS & CREDENTIALS" in text
    assert "Credentials managed by Azure" in text
    assert "1 account disabled" in text
    assert "Publisher's credentials not visible here" in text


def test_attack_chain_steps_read_as_text(demo_payload, tmp_path):
    _, text = pdf_text(write_pdf_report(demo_payload, tmp_path / "c.pdf", "Demo Corp"))
    assert "Attack chain:" in text
    flat = " ".join(text.split())
    assert "WAY IN" in flat and "BREAK IT HERE" in flat and "WHERE IT ARRIVES" in flat
    assert "{'source'" not in text and "'read_at'" not in text  # nested proofs are written out, not as Python


def with_other_roads(payload, roads):
    p = payload.model_copy(deep=True)
    for f in p.findings:
        if f.rule_id == "NHI-CHAIN-001":
            f.evidence["other_roads"] = roads(f.evidence)
    return p


def test_another_road_is_one_line_that_reads_as_text(demo_payload, tmp_path):
    keys = ("door", "goal", "proven", "identities", "hops", "cut_step", "other_doors", "steps")
    p = with_other_roads(demo_payload, lambda ev: [{k: ev[k] for k in keys}, {**{k: ev[k] for k in keys}, "proven": False}])
    chain = next(f for f in p.findings if f.rule_id == "NHI-CHAIN-001")
    _, text = pdf_text(write_pdf_report(p, tmp_path / "r.pdf"))
    flat = " ".join(text.split())
    assert flat.count("The link to remove: ") >= 2 and ", not proven: '" in flat
    assert chain.evidence["steps"][1]["to_name"] in flat
    assert "{'source'" not in flat and "'read_at'" not in flat


@pytest.mark.parametrize("roads", [
    "a string", None, {"a": 1}, [None], ["x"], [[]], [{}], [{"steps": "x"}], [{"steps": [None], "goal": "g"}],
    [{"steps": [{"text": 3, "kind": "control"}], "goal": "g"}], [{"steps": [{"text": "t", "kind": "control"}], "goal": ["g"]}],
    [{"steps": [{"text": "<b>&x", "kind": "control", "to_name": {"a": "\u202e"}}], "goal": "<i>"}] * 300,
])
def test_other_roads_in_another_shape_do_not_stop_the_report(demo_payload, tmp_path, roads):
    write_pdf_report(with_other_roads(demo_payload, lambda ev: roads), tmp_path / "odd.pdf")


def test_the_summary_keeps_the_five_weightiest_recommendations(demo_payload, tmp_path):
    from src.nhi_scanner.pdf_report import _Report  # noqa: PLC0415

    recs = _Report(demo_payload, "Demo Corp").recommendations()
    reader, _ = pdf_text(write_pdf_report(demo_payload, tmp_path / "s.pdf", "Demo Corp"))
    risk = next(reader.get_destination_page_number(o) for o in reader.outline if getattr(o, "title", "") == "Risk overview")
    summary = " ".join(" ".join(reader.pages[i].extract_text().split()) for i in range(risk))
    shown = [c for c, text in recs if " ".join(text.split())[:40] in summary]
    assert len(recs) > 5 and shown == [c for c, _ in recs[:5]]


def test_chain_checks_do_not_pass_when_a_read_was_missing(tmp_path):
    snap = build_demo_snapshot()
    snap.azure_role_assignments = None  # both demo chains go through Azure: none is left
    payload = run_scan(snap)
    assert not any(f.rule_id.startswith("NHI-CHAIN") for f in payload.findings)
    _, text = pdf_text(write_pdf_report(payload, tmp_path / "gap.pdf"))
    assert " ".join(text.split()).count("None found, not all read") == 2


@pytest.mark.parametrize("steps", [
    "a string", [], [None], [{"text": "x"}], [{"text": 3, "proofs": []}], [{"text": "not in the finding", "proofs": []}],
    [{"text": "1", "proofs": ["x"]}], [{"text": "1", "proofs": []}] * 400,
])
def test_a_chain_in_another_shape_is_shown_as_text(demo_payload, tmp_path, steps):
    """A saved payload can carry any evidence: the report falls back to the text of the finding, and never stops."""
    p = demo_payload.model_copy(deep=True)
    for f in p.findings:
        if f.rule_id.startswith("NHI-CHAIN"):
            f.evidence = {"cut_step": {"a": 1}, "steps": steps}
    _, text = pdf_text(write_pdf_report(p, tmp_path / "odd.pdf"))
    flat = " ".join(text.split())
    assert "WAY IN" not in flat and "GitHub Actions can sign in as" in flat


def test_a_step_that_is_not_proven_says_so(demo_payload, tmp_path):
    p = demo_payload.model_copy(deep=True)
    chain = next(f for f in p.findings if f.rule_id == "NHI-CHAIN-001")
    chain.evidence["steps"][0]["proven"] = None
    _, text = pdf_text(write_pdf_report(p, tmp_path / "hyp.pdf"))
    assert "WAY IN, NOT PROVEN" in " ".join(text.split())


def test_names_cannot_hide_or_reorder_text(demo_payload, tmp_path):
    p = demo_payload.model_copy(deep=True)
    p.entities[0].display_name = "Łódź\u202egnp.exe\u200b\x07\u00adend"
    _, text = pdf_text(write_pdf_report(p, tmp_path / "bidi.pdf", "\u202eevil " + "W" * 400))
    assert "Łódź?gnp.exe???end" in "".join(text.split("\n"))  # Latin letters are drawn, controls are not
    assert not any(c in text for c in "\u202e\u200b\x07\u00ad")


def test_the_cover_says_what_to_do_first(demo_payload):
    from src.nhi_scanner.pdf_report import _Report  # noqa: PLC0415

    p = demo_payload.model_copy(deep=True)
    n = p.metadata.summary_counts.by_severity
    said = []
    for counts in ((2, 5, 1, 0), (1, 0, 0, 0), (0, 3, 1, 1), (0, 0, 2, 1), (0, 0, 0, 0)):
        n.critical, n.high, n.medium, n.low = counts
        said.append(_Report(p, "x").headline())
    assert said == ["2 critical findings need action now.", "1 critical finding needs action now.",
                    "No critical finding, 3 high to fix within 30 days.",
                    "No critical or high finding, 3 smaller to schedule.", "No finding in the checks that ran."]


def test_the_report_uses_its_own_fonts_and_ships_their_licence(demo_payload, tmp_path):
    reader, text = pdf_text(write_pdf_report(demo_payload, tmp_path / "f.pdf"))
    used = {str(f.get_object()["/BaseFont"]) for page in reader.pages for f in page["/Resources"]["/Font"].values()}
    assert any("Inter-Bold" in u for u in used) and any("JetBrainsMono" in u for u in used)
    assert "·" not in text
    licence = Path("src/nhi_scanner/fonts/OFL.txt").read_text()
    assert "SIL OPEN FONT LICENSE Version 1.1" in licence and "JetBrains Mono" in licence


# --------------------------------------------------------------------------- #
# What the report says to decide, and what it says when something was not read
# --------------------------------------------------------------------------- #

USER = "#microsoft.graph.user"


def _report(snap):
    p = run_scan(snap, now=NOW)
    return p, _Report(p, "x")


def _sp(snap, name):
    return next(s for s in snap.service_principals if s["displayName"] == name)


def _entity(p, name, *kinds):
    kinds = kinds or (EntityType.SERVICE_PRINCIPAL, EntityType.AI_AGENT, EntityType.MANAGED_IDENTITY)
    return next(e for e in p.entities if e.display_name == name and e.entity_type in kinds)


def _advice(r, e):
    return " ".join(r.decide(r.by_entity[e.entity_id][0], e) if r.by_entity[e.entity_id] else
                    [r.who_decides(e), r.before_changing(e) or ""])


@pytest.mark.parametrize("last", [None, NOW - timedelta(days=10), NOW - timedelta(days=200)])
def test_the_report_never_says_to_disable_a_microsoft_service(last):
    p, r = _report(build_demo_snapshot(NOW))
    e = _entity(p, "Office 365 Exchange Online")
    e.last_sign_in = last
    text = _advice(r, e)
    assert "disable" not in text and "Microsoft service" in text and "Recommended:" in text


@pytest.mark.parametrize("days,says", [
    (-3, "later than the scan"), (0, "something uses it"), (6, "something uses it"), (7, "monthly or quarterly"),
    (8, "monthly or quarterly"), (89, "monthly or quarterly"), (90, "disable it first"), (400, "disable it first"),
])
def test_only_a_long_silence_suggests_to_disable(days, says):
    p, r = _report(build_demo_snapshot(NOW))
    e = _entity(p, "payments-api")
    e.last_sign_in = p.metadata.scan_timestamp - timedelta(days=days)
    text = r.before_changing(e)
    assert says in text and ("disable" in text) == (says == "disable it first")


DISABLE = re.compile(r"\bdisable\b(?! that)")


@pytest.mark.parametrize("created,says,disable", [
    (0, "may not have started working yet", False), (5, "may not have started working yet", False),
    (89, "89 days before the scan: it may not have started", False), (-2, "its creation date was not read", False),
    (90, "in the 90 days since it was created", True), (400, "in the 400 days since it was created", True),
    (None, "its creation date was not read or cannot be right: it may be new", False),
    (datetime(1, 1, 1, tzinfo=timezone.utc), "its creation date was not read", False),  # .NET's "no date"
])
def test_a_new_identity_that_never_signed_in_is_not_told_to_be_disabled(created, says, disable):
    p, r = _report(build_demo_snapshot(NOW))
    e = _entity(p, "payments-api")
    e.last_sign_in = None
    e.created_datetime = NOW - timedelta(days=created) if isinstance(created, int) else created
    text = r.before_changing(e)
    assert says in text and bool(DISABLE.search(text)) is disable


@pytest.mark.parametrize("last,created,says", [
    (datetime(1, 1, 1, tzinfo=timezone.utc), 400, "is not a possible date"),
    (NOW - timedelta(days=200), 100, "is earlier than its creation"),
    (NOW + timedelta(days=30), 400, "is later than the scan"),
])
def test_a_sign_in_date_that_cannot_be_right_is_no_silence(last, created, says):
    snap = build_demo_snapshot(NOW)
    app = next(a for a in snap.applications if a["displayName"] == "legacy-hr-sync")
    snap.signin_activity[app["appId"]] = last
    app["createdDateTime"] = (NOW - timedelta(days=created)).isoformat()
    p, r = _report(snap)
    e = _entity(p, "legacy-hr-sync")
    assert says in r.before_changing(e) and not DISABLE.search(r.before_changing(e))
    assert "(unreliable)" in r.last_seen(e) and "cannot be right" in r.involved(e)
    assert not [f for f in p.findings if f.rule_id.startswith("NHI-DORM") and f.entity_name == "legacy-hr-sync"]
    assert any(w.startswith(SIGN_INS_UNUSABLE) and app["appId"] in w for w in p.metadata.collection_warnings)
    assert r.checked(FindingCategory.DORMANT_NHI) == "some"


def test_a_sign_in_of_this_week_counts_even_before_the_creation_date():
    p, r = _report(build_demo_snapshot(NOW))
    e = _entity(p, "payments-api")
    e.last_sign_in, e.created_datetime = NOW - timedelta(days=5), NOW - timedelta(days=1)
    assert "something uses it" in r.before_changing(e)
    e.last_sign_in = NOW + timedelta(hours=1)  # a clock an hour ahead is not a wrong date
    assert "something uses it" in r.before_changing(e)


def test_a_sign_in_without_a_readable_date_is_never_never(tmp_path):
    snap = build_demo_snapshot(NOW)
    app_id = _sp(snap, "marketing-analytics-poc")["appId"]  # never used in the demo: NHI-DORM-002 fires on it
    snap.signin_activity[app_id], snap.signin_unreadable = None, {app_id}
    p, r = _report(snap)
    e = _entity(p, "marketing-analytics-poc")
    assert "whether and when it was used is not known" in r.before_changing(e) and r.last_seen(e) == "Not read"
    assert e.record.activity.status is SectionStatus.NOT_READ
    assert not [f for f in p.findings if f.rule_id == "NHI-DORM-002" and f.entity_name == "marketing-analytics-poc"]
    text = " ".join(pdf_text(write_pdf_report(p, tmp_path / "r.pdf"))[1].split())
    assert "None found, not all read" in text and app_id in text


@pytest.mark.parametrize("name,change,says", [
    ("func-invoice-processor", {}, "whoever runs the Azure resource"),
    ("Finance Copilot Agent", {}, "accepts other tenants"),
    ("payments-api", {"last_sign_in": NOW - timedelta(days=3)}, "make sure nothing stopped working"),
    ("payments-api", {"last_sign_in": NOW - timedelta(days=200)}, "enable it again, then clean up"),
    ("payments-api", {"last_sign_in": NOW + timedelta(days=30)}, "cannot be right: it may have been in use"),
    ("payments-api", {"last_sign_in": NOW - timedelta(days=20), "created_datetime": NOW - timedelta(days=5)}, "cannot be right"),
    ("payments-api", {"last_sign_in": None, "created_datetime": NOW - timedelta(days=3)}, "created 3 days before the scan"),
    ("payments-api", {"last_sign_in": None, "created_datetime": None}, "creation date was not read"),
    ("payments-api", {"last_sign_in": None, "created_datetime": NOW - timedelta(days=400)}, "enable it again, then clean up"),
])
def test_a_disabled_identity_is_cleaned_up_only_when_that_breaks_nothing(name, change, says):
    p, r = _report(build_demo_snapshot(NOW))
    e = _entity(p, name)
    e.is_enabled = False
    for k, v in change.items():
        setattr(e, k, v)
    assert "already disabled" in r.before_changing(e) and says in r.before_changing(e)


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("report_read", [True, False])
def test_unread_sign_ins_never_lead_to_disable_or_clean_up(enabled, report_read):
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap, "legacy-hr-sync")
    sp["accountEnabled"] = enabled
    if report_read:
        snap.signin_activity[sp["appId"]], snap.signin_unreadable = None, {sp["appId"]}
    else:
        snap.signin_activity = None
    p, r = _report(snap)
    text = r.before_changing(_entity(p, "legacy-hr-sync"))
    assert "Ask before" in text or "ask before" in text
    assert "disable it first" not in text and "then clean up" not in text


@pytest.mark.parametrize("enabled", [True, False])
def test_an_audience_that_was_not_read_is_not_this_tenant_only(enabled):
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap, "legacy-hr-sync")
    sp["accountEnabled"] = enabled
    next(a for a in snap.applications if a["appId"] == sp["appId"])["signInAudience"] = None
    p, r = _report(snap)
    for e in (x for x in p.entities if x.display_name == "legacy-hr-sync"):
        assert "which tenants the app accepts was not read" in r.before_changing(e)
        assert "disable it first" not in r.before_changing(e) and "then clean up" not in r.before_changing(e)
    if enabled:
        f = next(f for f in p.findings if f.rule_id == "NHI-DORM-001" and f.entity_name == "legacy-hr-sync")
        assert not [ln for ln in f.remediation_cli.splitlines() if ln and not ln.startswith("#")]


def test_what_was_partly_read_is_said_wherever_the_report_counts_it(tmp_path):
    snap = build_demo_snapshot(NOW)
    vendor = _sp(snap, "Acme Cloud Backup")
    snap.signin_activity[_sp(snap, "payments-api")["appId"]] = datetime(1, 1, 1, tzinfo=timezone.utc)
    snap.signin_unreadable = {vendor["appId"]}
    snap.signin_activity[vendor["appId"]] = None
    p, r = _report(snap)
    text = " ".join(pdf_text(write_pdf_report(p, tmp_path / "r.pdf"))[1].split())
    assert "Dormant or unused with valid credentials, not all read" in text and "Partly read" in text
    assert r.checked(FindingCategory.ATTACK_CHAIN) == "all"  # no chain rests on a sign-in
    assert "cannot be right" in _entity(p, "payments-api").record.activity.note
    assert not [f for f in p.findings if f.entity_id == vendor["id"] and f.evidence.get("sign_in_read") is True]
    con = Console(file=io.StringIO(), width=220)
    render(p, con)
    assert "unclear date" in con.file.getvalue() and "not read" in con.file.getvalue()
    p.metadata.collection_warnings = []  # a scan saved before the warning existed
    assert _Report(p, "x").checked(FindingCategory.DORMANT_NHI) == "some"


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("org", ["tenant", None])
def test_an_app_whose_registration_was_not_read_may_accept_other_tenants(enabled, org):
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap, "legacy-hr-sync")
    app = next(a for a in snap.applications if a["appId"] == sp["appId"])
    snap.applications.remove(app)
    sp.update(accountEnabled=enabled, passwordCredentials=app["passwordCredentials"],
              appOwnerOrganizationId=snap.tenant_id if org else None)
    p, r = _report(snap)
    e = _entity(p, "legacy-hr-sync")
    assert "which tenants the app accepts was not read" in r.before_changing(e)
    found = [f for f in p.findings if f.rule_id == "NHI-DORM-001" and f.entity_id == e.entity_id]
    assert bool(found) is enabled
    assert not [ln for f in found for ln in f.remediation_cli.splitlines() if ln and not ln.startswith("#")]


@pytest.mark.parametrize("enabled", [True, False])
def test_rows_without_an_application_id_leave_never_used_unproven(enabled):
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap, "marketing-analytics-poc")
    sp["accountEnabled"] = enabled
    snap.signin_nameless, snap.warnings = 1, [*snap.warnings, f"{SIGN_INS_NAMELESS}: 1 left out"]
    p, r = _report(snap)
    text = r.before_changing(_entity(p, "marketing-analytics-poc"))
    assert "rows that name no application" in text and "disable it first" not in text and "then clean up" not in text
    found = [f for f in p.findings if f.rule_id == "NHI-DORM-002" and f.entity_name == "marketing-analytics-poc"]
    assert bool(found) is enabled
    assert not [ln for f in found for ln in f.remediation_cli.splitlines() if ln and not ln.startswith("#")]
    e = _entity(p, "legacy-hr-sync")  # a sign-in that was read is still a sign-in
    assert "disable it first" in r.before_changing(e)


def test_the_summary_asks_before_it_says_to_disable():
    text = CATEGORY_RECOMMENDATION[FindingCategory.DORMANT_NHI]
    assert text.index("Confirm") < text.index("disable")
    for r in RULES:
        if r.rule_id.startswith("NHI-DORM"):
            assert r.action.startswith("Confirm") and "disable" in r.action


def _person(name, enabled=True, kind=USER):
    return {"@odata.type": kind, "id": f"id-{name}", "userPrincipalName": name if kind == USER else None,
            "displayName": name, "accountEnabled": enabled}


@pytest.mark.parametrize("owners,says,never", [
    ([_person("gone@x", False)], "every recorded owner is disabled", "Decide with"),
    ([_person("gone@x", False), _person("here@x")], "Decide with here@x. The account of gone@x is disabled.", "every"),
    ([_person("robot", True, "#microsoft.graph.servicePrincipal")], "No person answers for this identity, only robot",
     "Decide with"),
    ([], "Nobody answers for this identity", "Decide with"),
])
def test_the_decision_goes_to_a_person_who_can_answer(owners, says, never):
    snap = build_demo_snapshot(NOW)
    sp = _sp(snap, "legacy-hr-sync")
    for o in [sp, *(a for a in snap.applications if a["appId"] == sp["appId"])]:
        o["owners"] = owners
    p, r = _report(snap)
    text = _advice(r, _entity(p, "legacy-hr-sync"))
    assert says in text and never not in text


def test_an_active_sponsor_answers_when_the_owner_is_disabled():
    snap = build_demo_snapshot(NOW)
    agent = next(a for a in snap.service_principals if a["displayName"] == "Procurement Agent")
    agent["owners"], agent["sponsors"] = [_person("gone@x", False)], [_person("sponsor@x")]
    p, r = _report(snap)
    e = _entity(p, "Procurement Agent")
    assert "Decide with sponsor@x. The account of gone@x is disabled." in r.who_decides(e)
    assert "sponsor@x, gone@x (account disabled)" in r.involved(e)


def test_what_cannot_be_disabled_is_not_told_to_be():
    snap = build_demo_snapshot(NOW)
    _sp(snap, "legacy-hr-sync")["accountEnabled"] = False
    app_id = _sp(snap, "marketing-analytics-poc")["appId"]
    snap.service_principals = [s for s in snap.service_principals if s.get("appId") != app_id]
    p, r = _report(snap)
    off, app = _entity(p, "legacy-hr-sync"), _entity(p, "marketing-analytics-poc", EntityType.APP_REGISTRATION)
    assert "already disabled" in r.before_changing(off) and "<b>disabled</b>" in r.involved(off)
    assert "no service principal in this tenant" in r.before_changing(app) and "no sign-in recorded" not in r.involved(app)


def test_a_sign_in_that_was_not_read_is_never_none():
    snap = build_demo_snapshot(NOW)
    for a in snap.service_principals:
        if a["displayName"] == "Procurement Agent":
            a["appId"] = None  # the sign-in report is keyed by application
    p, r = _report(snap)
    e = _entity(p, "Procurement Agent")
    assert "not read" in r.before_changing(e) and "sign-ins not read" in r.involved(e) and r.last_seen(e) == "Not read"
    snap.signin_activity = None
    p, r = _report(snap)
    e = _entity(p, "payments-api")
    assert "not read" in r.before_changing(e) and r.last_seen(e) == "Not read"


def test_permissions_credentials_and_sponsors_not_read_never_look_empty():
    snap = build_demo_snapshot(NOW)
    snap.app_federated_credentials = None
    for a in snap.service_principals:
        if a["displayName"] == "Sales Outreach Agent":
            a.pop("sponsors", None)
            a["owners"] = []
    p, r = _report(snap)
    vendor, agent = _entity(p, "Acme Backup for SharePoint"), _entity(p, "Sales Outreach Agent")
    assert "No Graph permissions or roles" in _access_lines(vendor, NOW)  # it holds Sites.FullControl.All
    assert "Blueprint credentials not read" in _access_lines(agent, NOW)
    assert "federated credentials not read" in _access_lines(_entity(p, "Helpdesk Assistant"), NOW)[-1]
    assert "No credentials" not in str([_access_lines(e, NOW) for e in p.entities])
    assert r.owner_cell(agent, 90) == "Sponsors not read" and "were not read" in r.who_decides(agent)


def test_a_check_that_did_not_run_is_not_a_zero(tmp_path):
    snap = build_demo_snapshot(NOW)
    snap.signin_activity = snap.azure_role_assignments = snap.mi_federated_credentials = snap.ai_accounts = None
    snap.graph_app_role_assignments = None
    p, r = _report(snap)
    assert r.checked(FindingCategory.AZURE_RBAC_PRIVILEGE) == r.checked(FindingCategory.DORMANT_NHI) == "none"
    assert r.checked(FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS) == "some"
    text = " ".join(pdf_text(write_pdf_report(p, tmp_path / "r.pdf"))[1].split())
    assert text.count("Not checked") >= 2 and "so what they can do by themselves is unknown" in text


@pytest.mark.parametrize("command", [
    "az role assignment delete --ids " + "/a" * 150,
    "az ad app federated-credential create --id x --parameters '" + '{"subject": "repo:<ORG>/<REPO>:environment:production", "audiences": ['
    + '"api://x", ' * 30 + "\"api://y\"]}'",
    'az role assignment delete --ids "' + "/a(b)" * 120 + '"',
    "az ad app show --id " + "w" * 90 + "  # " + "why this is here " * 20,
])
def test_a_wrapped_command_still_runs_as_one(command):
    assert is_safe_live(command)
    lines = _command_lines(command)
    assert len(lines) > 1 and max(map(len, lines)) <= CODE_CHARS
    live = [ln for ln in lines if not ln.startswith("# ")]
    assert all(ln.endswith("\\") for ln in live[:-1]) and not live[-1].endswith("\\")
    # no break inside quotes: a backslash is text in single ones, and a line copied alone would have lost them
    assert all(ln.replace('"', "").count("'") % 2 == 0 and ln.replace("'", "").count('"') % 2 == 0 for ln in live)
    held = _command_lines("# " + command)  # left for the reader to enable: the same once one "#" is removed
    assert len(held) > 1 and all(ln.startswith("# ") and len(ln) <= CODE_CHARS for ln in held)
    enabled = "\n".join(ln[2:] for ln in held).replace("\\\n", "").split("\n")[0]
    assert shlex.split(enabled) == shlex.split(command, comments=True)
    # a shell drops a backslash with its newline: what is left are the words of the original command
    assert shlex.split("\n".join(live).replace("\\\n", "")) == shlex.split(command, comments=True)


@pytest.mark.parametrize("last", [None, NOW - timedelta(days=200)])
@pytest.mark.parametrize("name,says", [
    ("Finance Copilot Agent", "accepts other tenants"), ("func-invoice-processor", "whoever runs the Azure resource"),
])
def test_silence_is_no_reason_to_disable_what_the_dormancy_rules_skip(name, says, last):
    p, r = _report(build_demo_snapshot(NOW))
    e = _entity(p, name)
    e.last_sign_in = last
    assert says in r.before_changing(e) and "disable" not in r.before_changing(e)


def test_long_names_of_sponsors_do_not_stop_the_report(tmp_path):
    snap = build_demo_snapshot(NOW)
    agent = next(a for a in snap.service_principals if a["displayName"] == "Sales Outreach Agent")
    agent["sponsors"] = [{"@odata.type": "#microsoft.graph.group", "id": f"g{i}", "displayName": f"{i}" + "W" * 255}
                         for i in range(4)]
    assert write_pdf_report(run_scan(snap, now=NOW), tmp_path / "r.pdf").exists()


def test_apis_that_refused_never_make_a_vendor_look_harmless(tmp_path):
    snap = build_demo_snapshot(NOW)
    snap.resource_app_role_assignments = dict.fromkeys(snap.resource_app_role_assignments)
    snap.delegated_permission_grants = None
    p, r = _report(snap)
    apps = [a for v in vendor_view(p) for a in v.apps]
    assert apps and not any(a.all_apis_read or a.delegated_read for a in apps)
    assert "there may be more" in summary_line(vendor_view(p))
    text = " ".join(pdf_text(write_pdf_report(p, tmp_path / "r.pdf"))[1].split())
    assert "None on Microsoft Graph Exchange or SharePoint not read" in text and "None tenant-wide" not in text


@pytest.mark.parametrize("graph", [True, False])
def test_a_subscription_that_refused_is_not_a_pass(graph, tmp_path):
    snap = build_demo_snapshot(NOW)
    snap.azure_role_assignments, snap.partial_reads = [], {"azure_role_assignments"}
    snap.warnings = ["Azure RBAC not read for subscription x. [403]"]
    if not graph:  # then the chain rules do not run, and only the warning of the collector says it
        snap.graph_app_role_assignments = None
    p, r = _report(snap)
    rules = {x.rule_id: x for x in RULES}
    assert not r.read_in_full(rules["NHI-RBAC-001"]) and r.read_in_full(rules["NHI-SEC-001"])
    assert r.checked(FindingCategory.AZURE_RBAC_PRIVILEGE) == "some"
    text = " ".join(pdf_text(write_pdf_report(p, tmp_path / "r.pdf"))[1].split())
    assert "takeover rights, not all read" in text and "Azure partly read" in text


def test_takeover_rights_without_azure_say_they_are_partial(tmp_path):
    snap = build_demo_snapshot(NOW)
    snap.azure_role_assignments = None
    p, _ = _report(snap)
    text = " ".join(pdf_text(write_pdf_report(p, tmp_path / "r.pdf"))[1].split())
    assert "takeover rights, not all read" in text


@pytest.mark.parametrize("warning,partial,whole", [
    (AGENT_ID_UNREADABLE + " (needs AgentIdentity.Read.All); [403]",
     {"NHI-AGENT-001", "NHI-AGENT-002", "NHI-PERM-001", "NHI-PERM-002", "NHI-PERM-003", "NHI-RBAC-001", "NHI-RBAC-002"},
     {"NHI-SEC-001", "NHI-PERM-004"}),
    ("Sponsors of Entra Agent ID identities not readable for 2 agents", {"NHI-AGENT-001"}, {"NHI-AGENT-002", "NHI-PERM-001"}),
    ("Federated credentials of app registrations not read (needs Application.Read.All)", {"NHI-SEC-006"}, {"NHI-SEC-001"}),
    ("Federated credentials of managed identities not read: 403", {"NHI-SEC-006"}, {"NHI-SEC-001"}),
    ("Managed identity federated credentials not read for subscription x. [403]", {"NHI-SEC-006"}, {"NHI-SEC-001"}),
    ("AI accounts not read for subscription x. [403]", {"NHI-SEC-007"}, {"NHI-CHAIN-001", "NHI-SEC-006"}),
])
def test_a_read_that_failed_marks_every_check_that_rests_on_it(warning, partial, whole):
    snap = build_demo_snapshot(NOW)
    snap.warnings = [warning]
    _, r = _report(snap)
    rules = {x.rule_id: x for x in RULES}
    assert not [i for i in partial if r.read_in_full(rules[i])] and not [i for i in whole if not r.read_in_full(rules[i])]


def test_the_warnings_the_report_looks_for_are_the_ones_the_scanner_writes():
    source = Path("src/nhi_scanner/collector.py").read_text(encoding="utf-8")
    engine = Path("src/nhi_scanner/engine.py").read_text(encoding="utf-8")
    named = {AGENT_ID_UNREADABLE: "{AGENT_ID_UNREADABLE}" in source, SIGN_INS_NAMELESS: "{SIGN_INS_NAMELESS}" in source,
             SIGN_INS_UNUSABLE: "{SIGN_INS_UNUSABLE}" in engine}
    named |= {f"{UNUSABLE} {table.name}": True for table in intake.TABLES}  # the intake writes them all in one place
    assert {f"{UNUSABLE} {table.name}": table.read for table in intake.TABLES}.items() <= _PARTIAL_WARNINGS.items()
    for start in _PARTIAL_WARNINGS:
        assert start in source or named.get(start)


def test_a_run_of_continued_lines_longer_than_a_page_does_not_stop_the_report(demo_payload, tmp_path):
    p = demo_payload.model_copy(deep=True)
    p.findings[0].remediation_cli = "\n".join(["# note \\"] * 59 + ["# end"])
    assert write_pdf_report(p, tmp_path / "r.pdf").exists()


def test_subscriptions_of_other_tenants_are_not_a_missing_read_on_the_cover(demo_payload, tmp_path):
    def cover(*warnings):
        p = demo_payload.model_copy(deep=True)
        p.metadata.collection_warnings = list(warnings)
        return PdfReader(write_pdf_report(p, tmp_path / "r.pdf")).pages[0].extract_text()

    left_out = f"2 {OTHER_TENANTS}"
    assert "Some reads are missing" not in cover(left_out)
    assert "Some reads are missing" in cover(left_out, "AI accounts not read for subscription x. [403]")
