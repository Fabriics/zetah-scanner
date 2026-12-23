"""Text chosen by whoever can name something in the tenant: it must not reach a command, nor stop the scan."""

import json
import re
import shlex
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader

from fake_graph import FakeGraph, install
from src.nhi_scanner import collector
from src.nhi_scanner.cli import main
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
APP = "payments-api"
GH = "https://token.actions.githubusercontent.com"
CREATE = "az ad app federated-credential create --id 721f86b6-720c-5b98-9376-f38c527dee54 --parameters '{\"audiences\":[\"x' ; touch PWNED ; '\"]}'"


def _federated(issuer, subject="repo:demo-corp/payments:pull_request", audiences=("api://AzureADTokenExchange",)):
    """The findings on GitHub trusts of an app whose only credential is this one."""
    snap = build_demo_snapshot(NOW)
    app = next(a for a in snap.applications if a["displayName"] == APP)
    snap.app_federated_credentials = {app["id"]: [
        {"id": "fic-x", "name": "github", "issuer": issuer, "subject": subject, "audiences": list(audiences)}]}
    snap.mi_federated_credentials = {}
    return [f for f in run_scan(snap, now=NOW).findings if f.rule_id == "NHI-SEC-006"]


def _words(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    return list(lexer)


def _starts_a_command(line, word="touch"):
    """Whether ``word`` would run if a shell read ``line``: it follows a separator outside quotes."""
    words = _words(line)
    return any(b == word and set(a) <= set(";|&") for a, b in zip(words, words[1:]))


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


def test_the_command_that_replaces_a_credential_takes_no_quote_from_the_tenant():
    evil = "x' ; touch /tmp/pwned ; '"
    for issuer, audience in ((f"{GH}/{evil}", "api://ok"), (GH, evil), (GH, "a\n'")):
        (f,) = _federated(issuer, None, [audience])
        assert not re.search("pwned|touch", f.remediation_cli)
        (line,) = [x for x in f.remediation_cli.splitlines() if "--parameters" in x]
        assert line.count("'") == 2 and json.loads(line.split("'")[1])


@pytest.mark.parametrize("held", [
    f"# {CREATE}",  # what 0.2.0 and 0.3.0 wrote for a credential with a hostile audience
    f"#{CREATE}", f"#   {CREATE}", f"## {CREATE}", f"# # {CREATE}",
    "# az ad app federated-credential update --id x --federated-credential-id f ; touch PWNED",
    "# az ad app delete --id x && touch PWNED",
    "# az identity federated-credential delete --name x | touch PWNED",
], ids=["as 0.3.0 wrote it", "no space", "three spaces", "two hashes", "hash twice", "update", "delete", "managed identity"])
def test_a_held_command_of_a_saved_payload_is_checked_again(tmp_path, held):
    """It is there to be enabled, so commented out is not enough. A payload saved by an older version brings back what
    the rules no longer write."""
    assert _starts_a_command(held.lstrip("# "))
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    data["findings"][0]["remediation_cli"] = f"# Move the workflow first:\n{held}"
    saved, again, pdf = tmp_path / "saved.json", tmp_path / "again.json", tmp_path / "r.pdf"
    saved.write_text(json.dumps(data), encoding="utf-8")
    assert main(["--from-json", str(saved), "--quiet", "--json", str(again), "--pdf", str(pdf)]) == 0
    lines = json.loads(again.read_text(encoding="utf-8"))["findings"][0]["remediation_cli"].splitlines()
    left = [x for x in lines if "PWNED" in x and "[blocked" not in x]
    assert not left, f"back in the JSON as it was: {left}"
    text = " ".join(" ".join(p.extract_text() for p in PdfReader(str(pdf)).pages).split())
    assert "PWNED" not in text or "[blocked" in text, "back in the PDF as it was"


def test_a_name_in_a_comment_does_not_run_in_an_interactive_zsh():
    """zsh, the default shell of macOS, does not know comments when it is interactive: "#" is an unknown command, and what
    follows a ";" runs. The names of a chain are written in comments, between quotes that a quote in the name closes."""
    snap = build_demo_snapshot(NOW)
    for sp in snap.service_principals:
        if sp["displayName"] == "ci-deploy-pipeline":
            sp["displayName"] = "ci'; touch PWNED; '"
    chains = [f for f in run_scan(snap, now=NOW).findings if f.rule_id.startswith("NHI-CHAIN")]
    assert chains
    ran = [x for f in chains for x in f.remediation_cli.splitlines() if "PWNED" in x and _starts_a_command(x)]
    assert not ran, f"{len(ran)} lines run a command chosen by who named the app: {ran[0]}"


def test_what_a_saved_payload_may_say_stays_as_it_is(tmp_path):
    """The other side of checking held commands again: today's own, and a comment that quotes the tenant, are not touched."""
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    data["findings"][0]["remediation_cli"] = "# Break the chain at step 2: remove Contributor of 'Contoso HR (test)' on /subscriptions/x."
    before = [f["remediation_cli"] for f in data["findings"]]
    saved, again = tmp_path / "saved.json", tmp_path / "again.json"
    saved.write_text(json.dumps(data), encoding="utf-8")
    assert main(["--from-json", str(saved), "--quiet", "--json", str(again)]) == 0
    assert [f["remediation_cli"] for f in json.loads(again.read_text(encoding="utf-8"))["findings"]] == before


def test_half_an_emoji_in_any_name_graph_returns_does_not_stop_the_scan(monkeypatch):
    tenant = build_demo_snapshot(NOW)
    half = json.loads('"Paola \\ud83d"')
    tenant.applications[0]["displayName"] = tenant.service_principals[0]["notes"] = half
    install(monkeypatch, FakeGraph(tenant))
    text = run_scan(collector.collect(include_azure_rbac=False), now=NOW).model_dump_json()
    assert "Paola \ufffd" in text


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
