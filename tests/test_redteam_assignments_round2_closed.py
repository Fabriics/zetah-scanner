"""Second round of attacks on "who uses an app" and on the GitHub issuer check, the ones that once worked: each test
was red until its flaw was fixed. The ones withstood are in test_redteam_assignments_round2.py."""

import collections
import json
import re
import shlex
import threading
import time
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader

from fake_graph import FakeGraph, install
from src.nhi_scanner import collector
from src.nhi_scanner.cli import main
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
GH = "https://token.actions.githubusercontent.com"
CREATE = "az ad app federated-credential create --id 721f86b6-720c-5b98-9376-f38c527dee54 --parameters '{\"audiences\":[\"x' ; touch PWNED ; '\"]}'"


def _words(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    return list(lexer)


def _starts_a_command(line, word="touch"):
    """Whether ``word`` would run if a shell read ``line``: it follows a separator outside quotes."""
    words = _words(line)
    return any(b == word and set(a) <= set(";|&") for a, b in zip(words, words[1:]))


# --- commands --------------------------------------------------------------------------------------------------------- #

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


# --- time ------------------------------------------------------------------------------------------------------------- #

def _held(monkeypatch, answer, apps, scale, pages=1):
    """Minutes the reads of who is assigned hold a scan, at least: answers and waits, each ``scale`` times shorter.
    ``answer(app, attempt)`` is (status, seconds before it comes, Retry-After); the expanded listing is refused at once."""
    lock, seconds, calls, order = threading.Lock(), collections.Counter(), collections.Counter(), {}
    real_sleep, real_clock = time.sleep, time.monotonic

    def hold(s):
        with lock:
            seconds[threading.get_ident()] += s
        real_sleep(s / scale)

    class Answer:
        text = "{}"

        def __init__(self, status, retry_after, body):
            self.status_code, self.body = status, body
            self.headers = {} if retry_after is None else {"Retry-After": retry_after}

        def json(self):
            return self.body

    def get(self, url, params=None, **_kw):
        path, _, page = url.partition("?p=")
        if path.endswith("/servicePrincipals"):
            return Answer(400, None, {})
        with lock:
            calls[url] += 1
            n, attempt = order.setdefault(path, len(order) + 1), calls[url]
        status, latency, retry_after = answer(n, attempt)
        hold(latency)
        page = int(page or 1)
        return Answer(status, retry_after, {"value": []} | ({"@odata.nextLink": f"{path}?p={page + 1}"} if page < pages else {}))

    monkeypatch.setattr(collector.requests.Session, "get", get)
    monkeypatch.setattr(collector._Http, "_auth_header", lambda self: {})
    monkeypatch.setattr(collector.time, "sleep", hold)
    monkeypatch.setattr(collector.time, "monotonic", lambda: real_clock() * scale)
    collector._read_assignments(collector._Http(None, "", collector.GRAPH), [{"id": f"a{i}"} for i in range(apps)], [])
    main_thread = seconds.pop(threading.get_ident(), 0)
    return (main_thread + max(sum(seconds.values()) / collector.PARALLEL_READS, max(seconds.values(), default=0))) / 60


LIMIT = 2 * collector.OPTIONAL_READS_WAIT / 60  # twice what the changelog promises


def test_the_time_a_gateway_takes_to_fail_is_time_lost(monkeypatch):
    """A gateway timeout comes after a minute, like a timeout of the connection, but only the pause after it is counted."""
    held = _held(monkeypatch, lambda n, k: (504, 59, None) if n % 8 else (200, 0, None), 800, 100_000)
    assert held <= LIMIT, f"{held:.0f} minutes, {collector.OPTIONAL_READS_WAIT / 60:.0f} promised"


def test_one_read_alone_loses_its_time_whole(monkeypatch):
    """A worker's wait counts for an eighth, as if seven others were losing the same time: with one app left they are not."""
    held = _held(monkeypatch, lambda n, k: (200, 0, None) if k > 5 else (429, 0, "100"), 1, 20_000, pages=200)
    assert held <= LIMIT, f"{held:.0f} minutes for one app, {collector.OPTIONAL_READS_WAIT / 60:.0f} promised"


# --- text ------------------------------------------------------------------------------------------------------------- #

def test_an_answer_cut_in_the_middle_of_an_id_leaves_no_piece_of_it(monkeypatch):
    """Only 300 characters of an error are kept, and the id across the cut is no longer the one that is looked for."""
    ids = [f"{i:08x}-aaaa-4bbb-8ccc-dddddddddddd" for i in range(0xabc00000, 0xabc00000 + 15)]

    class Answer:
        status_code, headers = 400, {}

        def __init__(self, params):
            self.text = json.dumps({"error": {"message": f"Invalid filter clause: {params['$filter']}"}})

    monkeypatch.setattr(collector.requests.Session, "get", lambda self, url, params=None, **k: Answer(params))
    monkeypatch.setattr(collector._Http, "_auth_header", lambda self: {})
    warnings = []
    collector._read_users(collector._Http(None, "", collector.GRAPH), ids, warnings)
    (said,) = warnings
    pieces = re.findall(r"abc0[0-9a-f]{4}[0-9a-f-]*", said)
    assert not pieces, f"left in the warning: {pieces}"


def test_repairing_half_an_emoji_does_not_move_the_host_of_an_issuer(monkeypatch):
    """It becomes "?", which ends the host of an address: what was another host now reads as GitHub's, and on the main
    branch as nothing to report."""
    snap = build_demo_snapshot(NOW)
    app = next(a for a in snap.applications if a["displayName"] == "payments-api")
    snap.app_federated_credentials = {app["id"]: [{
        "id": "f", "name": "github", "subject": "repo:demo-corp/payments:ref:refs/heads/main", "audiences": ["api://x"],
        "issuer": GH + json.loads('"\\ud83d"') + ".evil.example"}]}
    install(monkeypatch, FakeGraph(snap))
    p = run_scan(collector.collect(include_azure_rbac=False), now=NOW)
    assert [f for f in p.findings if f.rule_id == "NHI-SEC-006"], "no finding"
