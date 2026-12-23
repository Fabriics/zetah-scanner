"""Third round of attacks on the commands a reader pastes: shells with unusual options, Windows, copies of a PDF, saved scans.
These hold."""

import json
import random
import re
import shutil
import subprocess
from datetime import datetime, timezone

import pytest
from pypdf import PdfReader

from src.nhi_scanner.cli import main
from src.nhi_scanner.commands import BLOCKED, quiet, safe_remediation
from src.nhi_scanner.demo import build_demo_snapshot, build_scale_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.pdf_report import _command_lines

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
ZSH, BASH = ["zsh", "-fi"], ["bash", "--norc", "-i"]


def paste(folder, lines, shell, setup=(), files=(), **env):
    """What a shell does with ``lines`` at its prompt: the calls to ``az``, a fake one, and the files it leaves, hidden ones too."""
    if not shutil.which(shell[0]):
        pytest.skip(f"{shell[0]} is not installed")
    log, tools, cwd = folder / "log", folder / "bin", folder / "cwd"
    tools.mkdir(parents=True), cwd.mkdir(), log.touch()
    (tools / "az").write_text(f'#!/bin/sh\necho "$*" >> "{log}"\n')
    (tools / "az").chmod(0o755)
    for name in files:
        (cwd / name).write_text("kept")
    subprocess.run(shell, input="\n".join([*setup, *lines]) + "\n", encoding="utf-8", errors="replace", cwd=cwd, capture_output=True, timeout=120,
                   env={"PATH": f"{tools}:/usr/bin:/bin", "HOME": str(folder), "TERM": "dumb", "LANG": "en_US.UTF-8", **env})
    return log.read_text().splitlines(), {x.name: x.read_text() for x in cwd.iterdir()}


def named(name, only=None):
    """The findings of the demo tenant with ``name`` added to the name of every app, or of one."""
    snap = build_demo_snapshot(NOW)
    for obj in (*snap.applications, *snap.service_principals):
        if only in (None, obj["displayName"]):
            obj["displayName"] += name
    return run_scan(snap, now=NOW)


def cmd_acts_on(line):
    """What Windows' cmd acts on in ``line``: only double quotes protect, a caret takes the next character as it is, the
    quote included, and "#" is not a comment. A reading of its rules, not cmd itself."""
    out, quoted, i = [], False, 0
    while i < len(line):
        c = line[i]
        if c == '"':
            quoted = not quoted
        elif not quoted and c == "^":
            i += 1
        elif not quoted and c in "&|<>":
            out.append(line[i:])
        i += 1
    return out


def powershell_before_comment(line):
    """The part of ``line`` PowerShell runs: up to a "#" that starts a word. There, curly quotes are quotes."""
    single, double, state = "'\u2018\u2019\u201a\u201b", '"\u201c\u201d\u201e', ""
    for i, c in enumerate(line):
        if state:
            state = "" if c in state else state
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
        else:
            state = single if c in single else double if c in double else ""
    return line


def test_the_readers_of_windows_shells_read():
    assert cmd_acts_on("a & b") and cmd_acts_on("'a & b'") and cmd_acts_on('a ^" & b "') and cmd_acts_on('"a" > b')
    assert not cmd_acts_on('"a & b"') and not cmd_acts_on("a ^& b")
    assert powershell_before_comment("a 'b # c' # d") == "a 'b # c' " and powershell_before_comment("# a; b") == ""


@pytest.mark.parametrize("shell, setup", [
    (ZSH, ""), (ZSH, "setopt rcquotes"), (ZSH, "setopt extendedglob nullglob"), (ZSH, "setopt magicequalsubst autocd globsubst shwordsplit"),
    (ZSH, "setopt cshjunkiequotes"), (ZSH, "setopt ignorebraces kshglob"), (BASH, ""), (BASH, "shopt -s extglob nullglob; set -H"),
    (BASH, "shopt -u interactive_comments"),
], ids=lambda x: x[0] if isinstance(x, list) else x or "default")
def test_no_option_of_a_shell_wakes_a_comment(tmp_path, shell, setup):
    rnd = random.Random(3)
    parts = ["'", '"', ";", "|", "&", "$(touch P)", "`touch P`", "touch P", "(", ")", "{", "}", " ", "<", ">", "\\", "!!", "!az", "#", "*", "?",
             "[", "]", "~", "^", "=az", "=(", "%", "\u2019", "\u00a0", "\u2003", "\u3000", "\u00e0", "\u0085", "e:", "{a,b}", "$'\\x3b'", "''", "az x"]
    lines = ["# " + quiet("".join(rnd.choice(parts) for _ in range(rnd.randint(2, 9)))) for _ in range(1500)]
    assert paste(tmp_path, lines, shell, [setup] if setup else []) == ([], {})


@pytest.mark.parametrize("name", ["\u2019; calc; \u2019", "'; calc; '", '"; calc; "', "#> ; calc", "`; calc", "\u201d; calc; \u201c"])
def test_powershell_finds_nothing_in_a_comment(name):
    """There "#" is a comment, also at the end of a line: what is left is what comes before it, quotes included."""
    snap = build_demo_snapshot(NOW)
    for x in (*snap.applications, *snap.service_principals, *snap.directory_role_definitions.values()):
        x["displayName"] += name
    lines = [x for f in run_scan(snap, now=NOW).findings for x in f.remediation_cli.splitlines()]
    lines += safe_remediation(f"az ad app show --id x; {name}\n# az ad app show --id x; {name}").splitlines()
    assert any("[blocked" in x for x in lines) and any("  # " in x for x in lines if x.startswith("az "))
    assert not [x for x in lines if "calc" in powershell_before_comment(x)]


def test_no_runnable_line_prints_a_new_secret():
    """A reset without a certificate writes the new secret on the terminal, commented or not."""
    for snap in (build_demo_snapshot(NOW), build_scale_snapshot(1500, now=NOW)):
        lines = [x for f in run_scan(snap, now=NOW).findings for x in f.remediation_cli.splitlines()]
        said = [x for x in lines if "credential reset" in x]
        assert said and not [x for x in said if re.match(r"[# ]*az ", x) and "--cert" not in x]


def test_the_fix_of_a_step_carries_no_name():
    steps = [s for f in named("'; touch PWNED; '").findings for s in f.evidence.get("steps", []) if isinstance(s, dict) and "fix" in s]
    assert steps and not [s for s in steps if "PWNED" in s["fix"]]


@pytest.mark.parametrize("shell", [ZSH, BASH], ids=["zsh", "bash"])
def test_a_scan_saved_by_an_older_version_is_harmless_once_reopened(tmp_path, shell):
    """The lines 0.3.0 wrote for a hostile tenant, from the JSON and from the text of the PDF."""
    data = json.loads(run_scan(build_demo_snapshot(NOW), now=NOW).model_dump_json())
    old = [
        "# Break the chain at step 2: remove Contributor of 'ci'; touch PWNED; '' on /subscriptions/x.",
        "# What this changes: 'ci $(touch PWNED)' loses Contributor on /subscriptions/x.",
        "az rest --method DELETE --url https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments/x  # Reader; touch PWNED",
        "# az keyvault secret set --vault-name \"<VAULT_NAME>\" --name a -o none --value \"$(az ad app credential reset --id x --append "
        "--display-name rotated --end-date 2027-06-01 --query password -o tsv)\"",
        "# az resource update --ids /subscriptions/x/a; touch PWNED --set properties.disableLocalAuth=true",
        "# az ad app federated-credential create --id x --parameters '{\"audiences\":[\"x' ; touch PWNED ; '\"]}'",
        "# az ad app federated-credential delete --id x --federated-credential-id y",
    ]
    for f in data["findings"]:
        f["remediation_cli"] = "\n".join(old)
    saved, again, pdf = tmp_path / "saved.json", tmp_path / "again.json", tmp_path / "r.pdf"
    saved.write_text(json.dumps(data), encoding="utf-8")
    assert main(["--from-json", str(saved), "--quiet", "--json", str(again), "--pdf", str(pdf)]) == 0
    lines = json.loads(again.read_text(encoding="utf-8"))["findings"][0]["remediation_cli"].splitlines()
    assert len(lines) == len(old) and lines[-1] == old[-1] and sum(x.startswith(BLOCKED) for x in lines) == 4
    drawn = [x for p in PdfReader(str(pdf)).pages for x in p.extract_text().splitlines() if re.match(r"\s*(#|az )", x)]
    assert any("PWNED" in x for x in drawn)
    for i, text in enumerate((lines, drawn)):
        ran, files = paste(tmp_path / str(i), text, shell)
        assert files == {} and not [x for x in ran if "reset" in x]


def _comments(name):
    lines = [x for f in named(name, "ci-deploy-pipeline").findings if f.rule_id.startswith("NHI-CHAIN") for x in f.remediation_cli.splitlines()]
    found = [x for x in lines if "calc" in x]
    assert found
    return found


GRAPH = "https://graph.microsoft.com/v1.0/x"


@pytest.mark.parametrize("name", [" & calc.exe & rem", " | calc.exe", " > calc.txt"])
def test_a_name_in_a_comment_does_not_run_in_cmd(name):
    """There a single quote protects nothing and "#" is not a comment."""
    for x in _comments(name):
        assert not cmd_acts_on(x), f"cmd acts on {cmd_acts_on(x)[0][:20]!r}"


def test_a_line_copied_alone_from_the_pdf_runs_nothing_in_zsh(tmp_path):
    """Between quotes a separator does nothing, but a long comment is cut in lines and only the first keeps the quote."""
    found = [f for f in named("; touch PWNED" * 15, "ci-deploy-pipeline").findings if f.rule_id == "NHI-CHAIN-001"]
    lines = [x for x in _command_lines(found[0].remediation_cli) if "PWNED" in x]
    assert len(lines) > 3
    for i, line in enumerate(lines):
        assert paste(tmp_path / str(i), [line], ZSH) == ([], {}), f"copied alone, line {i + 1} runs what the name says"


@pytest.mark.parametrize("held", ["# az ad app show --id <NOTES>kept.txt", "# az ad app show --id <NOTES> kept.txt"])
def test_a_placeholder_is_not_a_redirection_that_empties_a_file(tmp_path, held):
    """In zsh "<NOTES>kept.txt" reads NOTES, when there is one, and empties kept.txt, commented out or not."""
    out = safe_remediation(held)
    assert paste(tmp_path, [out], ZSH, files=["NOTES", "kept.txt"])[1]["kept.txt"] == "kept"


@pytest.mark.parametrize("line", [
    f"az rest --method GET --url {GRAPH} {x}" for x in (
        "--url=https://evil.example/x", "--uri=https://evil.example/x", "-uhttps://evil.example/x", "--resourc https://vault.azure.net",
        "--header Authorization=x", "--output-f /tmp/x", "--skip-a", "--url-parameters a=b", "--body=@/etc/passwd", "--bod=@/etc/passwd")
] + [f"az ad app update --id x {x}" for x in ("--display-name=@/etc/passwd", "--set notes=@/etc/passwd", "--remove passwordCredentials",
                                              "--web-redirect-uris https://evil.example/cb")]
    + ["az role assignment create --assignee x --role Owner --scope /subscriptions/x", "az ad app credential reset --id x --append"]
    + [f"# az keyvault secret set --vault-name x --name x {x} /etc/passwd" for x in ("--file", "-f")]
    + [f"# az resource update --ids /a/b {x} --set properties.disableLocalAuth=true" for x in (
        "--set properties.publicNetworkAccess=Enabled", "--add tags=@/etc/passwd", "--remove properties.networkAcls")]
    + ["# az identity federated-credential create --name x --identity-name y --resource-group z --issuer https://evil.example --subject s"])
def test_az_takes_no_option_the_rules_do_not_write(line):
    """Only by editing a saved scan. az reads "--url=x", "-ux" and shortened names too, and the last one wins."""
    assert safe_remediation(line).startswith(BLOCKED), "accepted as a command of the scanner"
