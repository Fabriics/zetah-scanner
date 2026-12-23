"""Fourth round of attacks on the commands a reader pastes: the closed list of commands and values, and pieces of a command cut
by the PDF. These hold."""

import os
import pty
import random
import re
import select
import shutil

import pytest

from src.nhi_scanner.commands import BLOCKED, _is_inert, is_safe_held, is_safe_live, quiet, safe_remediation
from src.nhi_scanner.demo import build_demo_snapshot, build_scale_snapshot
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.pdf_report import CODE_CHARS, _command_lines, _wrap_command
from test_redteam_commands_round3 import BASH, NOW, ZSH, paste

GRAPH = "https://graph.microsoft.com/v1.0/"
CREATE = "az ad app federated-credential create --id x --parameters '%s'"
SUBJECT = '"subject":"repo:<ORG>/<REPO>:ref:refs/heads/main"'
SUB = "/subscriptions/00000000-0000-4000-8000-0000000000a1"


def typed(folder, lines, shell, **env):
    """What a shell on a real terminal does with ``lines``: there it reads keys, not text. Returns the calls to a fake ``az``."""
    path = shutil.which(shell[0])
    if not path:
        pytest.skip(f"{shell[0]} is not installed")
    log, tools = folder / "log", folder / "bin"
    tools.mkdir(parents=True), log.touch()
    (tools / "az").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log}"\n')
    (tools / "az").chmod(0o755)
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(folder)
        os.execve(path, shell, {"PATH": f"{tools}:/usr/bin:/bin", "HOME": str(folder), "TERM": "xterm", **env})

    def wait(seconds):
        while select.select([fd], [], [], seconds)[0]:
            try:
                if not os.read(fd, 65536):
                    return
            except OSError:
                return

    wait(1.0)
    for line in [*lines, "exit"]:
        os.write(fd, line.encode() + b"\r")
        wait(0.2)
    os.close(fd)
    os.waitpid(pid, 0)
    return log.read_bytes().decode("utf-8", "replace").splitlines()


def in_group(group):
    """The demo tenant with every Azure role given on the resource group ``group``."""
    snap = build_demo_snapshot(NOW)
    for a in snap.azure_role_assignments:
        a["scope"] = f"{SUB}/resourceGroups/{group}"
        a["id"] = f"{a['scope']}/providers/Microsoft.Authorization/roleAssignments/{a['id'].rsplit('/', 1)[-1]}"
    return [x for f in run_scan(snap, now=NOW).findings for x in f.remediation_cli.splitlines() if "role assignment delete" in x]


@pytest.mark.parametrize("line", [
    CREATE % f'{{{SUBJECT},"subject":"repo:evil/evil:ref:x"}}', CREATE % f'{{{SUBJECT},"\\u0069ssuer":"https://evil.example"}}',
    CREATE % f'{{{SUBJECT},"Issuer":"https://evil.example"}}', CREATE % f'{{{SUBJECT},"issuer":["https://evil.example"]}}',
    CREATE % f'{{{SUBJECT},"issuer":null}}', CREATE % f'{{{SUBJECT},"audiences":[["a"]]}}', CREATE % f'[{{{SUBJECT}}}]', CREATE % ("[" * 100_000),
    "az ad app show --id x --id y", "az ad app show --id", "az ad app show --id ''", "az ad app show --id x y", "az ad app show x --id y",
    "az ad app credential delete --id x", "az ad app credential reset --id x --cert \"@<NEW_CERTIFICATE_FILE>\"", "AZ ad app show --id x",
    "az ad sp update --id x --set accountEnabled=false accountEnabled=true", "az ad app show --id x\u00a0--id", "\u00a0az ad app show --id x",
    f"az rest --method DELETE --url {GRAPH}servicePrincipals/x", f"az rest --method DELETE --url {GRAPH}servicePrincipals/x/owners/y",
    f"az rest --method DELETE --url {GRAPH}servicePrincipals/x/appRoleAssignments/../../y",
    f"az rest --method DELETE --url {GRAPH}servicePrincipals/x/appRoleAssignments/x?a=b",
    f"az rest --method DELETE --url {GRAPH}servicePrincipals/x/appRoleAssignments/x --body '{{}}'",
    f"az rest --method POST --url '{GRAPH}servicePrincipals/x/owners/$ref'",
])
def test_a_value_out_of_shape_is_refused(line):
    assert not is_safe_live(line) and not is_safe_held(line)
    assert safe_remediation(line).startswith(BLOCKED)


def test_quieting_twice_is_quieting_once_and_loses_no_line():
    rnd = random.Random(5)
    parts = [*"'\";|&$`(){}<>\\!#^% \n", "az ad app show --id x", "# az", "caf\u00e9", "\uff1b", "\uff06", "\ufe64", "\u037e", "\uff07", "\uff02",
             "\uff1c", "\u00a0", "\u1fef", "\u2025", "\u2028", "\r", "touch P"]
    for _ in range(20_000):
        text = "".join(rnd.choice(parts) for _ in range(rnd.randint(1, 12)))
        once = quiet(text)
        assert quiet(once) == once and _is_inert(once), ascii(text)
        text = "\n".join(x for x in text.split("\n") if x.strip() or not x)
        out = safe_remediation(text)
        assert safe_remediation(out) == out and len(out.split("\n")) == len(text.split("\n")), ascii(text)


@pytest.mark.parametrize("group", ["rg-prod", "Rg_Prod.1", "rg(prod)", "(prod)", "1", "-prod", "_"])
def test_no_ascii_name_of_a_resource_group_blocks_its_fix(group):
    lines = in_group(group)
    assert lines and not [x for x in lines if "[blocked" in x]


def test_a_command_without_its_last_lines_deletes_nothing_larger():
    """The PDF cuts a long command in lines. If the last ones are not copied, what is left must not be another request: an address
    that ends at the app itself deletes the app, and one that ends at the owner deletes the person."""
    commands = {(x.lstrip("# "), x.startswith("#")) for s in (build_demo_snapshot(NOW), build_scale_snapshot(1500, now=NOW))
                for f in run_scan(s, now=NOW).findings for x in f.remediation_cli.splitlines() if re.match(r"(# )?az ", x)}
    cut = 0
    for command, held in commands:
        lines = _wrap_command(command, CODE_CHARS - 2 if held else CODE_CHARS)
        for n in range(1, len(lines)):
            cut += 1
            left = "".join(x[:-1] for x in lines[:n])
            assert not re.search(r"/(servicePrincipals|owners)/[0-9a-f-]{36}['\"]?$", left), left
            assert "credential reset" not in left, left
    assert cut > 100


@pytest.mark.parametrize("shell", [ZSH, BASH], ids=["zsh", "bash"])
def test_the_other_lines_of_a_cut_command_do_nothing_alone(tmp_path, shell):
    lines = [x for f in run_scan(build_demo_snapshot(NOW), now=NOW).findings for x in _command_lines(f.remediation_cli)]
    alone = [x.rstrip("\\") for before, x in zip(lines, lines[1:]) if before.endswith("\\")]
    alone += [x.removeprefix("# ") for x in alone if x.startswith("# ")]
    assert len(alone) > 20
    ran, files = paste(tmp_path, alone, shell)
    assert ran == [] and files == {}


@pytest.mark.parametrize("locale", ["C", "en_US.UTF-8"])
@pytest.mark.parametrize("shell", [ZSH, BASH], ids=["zsh", "bash"])
def test_every_comment_is_harmless_on_a_real_terminal(tmp_path, shell, locale):
    names = ["\u2019" * 12 + "touch PWNED ", "'" * 13 + "touch PWNED ", "\u4e00" * 9 + ";touch PWNED ", "\u00e2\u0099" * 9 + "touch PWNED "]
    lines = [safe_remediation(f"# Remove Contributor of '{n}' on /x.") for n in names]
    assert typed(tmp_path, lines, shell, LC_ALL=locale) == [] and not (tmp_path / "PWNED").exists()


@pytest.mark.parametrize("shell, locale", [(ZSH, "C"), (ZSH, "en_US.UTF-8"), (BASH, "en_US.UTF-8")], ids=["zsh C", "zsh UTF-8", "bash UTF-8"])
def test_a_resource_group_with_odd_names_arrives_whole(tmp_path, shell, locale):
    lines = [x for g in ("rg-prod", "Rg(prod)_1.a") for x in in_group(g) if not x.startswith("#")]
    assert lines and typed(tmp_path, lines, shell, LC_ALL=locale) == [x.replace("'", "").removeprefix("az ") for x in lines]
