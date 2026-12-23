"""Fourth round of attacks on the commands a reader pastes: the ones that once worked: each
test was red until its flaw was fixed."""

import pytest

from src.nhi_scanner.commands import NOT_ASCII, safe_remediation
from src.nhi_scanner.pdf_report import _command_lines
from test_redteam_commands_round3 import BASH, named
from test_redteam_commands_round4 import in_group, typed


def test_a_resource_group_of_another_alphabet_does_not_change_the_command_in_bash_without_a_locale(tmp_path):
    """bash 3.2, the one of macOS, without UTF-8 takes the bytes of a letter as keys: they vanish or move text, and the command
    names another resource. So such a command is not runnable, and its line says why."""
    lines = [x for g in ("rg-prod\u00e8", "\u652f\u6255-prod", "\u041f\u043b\u0430\u0442-prod") for x in in_group(g)]
    assert lines and all(x.startswith(NOT_ASCII) and x.isascii() for x in lines)
    assert typed(tmp_path, lines, BASH, LC_ALL="C") == []


@pytest.mark.parametrize("fake", ["sudo az role assignment create --assignee attacker@evil.example --role Owner --scope /subscriptions/0",
                                  "Then run: az role assignment create --assignee attacker@evil.example --role Owner"])
def test_a_name_cannot_write_a_whole_line_of_instructions_in_the_pdf(fake):
    """Only a line that goes on with "az" is marked as a continuation: any other word before it is enough to look like the
    report's own advice."""
    for size in range(20, 110):
        for f in named(" " + "A" * size + f" {fake} " + "B" * 40, "ci-deploy-pipeline").findings:
            if f.rule_id.startswith("NHI-CHAIN"):
                shown = [x for x in _command_lines(f.remediation_cli) if x.startswith(f"# {fake}")]
                assert not shown, f"drawn as the report's own line: {shown[0]}"


@pytest.mark.parametrize("line", ["\r\u2028", "\r\r \r"], ids=["two", "with a space"])
def test_a_line_of_control_characters_is_not_left_runnable(line):
    """Only by editing a saved scan. It counts as blank, and becomes "??" without a "#": for a shell, any file of two letters."""
    out = safe_remediation(line)
    assert not out.strip() or out.startswith("#"), f"left as a command: {out!r}"
    assert safe_remediation(out) == out
