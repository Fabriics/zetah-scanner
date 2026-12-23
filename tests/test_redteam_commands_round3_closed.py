"""Third round of attacks on the commands a reader pastes: the ones that once worked: each test
was red until its flaw was fixed."""

import pytest

from src.nhi_scanner.commands import BLOCKED, safe_remediation
from src.nhi_scanner.pdf_report import _command_lines
from test_redteam_commands_round3 import BASH, cmd_acts_on, named, paste


def _comments(name):
    lines = [x for f in named(name, "ci-deploy-pipeline").findings if f.rule_id.startswith("NHI-CHAIN") for x in f.remediation_cli.splitlines()]
    found = [x for x in lines if "calc" in x]
    assert found
    return found


@pytest.mark.parametrize("name", [' ^" & calc.exe & rem "', ' %CMDCMDLINE:~0,1%" & calc.exe & rem "', ' ^" | calc.exe "'],
                         ids=["caret", "variable", "caret and pipe"])
def test_a_name_with_an_escaped_quote_does_not_run_in_cmd(name):
    """After a caret a quote does not open: what a count of quotes takes as protected is not. A variable can hold a quote
    as well. Only a comment without separators at all is safe, wherever the quotes are."""
    for x in _comments(name):
        seen = x.replace("%CMDCMDLINE:~0,1%", '"')  # cmd replaces variables before it looks at quotes
        assert not cmd_acts_on(seen), f"cmd runs {cmd_acts_on(seen)[0][:20]!r}"


def test_a_name_cannot_write_a_command_to_enable_in_the_pdf():
    """A long comment is cut in lines that each start with "# ". One that goes on with "az" looks like the commands the report
    tells the reader to enable, and nothing says that a name wrote it."""
    fake = "az role assignment create --assignee attacker@evil.example --role Owner --scope /subscriptions/0"
    for size in range(20, 110):
        for f in named(" " + "A" * size + f" {fake} " + "B" * 40, "ci-deploy-pipeline").findings:
            if not f.rule_id.startswith("NHI-CHAIN"):
                continue
            shown = [x for x in _command_lines(f.remediation_cli) if x.startswith(f"# {fake}")]
            assert not shown, f"drawn as a command to enable, with a name of {len(fake) + size + 60} characters: {shown[0]}"


@pytest.mark.parametrize("line", [
    "az rest --method POST --url https://graph.microsoft.com/v1.0/servicePrincipals/x/appRoleAssignments --body '{\"principalId\":\"x\"}'",
    "az rest --method POST --url 'https://graph.microsoft.com/v1.0/directoryRoles/x/members/$ref' --body "
    "'{\"@odata.id\":\"https://graph.microsoft.com/v1.0/users/x\"}'",
    "az rest --method DELETE --url https://graph.microsoft.com/v1.0/users/x",
    "az rest --method POST --url https://graph.microsoft.com/v1.0/x --body x=@/etc/passwd",
], ids=["app permission", "directory role", "delete a user", "file after an equals sign"])
def test_an_edited_payload_cannot_ask_graph_for_what_no_rule_asks(line):
    """Only by editing a saved scan. The rules delete grants, role assignments and owners, and add an owner or a sponsor that the
    reader fills in; az loads a file also after "x=@"."""
    assert safe_remediation(line).startswith(BLOCKED), "runnable, and nothing marks it"


def test_a_comment_does_nothing_in_bash_without_a_locale(tmp_path):
    """The curly quotes written in place of straight ones are three bytes: bash 3.2 without UTF-8 takes them as keys that
    move the cursor, and the words that follow end up before the "#"."""
    line = safe_remediation("# Remove Contributor of '" + "'" * 12 + "touch PWNED ' on /x; then go on.")
    assert paste(tmp_path, [line], BASH, LANG="C", LC_ALL="C")[1].keys() == set()
