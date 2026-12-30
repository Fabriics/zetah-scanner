"""The last line of defence for remediation commands: what a reader may paste into a shell.

Every finding carries commands. They are generated from object ids, never from tenant text, but they are also read
back from saved payloads (``--from-json``) that anyone could have edited. So every runnable line is checked again,
by an allowlist rather than a list of dangers, each time it is written into a finding or a report:

- it is one of the ``az`` commands the rules write, with no other option than theirs, spelled in full and given once: az
  also takes "--url=x", "-ux" and "--ur x", and the last one wins;
- a value is an id, a placeholder or a value of the rules' own, so a saved payload cannot choose a role, a new owner or whom a
  federated credential trusts, nor load a file (``@path``), except the certificate the reader chooses;
- ``az rest`` only sends Microsoft Graph the few requests the rules write;
- outside quotes there is no shell syntax at all: no separators, redirections, substitutions, variables, globs,
  braces or escapes; inside double quotes nothing the shell expands; every quote is closed. Separators are refused inside
  quotes too, for half a command copied from a report.

A line that fails is commented out and marked, never dropped: the reader still sees what was there.

A comment is not a safe place either. An interactive zsh, the default shell of macOS, does not know comments: it looks for a
command called "#" and runs what follows a ";" or sits in "$(...)". So every comment, the end of a runnable line included,
must be inert when read as plain words, with no separator even between quotes, and in ASCII: a bash without a UTF-8 locale
takes the bytes of any other letter as keys that move the cursor. A command left commented out for the reader to enable is
checked like a runnable one.
"""

from __future__ import annotations

import json
import re
import shlex
import unicodedata
from typing import Callable, Optional

# C0 and C1 controls, plus the Unicode line and paragraph separators (str.splitlines breaks there, and so may a
# terminal) and the bidirectional marks that make a line read differently from what it runs.
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069\u061c\u200b\ufeff]")
BLOCKED = "# [blocked: unsafe value from the tenant] "
NOT_ASCII = "# [blocked: an id has letters outside ASCII, replaced here] "



def _is(pattern: str) -> Callable[[str], bool]:
    return lambda value: re.fullmatch(pattern, value) is not None


def _id_or(placeholder: str) -> Callable[[str], bool]:
    return _is(rf"{_ID_SHAPE}|<{placeholder}>")


def _is_github_trust(value: str) -> bool:
    """The parameters of a federated credential: GitHub's issuer, and a repository the reader has to fill in."""
    try:
        data = json.loads(value)
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict) or not set(data) <= {"name", "issuer", "subject", "audiences"}:
        return False
    audiences = data.get("audiences", [])
    return (_is(r"repo:<ORG>/<REPO>:[a-z:/]+")(str(data.get("subject"))) and _is(_ID_SHAPE)(str(data.get("name", "x")))
            and _is(_GITHUB_ISSUER)(str(data.get("issuer", "https://token.actions.githubusercontent.com")))
            and isinstance(audiences, list) and all(_is(r"[A-Za-z0-9][A-Za-z0-9:/._-]*|<AUDIENCE>")(str(a)) for a in audiences))


# The name of an enterprise is always for the reader to fill in: the one in the tenant, or in a payload, may be anybody's
_GITHUB_ISSUER = r"https://token\.actions\.(githubusercontent|<ENTERPRISE>\.ghe)\.com(/<ENTERPRISE>)?"
# Object ids, and Azure resource ids. A resource group may have letters of any alphabet, but a bash without a UTF-8 locale
# drops them, and the command would name another group
_ID_SHAPE = r"[A-Za-z0-9_/][A-Za-z0-9_/.()-]*"
_ID = _is(_ID_SHAPE)
_FLAG = None  # an option without a value
_ENABLED = _is(r"accountEnabled=(true|false)")
_OUTPUT = _is(r"table|json|none")
_IDENTITY = {"--name": _id_or("CREDENTIAL_NAME"), "--identity-name": _id_or("IDENTITY_NAME"),
             "--resource-group": _id_or("RESOURCE_GROUP"), "--subscription": _id_or("SUBSCRIPTION_ID")}
_Options = dict[str, Optional[Callable[[str], bool]]]
_COMMANDS: dict[tuple[str, ...], _Options] = {
    ("ad", "app", "show"): {"--id": _ID, "-o": _OUTPUT},
    ("ad", "app", "update"): {"--id": _ID, "--sign-in-audience": _is("AzureADMyOrg")},
    ("ad", "app", "credential", "list"): {"--id": _ID, "--cert": _FLAG, "-o": _OUTPUT},
    ("ad", "app", "credential", "delete"): {"--id": _ID, "--key-id": _ID, "--cert": _FLAG},
    ("ad", "app", "credential", "reset"): {"--id": _ID, "--append": _FLAG, "--cert": _is("@<NEW_CERTIFICATE_FILE>")},
    ("ad", "app", "owner", "add"): {"--id": _ID, "--owner-object-id": _is("<OWNER_OBJECT_ID>")},
    ("ad", "app", "owner", "remove"): {"--id": _ID, "--owner-object-id": _ID},
    ("ad", "app", "federated-credential", "create"): {"--id": _ID, "--parameters": _is_github_trust},
    ("ad", "app", "federated-credential", "update"): {"--id": _ID, "--federated-credential-id": _id_or("CREDENTIAL_ID"),
                                                      "--parameters": _is_github_trust},
    ("ad", "app", "federated-credential", "delete"): {"--id": _ID, "--federated-credential-id": _id_or("CREDENTIAL_ID")},
    ("ad", "sp", "show"): {"--id": _ID, "-o": _OUTPUT},
    ("ad", "sp", "update"): {"--id": _ID, "--set": _ENABLED},
    ("ad", "sp", "credential", "list"): {"--id": _ID, "--cert": _FLAG, "-o": _OUTPUT},
    ("ad", "sp", "credential", "delete"): {"--id": _ID, "--key-id": _ID, "--cert": _FLAG},
    ("role", "assignment", "create"): {"--assignee": _ID, "--role": _is("Contributor"),
                                       "--scope": _is("<RESOURCE_GROUP_SCOPE>")},
    ("role", "assignment", "delete"): {"--ids": _ID},
    ("rest",): {"--method": _is("POST|DELETE"), "--url": _is(r"https://graph\.microsoft\.com/.*"), "--body": _is(r"\{.*")},
}
# What the rules ask Graph: to delete a grant, a role assignment or an owner, and to add the owner or sponsor the reader names
_GRAPH = "https://graph.microsoft.com/v1.0/"
_REST = re.compile(
    r"DELETE (servicePrincipals/[\w-]+/(appRoleAssignments/[\w-]+|owners/[\w-]+/\$ref)"
    r"|roleManagement/directory/roleAssignments/[\w-]+|oauth2PermissionGrants/[\w-]+) "
    r'|POST servicePrincipals/[\w-]+/(owners|microsoft\.graph\.agentIdentity/sponsors)/\$ref '
    r'\{"@odata\.id":"directoryObjects/<(OWNER|SPONSOR)_OBJECT_ID>"\}', re.ASCII)
# What only signs a user in and opens no data of the organization: all that a command may write in a consent. A longer list, in
# a payload somebody changed or older than the tenant, would give an app a permission instead of taking one away
SIGN_IN_SCOPES = ("openid", "profile", "email", "offline_access", "User.Read")
_SIGN_IN = "|".join(re.escape(s) for s in SIGN_IN_SCOPES)
_REST_HELD = re.compile(rf'PATCH oauth2PermissionGrants/[\w-]+ \{{"scope":"({_SIGN_IN})( ({_SIGN_IN}))*"\}}', re.ASCII)
# Written only commented out: they take something away, or need a value first
_HELD_COMMANDS = _COMMANDS | {
    ("ad", "sp", "update"): {"--id": _ID, "--set": _is(r"accountEnabled=(true|false)|appRoleAssignmentRequired=true")},
    ("rest",): _COMMANDS[("rest",)] | {"--method": _is("POST|DELETE|PATCH")},
    ("resource", "update"): {"--ids": _ID, "--set": _is(r"properties\.disableLocalAuth=true")},
    ("identity", "federated-credential", "update"): {**_IDENTITY, "--issuer": _is(_GITHUB_ISSUER),
                                                        "--subject": _is(r"repo:<ORG>/<REPO>:[a-z:/]+")},
    ("identity", "federated-credential", "delete"): _IDENTITY,
    ("keyvault", "secret", "set"): {"--vault-name": _is("<VAULT_NAME>"), "--name": _ID, "-o": _is("none"),
                                    "--value": _is("<NEW_SECRET>")},
}
# A command has every option the rules give it, except these; and without the others below it prints a new secret
_OPTIONAL = {"-o", "--subscription", "--body", "--issuer"}
_ALSO_REQUIRED = {("ad", "app", "credential", "reset"): {"--append"}, ("keyvault", "secret", "set"): {"-o"}}
_HELD = re.compile(r"[#\s]*az(?=\s|$)", re.IGNORECASE)
_NEVER = re.compile(r"[;&|`]|\$\(")  # in a command, not even between quotes
_NEVER_IN_COMMENT = set(";&|<>`$")  # nor in a comment: a line may be copied without the one that opened the quote
_UNQUOTED = set(";|&<>$`(){}[]*?~!\\'\"")  # quotes are handled before this set is consulted
_IN_DOUBLE = set("$`\\!")
# What acts in a comment read as words, and what is written instead. Globs only do with parentheses, which are here
_ACTIVE = str.maketrans({"'": "_", '"': "_", "`": "_", ";": ",", "|": "/", "\\": "/", "&": "+", "$": "_", "!": ".",
                         "(": "[", ")": "]", "{": "[", "}": "]", "<": "[", ">": "]"})


def _acts_in_cmd(text: str) -> bool:
    """Whether Windows' cmd, where only double quotes protect, does more with ``text`` than split it into words."""
    return any(c in "&|<>" for part in text.split('"')[::2] for c in part)


def _is_inert(text: str) -> bool:
    """Whether a shell that does not know comments does nothing with ``text`` but split it into words."""
    if not text.isascii() or _NEVER_IN_COMMENT & set(text):
        return False
    state = ""
    for c in text:
        if state:
            if c == state:
                state = ""
            elif state == '"' and c in _IN_DOUBLE:
                return False
        elif c in "'\"":
            state = c
        elif ord(c) in _ACTIVE:
            return False
    return not state


def quiet(text: str) -> str:
    """``text`` as it may stand in a comment: unchanged when it is inert, otherwise with characters no shell acts on. Letters
    lose their accents, and those of other alphabets become "?": the rest of the finding has the name as it is."""
    text = CONTROL.sub("?", text)
    if _is_inert(text):
        return text
    plain = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return plain.encode("ascii", "replace").decode().translate(_ACTIVE)


def looks_held(text: str) -> bool:
    """Whether a comment reads as a command left for the reader to enable."""
    return _HELD.match(text) is not None


def _command_part(line: str) -> Optional[str]:
    """The line without its trailing comment, if its quoting is plain; None if it uses any shell syntax, comment included."""
    state = ""
    for i, c in enumerate(line):
        if state == "'":
            if c == "'":
                state = ""
        elif state == '"':
            if c == '"':
                state = ""
            elif c in _IN_DOUBLE:
                return None
        elif c in "'\"":
            state = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i] if _is_inert(line[i:]) else None  # a comment, for the shells that know them
        elif c in _UNQUOTED:
            return None
    return None if state else line


def is_safe_live(line: str) -> bool:
    return _is_safe(line, _COMMANDS)


def is_safe_held(command: str) -> bool:
    """A command without its "#", there to be enabled."""
    return _is_safe(command, _HELD_COMMANDS)


def _is_safe(line: str, commands: dict[tuple[str, ...], _Options]) -> bool:
    command = None if CONTROL.search(line) else _command_part(line)
    if command is None or _NEVER.search(command) or _acts_in_cmd(command):
        return False
    try:
        args = shlex.split(command)
    except ValueError:
        return False
    first = next((i for i, a in enumerate(args) if a.startswith("-")), len(args))
    name = tuple(args[1:first])
    options = commands.get(name)
    if args[:1] != ["az"] or options is None:
        return False
    given: dict[str, list[str]] = {}
    for arg in args[first:]:
        if arg.startswith("-"):
            if arg not in options or arg in given:
                return False
            given[arg] = []
        else:
            given[next(reversed(given))].append(arg)
    for option, accepted in options.items():
        if option not in given:
            if accepted is not None and option not in _OPTIONAL or option in _ALSO_REQUIRED.get(name, ()):
                return False
        elif len(given[option]) != (accepted is not None) or not all(accepted(v) for v in given[option] if accepted):
            return False
    if name == ("rest",):
        (method,), (url,), body = given["--method"], given["--url"], given.get("--body", [""])[0]
        call = f"{method} {url.removeprefix(_GRAPH)} "
        # a PATCH passes only among the held ones: the live ones do not have that method. Its body is judged as it is written
        return url.startswith(_GRAPH) and (_REST.fullmatch(call + body.replace(_GRAPH, "", 1)) is not None
                                           or _REST_HELD.fullmatch(call + body) is not None)
    return True


def _blocked(command: str) -> str:
    only_letters = not command.isascii() and is_safe_held("".join(c if c.isascii() or not c.isalnum() else "x" for c in command))
    return (NOT_ASCII if only_letters else BLOCKED) + quiet(command)


def safe_remediation(text: str) -> str:
    """Comments may quote tenant data but must be inert; runnable lines, and those there to be enabled, must be safe."""
    out = []
    for line in text.split("\n"):  # only a newline ends a line: every other separator is a control character here
        if not line.strip():
            out.append("")
        elif not line.startswith("#"):
            out.append(line if is_safe_live(line) else _blocked(line))
        elif looks_held(line):
            command = line.lstrip("# \t")
            out.append(line if is_safe_held(command) else _blocked(command))
        else:
            out.append(quiet(line))
    return "\n".join(out)
