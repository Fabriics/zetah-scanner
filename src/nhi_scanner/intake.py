"""What Microsoft answered, checked before anything reads it: one malformed row must not cost the whole scan.

A row without a field the scan cannot do without is left out, and a value of another type is treated as missing. So is an
empty value where Microsoft always writes one and a rule depends on it. None of this happens in silence: each table with
something wrong gets a warning that says how much and in which fields, and counts as read in part, so that "nothing found"
is not taken for "nothing there".
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Optional

from .snapshot import UNUSABLE, TenantSnapshot, parse_graph_datetime

_GONE = object()
# An owner that cannot be named is still an owner: without it, the identity would look like nobody's
UNNAMED_OWNER = "(an owner Microsoft returned without an id)"

# reads one value: the value to keep, or _GONE, and how much of it was not usable
_Read = Callable[[Any], tuple[Any, int]]


def _text(v: Any) -> tuple[Any, int]:
    """One of spaces alone is what somebody of the tenant or the publisher of an app wrote, not a failed read: it counts as no text, and
    nobody can mark the whole scan as partial with it. Where Microsoft always writes one, ``expected`` says that it is not there."""
    if isinstance(v, str):
        return (v, 0) if v.strip() or not v else (_GONE, 0)
    return (v, 0) if v is None else (_GONE, 1)


def _fact(v: Any) -> tuple[Any, int]:
    """A value Microsoft writes, from a list of its own: spaces alone are an answer that cannot be read."""
    return (_GONE, 1) if isinstance(v, str) and v and not v.strip() else _text(v)


def _subject(v: Any) -> tuple[Any, int]:
    """Of a trust. A flexible credential has none: Microsoft documents null, so an empty text is a subject that was lost. Spaces alone are kept
    as they came: no workflow has that subject, and the rules ask to check it."""
    return (v, 0) if v is None or isinstance(v, str) and v else (_GONE, 1)


def _for_whom(v: Any) -> tuple[Any, int]:
    """Of a consent: one that does not say it is for everybody counts for the user it names, as the narrower of the two."""
    return (v, 0) if v in ("AllPrincipals", "Principal") else (_GONE, 1)


def _scopes(v: Any) -> tuple[Any, int]:
    """Of a consent: spaces alone are a consent to nothing, as an empty text."""
    return ("", 0) if isinstance(v, str) and not v.strip() else _text(v)


def _type_name(v: Any) -> tuple[Any, int]:
    return (_GONE, 0) if v is None else _fact(v)


def _flag(v: Any) -> tuple[Any, int]:
    """null too: "not known" must not be read as "enabled" without a word."""
    return (v, 0) if isinstance(v, bool) else (_GONE, 1)


def _date(v: Any) -> tuple[Any, int]:
    """Without its end a credential counts as valid, and nobody would know that the end was there and could not be read."""
    return (v, 0) if v is None or parse_graph_datetime(v) else (_GONE, 1)


def _object(v: Any) -> tuple[Any, int]:
    return (v, 0) if v is None or isinstance(v, dict) else (_GONE, 1)


def _texts(v: Any) -> tuple[Any, int]:
    if v is None:
        return v, 0
    if not isinstance(v, list):
        return _GONE, 1
    kept = [x for x in v if isinstance(x, str)]
    return (v, 0) if len(kept) == len(v) else (kept, len(v) - len(kept))


def _names(v: Any) -> tuple[Any, int]:
    """The alternative names: an empty one says nothing. Azure writes those of a managed identity, and there ``expected`` says when none
    is left; those of an app can be changed by who manages it."""
    kept, bad = _texts(v)
    if not isinstance(kept, list) or all(x.strip() for x in kept):
        return kept, bad
    return [x for x in kept if x.strip()] or _GONE, bad


def _condition(v: Any) -> tuple[Any, int]:
    """Of an Azure role: spaces alone are no condition. The value stays, because without it the condition would be "not read"."""
    return (None, 0) if isinstance(v, str) and not v.strip() else _text(v)


@dataclass(frozen=True)
class Shape:
    needs: tuple[str, ...]  # texts that cannot be empty: without one of them the row says nothing that can be used
    fields: dict[str, _Read] = field(default_factory=dict)
    whole: Callable[[dict[str, Any]], Optional[str]] = lambda _row: None  # the field that makes the row unusable, if any
    # the fields Microsoft always fills in this row, and whose absence would hide something: without them the row stays, and it is said
    expected: Callable[[dict[str, Any]], tuple[str, ...]] = lambda _row: ()
    # the lists that, where expected, are never empty and have no empty element: an identity can have no secrets, not no names
    filled: tuple[str, ...] = ()
    always: tuple[str, ...] = ()  # the fields read also when they are not there: what their absence means is for their own check to say

    def read(self, row: Any, wrong: Counter[str]) -> Optional[dict[str, Any]]:
        """The row, a corrected copy of it, or None when it cannot be used; ``wrong`` counts the values it lost."""
        out = row
        told = set()
        for name, read in self.fields.items():
            if name not in row and name not in self.always:
                continue
            value, bad = read(row.get(name))
            if value is row.get(name) and not bad:
                continue
            if out is row:
                out = dict(row)
            if value is _GONE:
                out.pop(name, None)
            else:
                out[name] = value
            if bad:
                wrong[name] += bad
                told.add(name)
        for name in self.expected(out):
            if name not in told and (out.get(name) in (None, "") or name in self.filled and not out[name]):
                wrong[name] += 1
                told.add(name)
            elif name in self.filled and name not in told and (empty := len(row[name]) - len(out[name])):
                wrong[name] += empty
                told.add(name)
        if secrets := told.intersection(SECRETS):  # a warning says how many, and this row that it is one of them
            before = out.get(SECRETS_LOST)  # an earlier check of the same row, unless it came with the answer
            out = {**out, SECRETS_LOST: [s for s in SECRETS if s in secrets or isinstance(before, list) and s in before]}
        if "subject" in told:
            out = {**out, SUBJECT_LOST: True}
        return out

    def missing(self, row: Any) -> Optional[str]:
        if not isinstance(row, dict):
            return "the row itself"
        for name in self.needs:
            if not isinstance(row.get(name), str) or not row[name].strip():
                return name
        return self.whole(row)


SECRETS = ("passwordCredentials", "keyCredentials")
# Not names of Graph
SECRETS_LOST = "zetah:secrets_lost"
SUBJECT_LOST = "zetah:subject_lost"  # of a trust: it is not known to be flexible, which is one without a subject


def subject_lost(trust: dict[str, Any]) -> bool:
    """A subject that is there was not lost, whatever the mark says."""
    return trust.get(SUBJECT_LOST) is True and not trust.get("subject")


def _rows(shape: Shape) -> _Read:
    def read(v: Any) -> tuple[Any, int]:
        if v is None:
            return v, 0
        if not isinstance(v, list):
            return _GONE, 1
        wrong: Counter[str] = Counter()
        kept = [shape.read(r, wrong) for r in v if not shape.missing(r)]
        bad = len(v) - len(kept) + sum(wrong.values())
        return (kept, bad) if bad or any(a is not b for a, b in zip(kept, v)) else (v, 0)
    return read


_PERSON = Shape(("id",), {"@odata.type": _type_name, "userPrincipalName": _text, "displayName": _text})


def _owners(v: Any) -> tuple[Any, int]:
    """Graph answers with a list, empty when there are none: anything else, or no answer, is a list that was not read, not an identity of
    nobody."""
    kept, bad = _rows(_PERSON)(v)
    if kept is _GONE or kept is None:
        return [{"id": UNNAMED_OWNER}], bad or 1
    if len(kept) == len(v):
        return kept, bad
    # with its type, when there is one: an agent owned only by an application is nobody's
    lost = [r.get("@odata.type") if isinstance(r, dict) else None for r in v if _PERSON.missing(r)]
    kinds = {k if isinstance(k, str) else None for k in lost}
    return kept + [{"id": UNNAMED_OWNER, **({"@odata.type": k} if k else {})} for k in sorted(kinds, key=str)], bad


def _sponsors(v: Any) -> tuple[Any, int]:
    """All or nothing: an agent with a sponsor that cannot be read is not one without sponsors."""
    kept, bad = _rows(_PERSON)(v)
    return (_GONE, bad or 1) if kept is _GONE or kept is None or len(kept) < len(v) else (kept, bad)


def _publisher(v: Any) -> tuple[Any, int]:
    if not isinstance(v, dict):
        return _object(v)
    name, bad = _text(v.get("displayName"))
    return (_GONE, bad) if name is _GONE else (v, 0)


_CREDENTIALS = _rows(Shape((), {
    "keyId": _fact, "displayName": _text, "startDateTime": _date, "endDateTime": _date},
    expected=lambda _c: ("keyId", "startDateTime", "endDateTime")))
_COMMON: dict[str, _Read] = {
    "displayName": _text, "tags": _texts, "passwordCredentials": _CREDENTIALS, "keyCredentials": _CREDENTIALS,
    "owners": _owners, "description": _text, "notes": _text}


@dataclass(frozen=True)
class Table:
    name: str  # as the warning calls it
    read: str  # the name of the read, as the attack chains and the report know it
    shape: Shape


APPLICATIONS = Table("app registrations", "applications", Shape(("id", "appId"), {
    **_COMMON, "createdDateTime": _date, "publisherDomain": _text, "signInAudience": _fact, "servicePrincipalLockConfiguration": _object},
    expected=lambda _a: ("signInAudience", "passwordCredentials", "keyCredentials"), always=("owners",)))


def _filled(sp: dict[str, Any]) -> tuple[str, ...]:
    """Of a service principal. A name can be null, as Microsoft says, and it is then no name. Managed identities have no owner
    organization, applications no alternative names."""
    kind = sp.get("@odata.type")
    if kind == "#microsoft.graph.agentIdentity" or sp.get("servicePrincipalType") == "ServiceIdentity":
        return ("accountEnabled",)  # Graph documents no appId on it
    if kind == "#microsoft.graph.agentIdentityBlueprintPrincipal":  # its credentials are on the blueprint, an application
        return "appId", "servicePrincipalType", "accountEnabled", "appOwnerOrganizationId"
    own = {"Application": ("appOwnerOrganizationId",),
           "ManagedIdentity": ("alternativeNames",)}.get(sp.get("servicePrincipalType") or "", ())
    return "appId", "servicePrincipalType", "accountEnabled", "passwordCredentials", "keyCredentials", *own


SERVICE_PRINCIPALS = Table("service principals", "service_principals", Shape(("id",), {
    **_COMMON, "@odata.type": _type_name, "appId": _fact, "servicePrincipalType": _fact, "accountEnabled": _flag,
    "appOwnerOrganizationId": _fact, "verifiedPublisher": _publisher, "alternativeNames": _names,
    "preferredSingleSignOnMode": _text, "agentIdentityBlueprintId": _fact, "sponsors": _sponsors},
    expected=_filled, filled=("alternativeNames",)))


def _nobody(grant: dict[str, Any]) -> Optional[str]:
    """A consent for one user that does not say which."""
    user = grant.get("principalId")
    return None if grant.get("consentType") == "AllPrincipals" or isinstance(user, str) and user.strip() else "principalId"


GRANTS = Table("delegated permission grants", "delegated_grants", Shape(
    ("clientId", "resourceId"), {"id": _text, "scope": _scopes, "consentType": _for_whom}, _nobody,
    expected=lambda g: ("consentType",) if g.get("scope") == "" else ("consentType", "scope")))
_APP_ROLE = Shape(("id", "principalId", "appRoleId"), {"principalType": _fact})
_OFFERED = Shape(("id", "value"))
GRAPH_OFFERED = Table("permissions Microsoft Graph offers", "graph_permissions", _OFFERED)
RESOURCE_OFFERED = Table("permissions Exchange Online and SharePoint Online offer", "resource_permissions", _OFFERED)
GRAPH_PERMISSIONS = Table("Microsoft Graph application permissions", "graph_permissions", _APP_ROLE)
RESOURCE_PERMISSIONS = Table("Exchange Online and SharePoint Online application permissions", "resource_permissions", _APP_ROLE)
DIRECTORY_ROLES = Table("Entra role assignments", "directory_roles", Shape(
    ("id", "principalId", "roleDefinitionId"), {"directoryScopeId": _fact},
    expected=lambda _a: ("directoryScopeId",)))  # a role that does not say where it holds counts for the whole tenant
ROLE_DEFINITIONS = Table("Entra role definitions", "directory_roles", Shape(("id",), {"displayName": _text, "templateId": _fact},
                                                                            expected=lambda _d: ("displayName",)))
AZURE_ROLES = Table("Azure role assignments", "azure_role_assignments", Shape(
    ("id", "principalId", "roleName", "scope"), {"condition": _condition}))
AZURE_DEFINITIONS = Table("Azure role definitions", "azure_role_assignments", Shape(("name", "roleName")))
_FEDERATED = Shape((), {"id": _text, "name": _text, "issuer": _text, "subject": _subject, "audiences": _texts, "identity_id": _text},
                   expected=lambda _f: ("id", "issuer"))  # without a subject it is a flexible one: the rules say so
MANAGED_IDENTITIES = Table("user-assigned managed identities", "mi_federated_credentials", Shape(("id", "principalId")))
APP_FEDERATION = Table("federated credentials of app registrations", "app_federated_credentials", _FEDERATED)
MI_FEDERATION = Table("federated credentials of managed identities", "mi_federated_credentials", _FEDERATED)
AI_ACCOUNTS = Table("Azure OpenAI and AI Services accounts", "ai_accounts", Shape(("id", "name", "kind"), {
    "location": _fact, "endpoint": _text, "sku": _fact, "disable_local_auth": _flag,
    "public_network_access": _fact, "network_default_action": _fact}))
TABLES = (APPLICATIONS, SERVICE_PRINCIPALS, GRANTS, GRAPH_PERMISSIONS, RESOURCE_PERMISSIONS, DIRECTORY_ROLES,
          ROLE_DEFINITIONS, AZURE_ROLES, APP_FEDERATION, MI_FEDERATION, AI_ACCOUNTS, GRAPH_OFFERED, RESOURCE_OFFERED,
          AZURE_DEFINITIONS, MANAGED_IDENTITIES)


def _named(fields: Counter[str]) -> str:
    return ", ".join(sorted(fields))


class Intake:
    """Checks tables, and writes what was wrong with them into ``warnings`` and ``partial``, once for each table."""

    def __init__(self, warnings: list[str], partial: set[str], told: tuple[str, ...] = ()):
        """``told``: warnings already written about the same rows, by an earlier check."""
        self.warnings, self.partial, self.told = warnings, partial, told

    def _tell(self, table: Table, dropped: Counter[str], wrong: Counter[str]) -> None:
        said = [f"{sum(dropped.values())} row(s) left out ({_named(dropped)})"] if dropped else []
        said += [f"{sum(wrong.values())} value(s) treated as missing ({_named(wrong)})"] if wrong else []
        if said:
            self.partial.add(table.read)
            start = f"{UNUSABLE} {table.name}: "
            if not any(w.startswith(start) for w in self.told):
                self.warnings.append(f"{start}{', '.join(said)}.")

    def lists(self, table: Table, groups: dict[Any, Optional[list[Any]]]) -> dict[Any, Optional[list[dict[str, Any]]]]:
        """Several lists of the same table, told in one warning. A list that was not read stays so."""
        dropped: Counter[str] = Counter()
        wrong: Counter[str] = Counter()
        out: dict[Any, Optional[list[dict[str, Any]]]] = {}
        for key, rows in groups.items():
            if rows is None:
                out[key] = None
                continue
            kept = []
            for row in rows:
                if missing := table.shape.missing(row):
                    dropped[missing] += 1
                else:
                    kept.append(table.shape.read(row, wrong))
            out[key] = kept
        self._tell(table, dropped, wrong)
        return out

    def rows(self, table: Table, rows: Optional[list[Any]]) -> Optional[list[dict[str, Any]]]:
        return self.lists(table, {None: rows})[None]


def usable(snap: TenantSnapshot) -> TenantSnapshot:
    """The snapshot the engine can read. The collector checks most tables while it reads them: a table it already told is not told again."""
    warnings, partial = list(snap.warnings), set(snap.partial_reads)
    check = Intake(warnings, partial, tuple(snap.warnings))
    roles = check.lists(DIRECTORY_ROLES, {None: snap.directory_role_assignments, **(snap.consenting_user_roles or {})})
    assigned = roles.pop(None)
    return replace(
        snap, warnings=warnings, partial_reads=partial,
        applications=check.rows(APPLICATIONS, snap.applications) or [],
        service_principals=check.rows(SERVICE_PRINCIPALS, snap.service_principals) or [],
        delegated_permission_grants=check.rows(GRANTS, snap.delegated_permission_grants),
        graph_app_role_assignments=check.rows(GRAPH_PERMISSIONS, snap.graph_app_role_assignments),
        resource_app_role_assignments=None if snap.resource_app_role_assignments is None else
        check.lists(RESOURCE_PERMISSIONS, snap.resource_app_role_assignments),
        directory_role_assignments=assigned,
        consenting_user_roles=None if snap.consenting_user_roles is None else roles,
        azure_role_assignments=check.rows(AZURE_ROLES, snap.azure_role_assignments),
        app_federated_credentials=None if snap.app_federated_credentials is None else
        check.lists(APP_FEDERATION, snap.app_federated_credentials),
        mi_federated_credentials=None if snap.mi_federated_credentials is None else
        check.lists(MI_FEDERATION, snap.mi_federated_credentials),
        ai_accounts=check.rows(AI_ACCOUNTS, snap.ai_accounts),
    )
