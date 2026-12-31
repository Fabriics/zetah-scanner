"""What Microsoft answered, checked before anything reads it: one malformed row must not cost the whole scan.

A row without a field the scan cannot do without is left out, and a value of another type is treated as missing. Neither
happens in silence: each table with something wrong gets a warning that says how much and in which fields, and counts as
read in part, so that "nothing found" is not taken for "nothing there".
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
    return (v, 0) if v is None or isinstance(v, str) else (_GONE, 1)


def _type_name(v: Any) -> tuple[Any, int]:
    return (_GONE, 0) if v is None else _text(v)


def _flag(v: Any) -> tuple[Any, int]:
    """null too: "not known" must not be read as "enabled" without a word."""
    return (v, 0) if isinstance(v, bool) else (_GONE, 1)


def _date(v: Any) -> tuple[Any, int]:
    """Without its end a credential counts as valid, and nobody would know that the end was there and could not be read."""
    return (v, 0) if v in (None, "") or parse_graph_datetime(v) else (_GONE, 1)


def _object(v: Any) -> tuple[Any, int]:
    return (v, 0) if v is None or isinstance(v, dict) else (_GONE, 1)


def _texts(v: Any) -> tuple[Any, int]:
    if v is None:
        return v, 0
    if not isinstance(v, list):
        return _GONE, 1
    kept = [x for x in v if isinstance(x, str)]
    return (v, 0) if len(kept) == len(v) else (kept, len(v) - len(kept))


@dataclass(frozen=True)
class Shape:
    needs: tuple[str, ...]  # texts that cannot be empty: without one of them the row says nothing that can be used
    fields: dict[str, _Read] = field(default_factory=dict)
    whole: Callable[[dict[str, Any]], Optional[str]] = lambda _row: None  # the field that makes the row unusable, if any

    def read(self, row: Any, wrong: Counter[str]) -> Optional[dict[str, Any]]:
        """The row, a corrected copy of it, or None when it cannot be used; ``wrong`` counts the values it lost."""
        out = row
        for name, read in self.fields.items():
            if name not in row:
                continue
            value, bad = read(row[name])
            if value is row[name] and not bad:
                continue
            if out is row:
                out = dict(row)
            if value is _GONE:
                del out[name]
            else:
                out[name] = value
            if bad:
                wrong[name] += bad
        return out

    def missing(self, row: Any) -> Optional[str]:
        if not isinstance(row, dict):
            return "the row itself"
        for name in self.needs:
            if not isinstance(row.get(name), str) or not row[name].strip():
                return name
        return self.whole(row)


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
    kept, bad = _rows(_PERSON)(v)
    if kept is _GONE:
        return [{"id": UNNAMED_OWNER}], bad
    return (kept + [{"id": UNNAMED_OWNER}], bad) if kept is not None and len(kept) < len(v) else (kept, bad)


def _sponsors(v: Any) -> tuple[Any, int]:
    """All or nothing: an agent with a sponsor that cannot be read is not one without sponsors."""
    kept, bad = _rows(_PERSON)(v)
    return (_GONE, bad or 1) if kept is _GONE or kept is None or len(kept) < len(v) else (kept, bad)


def _publisher(v: Any) -> tuple[Any, int]:
    if not isinstance(v, dict):
        return _object(v)
    return (v, 0) if _text(v.get("displayName"))[1] == 0 else (_GONE, 1)


_CREDENTIALS = _rows(Shape((), {
    "keyId": _text, "displayName": _text, "startDateTime": _date, "endDateTime": _date}))
_COMMON: dict[str, _Read] = {
    "displayName": _text, "tags": _texts, "passwordCredentials": _CREDENTIALS, "keyCredentials": _CREDENTIALS,
    "owners": _owners, "description": _text, "notes": _text}


@dataclass(frozen=True)
class Table:
    name: str  # as the warning calls it
    read: str  # the name of the read, as the attack chains and the report know it
    shape: Shape


APPLICATIONS = Table("app registrations", "applications", Shape(("id", "appId"), {
    **_COMMON, "createdDateTime": _date, "publisherDomain": _text, "signInAudience": _text, "servicePrincipalLockConfiguration": _object}))
SERVICE_PRINCIPALS = Table("service principals", "service_principals", Shape(("id",), {
    **_COMMON, "@odata.type": _type_name, "appId": _text, "servicePrincipalType": _text, "accountEnabled": _flag,
    "appOwnerOrganizationId": _text, "verifiedPublisher": _publisher, "alternativeNames": _texts,
    "preferredSingleSignOnMode": _text, "agentIdentityBlueprintId": _text, "sponsors": _sponsors}))


def _nobody(grant: dict[str, Any]) -> Optional[str]:
    """A consent for one user that does not say which."""
    user = grant.get("principalId")
    return None if grant.get("consentType") == "AllPrincipals" or isinstance(user, str) and user.strip() else "principalId"


GRANTS = Table("delegated permission grants", "delegated_grants", Shape(
    ("clientId", "resourceId"), {"id": _text, "scope": _text}, _nobody))
_APP_ROLE = Shape(("id", "principalId", "appRoleId"))
GRAPH_PERMISSIONS = Table("Microsoft Graph application permissions", "graph_permissions", _APP_ROLE)
RESOURCE_PERMISSIONS = Table("Exchange Online and SharePoint Online application permissions", "resource_permissions", _APP_ROLE)
DIRECTORY_ROLES = Table("Entra role assignments", "directory_roles", Shape(
    ("id", "principalId", "roleDefinitionId"), {"directoryScopeId": _text}))
ROLE_DEFINITIONS = Table("Entra role definitions", "directory_roles", Shape(("id",), {"displayName": _text, "templateId": _text}))
AZURE_ROLES = Table("Azure role assignments", "azure_role_assignments", Shape(
    ("id", "principalId", "roleName", "scope"), {"condition": _text}))
_FEDERATED = Shape((), {"id": _text, "name": _text, "issuer": _text, "subject": _text, "audiences": _texts, "identity_id": _text})
APP_FEDERATION = Table("federated credentials of app registrations", "app_federated_credentials", _FEDERATED)
MI_FEDERATION = Table("federated credentials of managed identities", "mi_federated_credentials", _FEDERATED)
AI_ACCOUNTS = Table("Azure OpenAI and AI Services accounts", "ai_accounts", Shape(("id", "name"), {
    "kind": _text, "location": _text, "endpoint": _text, "sku": _text, "disable_local_auth": _flag,
    "public_network_access": _text, "network_default_action": _text}))
TABLES = (APPLICATIONS, SERVICE_PRINCIPALS, GRANTS, GRAPH_PERMISSIONS, RESOURCE_PERMISSIONS, DIRECTORY_ROLES,
          ROLE_DEFINITIONS, AZURE_ROLES,
          APP_FEDERATION, MI_FEDERATION, AI_ACCOUNTS)


def _named(fields: Counter[str]) -> str:
    return ", ".join(sorted(fields))


class Intake:
    """Checks tables, and writes what was wrong with them into ``warnings`` and ``partial``, once for each table."""

    def __init__(self, warnings: list[str], partial: set[str]):
        self.warnings, self.partial = warnings, partial

    def _tell(self, table: Table, dropped: Counter[str], wrong: Counter[str]) -> None:
        said = [f"{sum(dropped.values())} row(s) left out ({_named(dropped)})"] if dropped else []
        said += [f"{sum(wrong.values())} value(s) treated as missing ({_named(wrong)})"] if wrong else []
        if said:
            self.partial.add(table.read)
            self.warnings.append(f"{UNUSABLE} {table.name}: {', '.join(said)}.")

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
    """The snapshot the engine can read. The collector checks most tables while it reads them: what it already told is
    not told again, because nothing of it is left to find."""
    warnings, partial = list(snap.warnings), set(snap.partial_reads)
    check = Intake(warnings, partial)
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
