"""Raw tenant data, in Graph/ARM wire format, as collected (or synthesised by --demo).

Both the live collector and the demo dataset produce a ``TenantSnapshot``; from
there on, normalisation and rules are the same code path.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from .signins import SignInLog

_FRACTION = re.compile(r"(\.\d{6})\d+")
_SHORT_OFFSET = re.compile(r"([+-])(\d:\d\d)$")  # "-8:00", as Microsoft Learn writes it in its examples

# Start of the collection warning raised when Entra Agent ID identities cannot be listed.
AGENT_ID_UNREADABLE = "Entra Agent ID identities not read"
# Start of the warning run_scan adds when a read the attack chains rest on is missing or partial, followed by the names
# of those reads (chains.not_read). Readers of the payload rely on it: "no chain found" is then not "no chain".
CHAINS_NOT_SEARCHED = "Attack chains not fully searched, reads missing or partial: "


# Start of the warning run_scan adds when Entra listed sign-ins whose date cannot be read or cannot be right
SIGN_INS_UNUSABLE = "Last sign-in date not usable for"
# Start of the warning of the collector for the rows of the sign-in report that name no application
SIGN_INS_NAMELESS = "Sign-in rows without an application id"
# A warning that is not about a missing read: what it names was never part of the scanned tenant
OTHER_TENANTS = "Azure subscription(s) of other tenants left out of this scan"
# Start of the warning about rows or values Microsoft returned in a shape that cannot be used, followed by the table (intake.py)
UNUSABLE = "Answers not usable among the"
# How the warnings of the collector start: the only trace of a missing read when the chain rules did not run
_PARTIAL_WARNINGS = {
    "Azure RBAC not read for": "azure_role_assignments",
    "AI accounts not read for": "ai_accounts",
    AGENT_ID_UNREADABLE: "agent_identities",
    "Sponsors of Entra Agent ID identities not readable": "sponsors",
    "Federated credentials of app registrations not read": "app_federated_credentials",
    "Federated credentials of managed identities not read": "mi_federated_credentials",
    "Managed identity federated credentials not read": "mi_federated_credentials",
    SIGN_INS_UNUSABLE: "sign_ins",
    SIGN_INS_NAMELESS: "sign_ins",
    f"{UNUSABLE} app registrations": "applications",
    f"{UNUSABLE} service principals": "service_principals",
    f"{UNUSABLE} delegated permission grants": "delegated_grants",
    f"{UNUSABLE} Microsoft Graph application permissions": "graph_permissions",
    f"{UNUSABLE} Exchange Online and SharePoint Online application permissions": "resource_permissions",
    f"{UNUSABLE} Entra role assignments": "directory_roles",
    f"{UNUSABLE} Entra role definitions": "directory_roles",
    f"{UNUSABLE} Azure role assignments": "azure_role_assignments",
    f"{UNUSABLE} federated credentials of app registrations": "app_federated_credentials",
    f"{UNUSABLE} federated credentials of managed identities": "mi_federated_credentials",
    f"{UNUSABLE} Azure OpenAI and AI Services accounts": "ai_accounts",
    f"{UNUSABLE} permissions Microsoft Graph offers": "graph_permissions",
    f"{UNUSABLE} permissions Exchange Online and SharePoint Online offer": "resource_permissions",
    f"{UNUSABLE} Azure role definitions": "azure_role_assignments",
    f"{UNUSABLE} user-assigned managed identities": "mi_federated_credentials",
}


# Another one: the permissions were read, and the rule on third-party apps does not know them
CONSENTS_NOT_JUDGED = "Consented for every user, and not judged:"


def lost(warnings: list[str], table: str, *fields: str) -> bool:
    """Whether the check of a table (intake.py) lost a value of these fields or, without fields, a whole row."""
    said = "".join(w for w in warnings if w.startswith(f"{UNUSABLE} {table}: "))
    if not fields:
        return "left out" in said
    missing = re.search(r"treated as missing \(([^)]*)\)", said)
    return bool(missing) and not {*fields}.isdisjoint(missing[1].split(", "))


def partial_reads(warnings: list[str]) -> set[str]:
    """Which reads a scan could not finish, from the warnings of its payload: a report works on saved scans too."""
    out = {key.strip() for w in warnings if w.startswith(CHAINS_NOT_SEARCHED)
           for key in w[len(CHAINS_NOT_SEARCHED):].rstrip(".").split(",")}
    return out | {key for w in warnings for start, key in _PARTIAL_WARNINGS.items() if w.startswith(start)}

# APIs besides Microsoft Graph whose application permissions are read: appId -> display name. An application
# permission on one of them reaches every mailbox or every site, like a Graph one.
EXCHANGE_ONLINE_APP_ID = "00000002-0000-0ff1-ce00-000000000000"
SHAREPOINT_ONLINE_APP_ID = "00000003-0000-0ff1-ce00-000000000000"
RESOURCE_APIS: dict[str, str] = {
    EXCHANGE_ONLINE_APP_ID: "Office 365 Exchange Online",
    SHAREPOINT_ONLINE_APP_ID: "Office 365 SharePoint Online",
}

# The reads each part of a snapshot comes from. Identity records cite them as their sources.
SRC_APPLICATIONS = "GET /v1.0/applications"
SRC_SERVICE_PRINCIPALS = "GET /v1.0/servicePrincipals"
SRC_AGENT_IDENTITIES = "GET /v1.0/servicePrincipals/microsoft.graph.agentIdentity"
SRC_SPONSORS = "GET /v1.0/servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors"
SRC_GRAPH_PERMISSIONS = "GET /v1.0/servicePrincipals/{Microsoft Graph}/appRoleAssignedTo"
SRC_RESOURCE_PERMISSIONS = "GET /v1.0/servicePrincipals/{Exchange Online, SharePoint Online}/appRoleAssignedTo"
SRC_DELEGATED_GRANTS = "GET /v1.0/oauth2PermissionGrants"
SRC_CONSENTING_USERS = "GET /v1.0/users"
SRC_ASSIGNMENTS = "GET /v1.0/servicePrincipals/{id}/appRoleAssignedTo"
SRC_FEDERATED_APPS = "GET /v1.0/applications/{id}/federatedIdentityCredentials"
SRC_AI_ACCOUNTS = "GET ARM /subscriptions/{id}/providers/Microsoft.CognitiveServices/accounts"
SRC_FEDERATED_MI = "GET ARM .../userAssignedIdentities/{name}/federatedIdentityCredentials"
SRC_DIRECTORY_ROLES = "GET /v1.0/roleManagement/directory/roleAssignments"
SRC_SIGNIN_ACTIVITY = "GET /beta/reports/servicePrincipalSignInActivities"
SRC_AUDIT_LOG = "GET /v1.0/auditLogs/directoryAudits"
SRC_CREDENTIAL_REPORT = "GET /beta/reports/appCredentialSignInActivities"
SRC_SIGN_IN_LOG = "GET /beta/auditLogs/signIns"
SRC_AZURE_RBAC = "GET ARM /subscriptions/{id}/providers/Microsoft.Authorization/roleAssignments"


def iso_utc(d: datetime) -> str:
    """ISO 8601 with a trailing "Z". The year is padded here: on Linux strftime writes year 1 as "1", which no reader
    takes for a date."""
    return f"{d.year:04d}{d.strftime('-%m-%dT%H:%M:%SZ')}"


def parse_graph_datetime(value: Optional[str]) -> Optional[datetime]:
    """Graph/ARM timestamps -> aware UTC datetime (handles 'Z' and 7-digit fractions)."""
    if not value or not isinstance(value, str) or len(value) > 40:
        return None
    value = _SHORT_OFFSET.sub(r"\g<1>0\2", _FRACTION.sub(r"\1", value.replace("Z", "+00:00")))
    try:
        parsed = datetime.fromisoformat(value)
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (ValueError, OverflowError):  # a malformed date reads as unknown: one bad value must not stop the scan
        return None


# Entra did not exist yet: "0001-01-01" is how .NET writes "no date"
FIRST_DATE = datetime(2000, 1, 1, tzinfo=timezone.utc)
_DAY = timedelta(days=1)


def creation_date(created: Optional[datetime], now: datetime) -> Optional[datetime]:
    """The creation date, or None when it was not read or cannot be right."""
    return created if created and created >= FIRST_DATE and created - now <= _DAY else None


def sign_in_doubt(last: Optional[datetime], created: Optional[datetime], now: datetime) -> Optional[str]:
    """Why the date of the last sign-in cannot be right: "impossible", "after_scan" or "before_creation"; None when it
    can. Such a date proves neither use nor silence. One day of tolerance: the two dates come from different clocks."""
    if last is None:
        return None
    if last < FIRST_DATE:
        return "impossible"
    if last - now > _DAY:
        return "after_scan"
    born = creation_date(created, now)
    if born and born - last > _DAY:
        return "before_creation"
    return None


def credential_metadata(obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Secrets and certificates of an application or service principal, normalised (metadata only)."""
    out = []
    for kind, key in (("client_secret", "passwordCredentials"), ("certificate", "keyCredentials")):
        for c in obj.get(key) or []:
            out.append({
                "kind": kind,
                "key_id": c.get("keyId"),
                "display_name": c.get("displayName") or "",
                "start": parse_graph_datetime(c.get("startDateTime")),
                "end": parse_graph_datetime(c.get("endDateTime")),
            })
    return out


@dataclass
class TenantSnapshot:
    tenant_id: str
    tenant_name: str
    collected_at: datetime
    # GET /applications (with owners expanded)
    applications: list[dict[str, Any]]
    # GET /servicePrincipals (with owners expanded)
    service_principals: list[dict[str, Any]]
    # GET /servicePrincipals/{msgraph}/appRoleAssignedTo — application permissions on Microsoft Graph.
    # None when they could not be read; the permission rules are then skipped.
    graph_app_role_assignments: Optional[list[dict[str, Any]]]
    # appRoleId -> permission value, from the Microsoft Graph service principal's appRoles
    graph_app_roles: dict[str, str]
    # GET /roleManagement/directory/roleAssignments. None when they could not be read;
    # the directory role rule is then skipped.
    directory_role_assignments: Optional[list[dict[str, Any]]]
    # roleDefinitionId -> {"displayName", "templateId"}
    directory_role_definitions: dict[str, dict[str, Any]]
    # appId -> last sign-in (None = never). The whole field is None when the
    # sign-in report could not be read; dormancy rules are then skipped.
    signin_activity: Optional[dict[str, Optional[datetime]]]
    # Flattened ARM role assignments to service principals:
    # {"id", "principalId", "roleName", "scope", "condition"}: "condition" is None when the assignment has none, and
    # missing in snapshots older than 21/12/2026. None when Azure was not scanned.
    azure_role_assignments: Optional[list[dict[str, Any]]]
    warnings: list[str] = field(default_factory=list)
    # SRC_* -> when that read finished. Sources missing here fall back to ``collected_at``.
    read_at: dict[str, datetime] = field(default_factory=dict)
    # False when owners were read without their account status (accountEnabled)
    owner_status_read: bool = True
    # GET /oauth2PermissionGrants — delegated permissions consented to client apps, for all users
    # (consentType "AllPrincipals") or for one user ("Principal"). None when they could not be read;
    # the consent rules are then skipped.
    delegated_permission_grants: Optional[list[dict[str, Any]]] = None
    # Federated identity credentials (workload identity federation, e.g. GitHub Actions OIDC):
    # application object id -> its credentials, as GET /v1.0/applications/{id}/federatedIdentityCredentials returns
    # them. None when they could not be read; the federation rule then skips app registrations.
    app_federated_credentials: Optional[dict[str, list[dict[str, Any]]]] = None
    # user-assigned managed identity principalId (its service principal id) -> its federated credentials from ARM,
    # flattened to {"id", "name", "issuer", "subject", "audiences", "identity_id"}. None when not read.
    mi_federated_credentials: Optional[dict[str, list[dict[str, Any]]]] = None
    # Azure OpenAI and AI Services accounts, flattened to {"id", "name", "kind", "location", "endpoint", "sku",
    # "disable_local_auth", "public_network_access", "network_default_action"}. None when Azure was not read.
    ai_accounts: Optional[list[dict[str, Any]]] = None
    # Entra role assignments of the users who consented to an app for themselves: user id -> raw assignments
    # ({"id", "roleDefinitionId", "directoryScopeId"}). None when directory roles could not be read.
    consenting_user_roles: Optional[dict[str, list[dict[str, Any]]]] = None
    # user id -> {"userPrincipalName", "displayName", "accountEnabled"}: every consenting user who holds a role, and
    # the first ones of each app. A user missing here was not read, or no longer exists.
    consenting_users: dict[str, dict[str, Any]] = field(default_factory=dict)
    # service principal id -> who was assigned to it, as GET /servicePrincipals/{id}/appRoleAssignedTo returns them
    # (principalId, principalType, principalDisplayName, createdDateTime). An id missing here was not read. The whole
    # field is None when none of them could be read.
    app_assignments: Optional[dict[str, list[dict[str, Any]]]] = None
    # Application permissions on the other APIs in RESOURCE_APIS: resource appId -> its appRoleAssignedTo entries
    # (service principals only), or None when that API's grants could not be read. An API whose service principal
    # is not in the tenant has an empty list: nothing can be granted on it. The whole field is None when not read.
    resource_app_role_assignments: Optional[dict[str, Optional[list[dict[str, Any]]]]] = None
    # appIds the sign-in report lists without a date the scanner can read: whether and when they signed in is unknown
    signin_unreadable: set[str] = field(default_factory=set)
    # appId -> the last sign-in of each kind (models.SignInKind) that has one. An app of the report missing here has a date of
    # these that cannot be read. None when the kinds were not read.
    signin_kinds: Optional[dict[str, dict[str, datetime]]] = None
    # The creations and consents in the Entra audit log that name an identity of this scan, as GET /auditLogs/directoryAudits
    # returns them, reduced to what the record uses. None when the log could not be read whole.
    audit_events: Optional[list[dict[str, Any]]] = None
    # Events of that log that do not say what they are about, or whether it happened: with any, "nobody consented" is not proven for anyone
    audit_lost: int = 0
    # When the scan began, before the credentials were read: a sign-in older than this can be compared with them
    started_at: Optional[datetime] = None
    # service principal id -> credential id -> (kind, last sign-in), from the credential report. None when not read.
    credential_report: Optional[dict[str, dict[str, tuple[str, datetime]]]] = None
    # The successful sign-ins of applications, added up. None when not asked for, or not read.
    sign_in_log: Optional[SignInLog] = None
    # Rows of the sign-in report without an appId: with any, "never signed in" is not proven for anyone
    signin_nameless: int = 0
    # Reads that answered only in part (one subscription refused, the others read), by the name chains.not_read uses.
    partial_reads: set[str] = field(default_factory=set)
    # resource appId -> appRoleId -> permission value
    resource_app_roles: dict[str, dict[str, str]] = field(default_factory=dict)

    def read_time(self, source: str) -> datetime:
        return self.read_at.get(source, self.collected_at)
