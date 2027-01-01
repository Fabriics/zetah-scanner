"""Build the identity record of each entity from a ``TenantSnapshot``.

The record is the fact, the finding is the judgment: it describes every
identity, clean ones included, with everything the scan read about it. Each
section names the reads it comes from and when they finished, and a section
that could not be read is marked ``not_read`` instead of looking empty.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Container, Optional

from . import signins
from .intake import APP_FEDERATION, GRAPH_OFFERED, ROLE_DEFINITIONS, SECRETS_LOST, TABLES, UNNAMED_OWNER, Table
from .models import (
    MAX_AUDIT_EVENTS,
    MAX_LISTED,
    Accountable,
    AccountableObjectType,
    ActivitySection,
    Actor,
    AssignedPrincipal,
    AssignmentsSection,
    AuditAction,
    AuditEvent,
    AuditTrailSection,
    AzureRole,
    AzureRolesSection,
    Credential,
    CredentialsSection,
    CredentialUse,
    CredentialUseSection,
    DelegatedPermission,
    DelegatedPermissionsSection,
    FederatedCredential,
    FederatedCredentialsSection,
    DirectoryRole,
    DirectoryRolesSection,
    GraphPermission,
    GraphPermissionsSection,
    IdentityRecord,
    NetworkUse,
    OwnersSection,
    Person,
    PrincipalType,
    ProfileSection,
    SectionStatus,
    SignInKind,
    SignInUse,
    SponsorsSection,
)
from .snapshot import (
    SRC_AGENT_IDENTITIES,
    SRC_AI_ACCOUNTS,
    SRC_APPLICATIONS,
    SRC_ASSIGNMENTS,
    SRC_AUDIT_LOG,
    SRC_AZURE_RBAC,
    SRC_CONSENTING_USERS,
    SRC_CREDENTIAL_REPORT,
    SRC_DELEGATED_GRANTS,
    SRC_DIRECTORY_ROLES,
    SRC_FEDERATED_APPS,
    SRC_FEDERATED_MI,
    SRC_GRAPH_PERMISSIONS,
    SRC_SERVICE_PRINCIPALS,
    SRC_SIGN_IN_LOG,
    SRC_SIGNIN_ACTIVITY,
    SRC_SPONSORS,
    UNUSABLE,
    TenantSnapshot,
    credential_metadata,
    creation_date,
    parse_graph_datetime,
    sign_in_doubt,
    lost,
)

READ = SectionStatus.READ
NOT_READ = SectionStatus.NOT_READ
NOT_APPLICABLE = SectionStatus.NOT_APPLICABLE

_ON_SERVICE_PRINCIPAL = "Permissions and roles are granted to the service principal: see its record."
_OWNER_STATUS_NOT_READ = "Owner account status was not read in this scan."
_PROFILE_PARTIAL = "Description and notes were not read in this scan."

# The activities of the Entra audit log the record uses -> what they say, and the type of the object they are about. Entra logs
# an agent identity as a service principal, and its blueprint as an application.
AUDIT_ACTIVITIES = {"Add application": (AuditAction.CREATED, "Application"),
                    "Add service principal": (AuditAction.CREATED, "ServicePrincipal"),
                    "Consent to application": (AuditAction.CONSENTED, "ServicePrincipal")}
ADMIN_CONSENT = "ConsentContext.IsAdminConsent"


@dataclass
class RecordIndex:
    """Per-principal lookups over the snapshot, built once per scan."""

    graph_permissions: dict[str, list[GraphPermission]] = field(default_factory=dict)
    delegated_permissions: dict[str, list[DelegatedPermission]] = field(default_factory=dict)
    # client app -> ids of the users who consented for themselves, the ones to name first
    consenters: dict[str, list[str]] = field(default_factory=dict)
    directory_roles: dict[str, list[DirectoryRole]] = field(default_factory=dict)
    azure_roles: dict[str, list[AzureRole]] = field(default_factory=dict)
    # object id -> what the audit log says about it, and how many of its events could not be used
    audit: dict[str, list[AuditEvent]] = field(default_factory=dict)
    audit_unusable: Counter[str] = field(default_factory=Counter)


def consenting_user(grant: dict[str, Any]) -> Optional[str]:
    """The user a consent is for, when it is not for everyone."""
    user = grant.get("principalId")
    return user if grant.get("consentType") != "AllPrincipals" and isinstance(user, str) and user.strip() else None


def consenters_by_app(snap_grants: Optional[list[dict[str, Any]]], with_role: Container[str]) -> dict[str, list[str]]:
    """Client app -> the users with a consent of their own: those who hold an Entra role first, then by id, so that a
    list cut at MAX_LISTED keeps the ones that matter most and is the same at every scan."""
    found: dict[str, set[str]] = defaultdict(set)
    for g in snap_grants or []:
        # a grant without a scope gives nothing: it is not counted among the permissions either
        client, user, scope = g.get("clientId"), consenting_user(g), g.get("scope")
        if user and isinstance(client, str) and isinstance(scope, str) and scope.split():
            found[client].add(user)
    return {client: sorted(users, key=lambda u: (u not in with_role, u)) for client, users in found.items()}


def build_index(snap: TenantSnapshot) -> RecordIndex:
    perms: dict[str, list[GraphPermission]] = defaultdict(list)
    for a in snap.graph_app_role_assignments or []:
        # an app role Microsoft Graph no longer lists is still a grant: keep its id
        name = snap.graph_app_roles.get(a["appRoleId"]) or a["appRoleId"]
        perms[a["principalId"]].append(GraphPermission(permission=name, assignment_id=a["id"]))

    # client -> (resource, scope) -> [consented for all users, users who consented themselves]
    consents: dict[str, dict[tuple[str, str], list[Any]]] = defaultdict(dict)
    for g in snap.delegated_permission_grants or []:
        for scope in (g.get("scope") or "").split():
            entry = consents[g["clientId"]].setdefault((g["resourceId"], scope), [False, set()])
            if g.get("consentType") == "AllPrincipals":
                entry[0] = True
            elif user := consenting_user(g):
                entry[1].add(user)
    names = {sp["id"]: sp.get("displayName") or sp["id"] for sp in snap.service_principals}
    delegated = {
        client: [
            DelegatedPermission(resource=names.get(res, res), resource_id=res, scope=scope,
                                all_users=all_users, user_count=len(users))
            for (res, scope), (all_users, users) in per_scope.items()
            if all_users or users
        ]
        for client, per_scope in consents.items()
    }

    roles: dict[str, list[DirectoryRole]] = defaultdict(list)
    for a in snap.directory_role_assignments or []:
        rdef = snap.directory_role_definitions.get(a["roleDefinitionId"], {})
        roles[a["principalId"]].append(DirectoryRole(
            role=rdef.get("displayName") or a["roleDefinitionId"],
            role_template_id=rdef.get("templateId"),
            directory_scope=a.get("directoryScopeId") or "/",
            assignment_id=a["id"],
        ))

    azure: dict[str, list[AzureRole]] = defaultdict(list)
    for ra in snap.azure_role_assignments or []:
        azure[ra["principalId"]].append(AzureRole(role=ra["roleName"], scope=ra["scope"], assignment_id=ra["id"]))

    def ordered(d: dict[str, list[Any]], key: Any) -> dict[str, list[Any]]:
        return {k: sorted(v, key=key) for k, v in d.items()}

    audit, audit_unusable = _audit_index(snap)
    return RecordIndex(
        audit=audit,
        audit_unusable=audit_unusable,
        graph_permissions=ordered(perms, lambda p: (p.permission, p.assignment_id)),
        delegated_permissions=ordered(delegated, lambda d: (d.resource, d.scope.lower())),
        consenters=consenters_by_app(snap.delegated_permission_grants, snap.consenting_user_roles or {}),
        directory_roles=ordered(roles, lambda r: (r.role, r.directory_scope, r.assignment_id)),
        azure_roles=ordered(azure, lambda r: (r.scope, r.role, r.assignment_id)),
    )


def _read(snap: TenantSnapshot, *sources: str) -> dict[str, Any]:
    """Provenance of a section that was read: its sources and the oldest of their read times."""
    return {"status": READ, "sources": list(sources), "read_at": min(snap.read_time(s) for s in sources)}


def _join(*notes: Optional[str]) -> Optional[str]:
    return " ".join(n for n in notes if n) or None


def _accountable(obj: dict[str, Any], held_on: Optional[str]) -> Accountable:
    odata = (obj.get("@odata.type") or "").lower()
    if odata.endswith("serviceprincipal") or odata.endswith("agentidentity"):
        kind = AccountableObjectType.SERVICE_PRINCIPAL
    elif odata.endswith("user") or obj.get("userPrincipalName"):
        kind = AccountableObjectType.USER
    else:
        kind = AccountableObjectType.OTHER
    enabled = obj.get("accountEnabled")
    return Accountable(
        object_id=obj["id"],
        object_type=kind,
        user_principal_name=obj.get("userPrincipalName"),
        display_name=obj.get("displayName"),
        account_enabled=enabled if isinstance(enabled, bool) else None,
        held_on=held_on,
    )


MAY_HOLD_MORE = "Some rows came in a shape that cannot be used: it may hold more."  # programs that read the record look for it


_NAMES_LOST = "Some names could not be read: an id stands in their place."


def _left_out(snap: TenantSnapshot, read: str, names: Optional[Table] = None) -> str:
    """``names``: the table that only gives their names to the rows of this read. None of them goes missing with it."""
    if read not in snap.partial_reads:
        return ""
    others = [t.name for t in TABLES if t.read == read and t is not names]
    only_names = names is not None and not any(w.startswith(f"{UNUSABLE} {name}: ") for w in snap.warnings for name in others)
    return f" {_NAMES_LOST if only_names else MAY_HOLD_MORE}"


def _may_hold_more(*rows: Optional[dict[str, Any]], what: str) -> bool:
    """Whether one of these rows lost an owner or a secret: the warning says how many, not whose."""
    return any(SECRETS_LOST in r if what == "secrets" else any(o.get("id") == UNNAMED_OWNER for o in r.get("owners") or [])
               for r in rows if r)


def _credentials(obj: dict[str, Any], held_on: str) -> list[Credential]:
    return [
        Credential(key_id=c["key_id"], kind=c["kind"], display_name=c["display_name"] or None,
                   start=c["start"], end=c["end"], held_on=held_on)
        for c in credential_metadata(obj)
    ]


def _federated(items: list[dict[str, Any]], held_on: str) -> list[FederatedCredential]:
    return [
        FederatedCredential(id=f.get("id"), name=f.get("name"), issuer=f.get("issuer") or "unknown",
                            subject=f.get("subject") or None, audiences=f.get("audiences") or [], held_on=held_on)
        for f in sorted(items, key=lambda f: (f.get("issuer") or "", f.get("subject") or "", f.get("name") or ""))
    ]


def _app_federation(snap: TenantSnapshot, app: dict[str, Any]) -> FederatedCredentialsSection:
    if snap.app_federated_credentials is None:
        return FederatedCredentialsSection(status=NOT_READ, note="Federated credentials of app registrations could not be read.")
    return FederatedCredentialsSection(**_read(snap, SRC_FEDERATED_APPS),
                                       items=_federated(snap.app_federated_credentials.get(app["id"], []), "application"),
                                       note=_left_out(snap, "app_federated_credentials").strip() or None)


def _text(value: Any) -> Optional[str]:
    """A name as Graph should return it: one value of another type, or half an emoji, must not stop the scan."""
    return re.sub("[\ud800-\udfff]", "\ufffd", value) if isinstance(value, str) else None


def _user_consents(snap: TenantSnapshot, users: list[str]) -> tuple[dict[str, Any], Optional[str]]:
    """The people with a consent of their own, and what is missing from their names."""
    listed = users[:MAX_LISTED]
    people = []
    for uid in listed:
        u = snap.consenting_users.get(uid) or {}
        enabled = u.get("accountEnabled")
        people.append(Person(object_id=uid, user_principal_name=_text(u.get("userPrincipalName")),
                             display_name=_text(u.get("displayName")), account_enabled=enabled if isinstance(enabled, bool) else None))
    nameless = sum(not (p.user_principal_name or p.display_name) for p in people)
    cut = len(users) > MAX_LISTED
    note = _join(
        f"The first {MAX_LISTED} of {len(users)} consenting users are listed." if cut else None,
        "Entra roles were not read: an administrator may be among those left out." if cut and snap.consenting_user_roles is None else None,
        f"{nameless} of them could not be named: not read, hidden from this account, or no longer in the tenant." if nameless else None,
    )
    return {"user_consents": people, "user_consent_count": len(users)}, note


_ASSIGNMENT_NOTE = {
    True: "Only those assigned can sign in, and Global Administrators.",
    False: "The app does not require an assignment: any user of the tenant, guests included, can sign in to it, listed or not.",
    None: "Whether the app requires an assignment was not read: others may be able to sign in.",
}
_DISABLED_NOTE = "This app is disabled: nobody can sign in to it, assigned or not, until it is enabled again."
_AGENT_NOTE = "This agent does not require an assignment: others may be able to use it, listed or not."
_PRINCIPAL_TYPES = {"user": PrincipalType.USER, "group": PrincipalType.GROUP, "serviceprincipal": PrincipalType.SERVICE_PRINCIPAL}
_LIST_ORDER = [PrincipalType.GROUP, PrincipalType.USER, PrincipalType.SERVICE_PRINCIPAL, PrincipalType.OTHER]
_KEPT_PER_TYPE = 10


def _listed(items: list[AssignedPrincipal]) -> list[AssignedPrincipal]:
    """At most MAX_LISTED of ``items``, in their order, with some of every type: a hundred groups hide no user."""
    if len(items) <= MAX_LISTED:
        return items
    rank: Counter[PrincipalType] = Counter()
    first, rest = [], []
    for i, p in enumerate(items):
        rank[p.object_type] += 1
        (first if rank[p.object_type] <= _KEPT_PER_TYPE else rest).append(i)
    return [items[i] for i in sorted((first + rest)[:MAX_LISTED])]


def _assignments(snap: TenantSnapshot, sp: dict[str, Any], sp_source: str, *, is_managed_identity: bool,
                 is_agent_id: bool) -> AssignmentsSection:
    if is_managed_identity:
        return AssignmentsSection(status=NOT_APPLICABLE, note="A managed identity is used by the Azure resource it is bound to, "
                                                              "not by people.")
    rows = (snap.app_assignments or {}).get(sp["id"])
    if rows is None:
        return AssignmentsSection(status=NOT_READ, note="Who is assigned to this app could not be read.")
    found: dict[str, AssignedPrincipal] = {}
    unusable = 0
    for a in rows:  # one principal can hold several roles of the app
        pid = a.get("principalId")
        if not isinstance(pid, str) or not pid.strip():
            unusable += 1
            continue
        at = parse_graph_datetime(a.get("createdDateTime"))
        known = found.get(pid)
        if known is None:
            found[pid] = AssignedPrincipal(
                object_id=pid, object_type=_PRINCIPAL_TYPES.get(str(a.get("principalType")).lower(), PrincipalType.OTHER),
                display_name=_text(a.get("principalDisplayName")), assigned_at=at)
        elif at and (known.assigned_at is None or at < known.assigned_at):
            known.assigned_at = at
    items = sorted(found.values(), key=lambda p: (_LIST_ORDER.index(p.object_type), (p.display_name or "").lower(), p.object_id))
    count = Counter(p.object_type for p in items)
    counted = bool(items) or not unusable  # rows that name nobody are not zero people
    required = sp.get("appRoleAssignmentRequired")
    required = required if isinstance(required, bool) else None
    return AssignmentsSection(
        **_read(snap, SRC_ASSIGNMENTS, sp_source), items=_listed(items),  # the directory says whether an assignment is required
        total=len(items) if counted else None, users=count[PrincipalType.USER] if counted else None,
        groups=count[PrincipalType.GROUP] if counted else None,
        service_principals=count[PrincipalType.SERVICE_PRINCIPAL] if counted else None, assignment_required=required,
        note=_join(
            _DISABLED_NOTE if sp.get("accountEnabled") is False else
            _AGENT_NOTE if is_agent_id and required is False else _ASSIGNMENT_NOTE[required],
            "Members of the groups are not listed." if count[PrincipalType.GROUP] else None,
            f"{MAX_LISTED} of {len(items)} are listed, with some of every type." if len(items) > MAX_LISTED else None,
            f"{unusable} more assignment(s) came without the id of who holds them: not listed, not counted." if unusable else None,
        ),
    )


def _actor(initiated_by: Any) -> Optional[Actor]:
    """Who an event names: a person when there is one, otherwise the app that acted by itself."""
    who = initiated_by if isinstance(initiated_by, dict) else {}
    for key, kind, oid in (("user", PrincipalType.USER, "id"), ("app", PrincipalType.SERVICE_PRINCIPAL, "servicePrincipalId")):
        a = who.get(key) if isinstance(who.get(key), dict) else {}
        found = {"object_id": _text(a.get(oid)), "user_principal_name": _text(a.get("userPrincipalName")),
                 "display_name": _text(a.get("displayName")) or _text(a.get("servicePrincipalName")) or _text(a.get("appId"))}
        found = {k: v for k, v in found.items() if v and v.strip()}
        if found:
            return Actor(object_type=kind, **found)
    return None


def _as_admin(target: dict[str, Any]) -> Optional[bool]:
    """Whether a consent was given as an administrator. The log writes the value between quotes: "True"."""
    properties = target.get("modifiedProperties")
    said = {str(p.get("newValue")).strip('" ').lower() for p in (properties if isinstance(properties, list) else [])
            if isinstance(p, dict) and p.get("displayName") == ADMIN_CONSENT}
    return {"true": True, "false": False}.get(said.pop()) if len(said) == 1 else None


def _audit_index(snap: TenantSnapshot) -> tuple[dict[str, list[AuditEvent]], Counter[str]]:
    found: dict[str, dict[str, AuditEvent]] = defaultdict(dict)
    unusable: Counter[str] = Counter()
    for e in snap.audit_events or []:
        action, kind = AUDIT_ACTIVITIES.get(e.get("activityDisplayName"), (None, None))
        at = creation_date(parse_graph_datetime(e.get("activityDateTime")), snap.collected_at)  # a date that can be right
        event_id = _text(e.get("id"))
        for t in e.get("targetResources") or []:
            oid = t.get("id")
            if action is None or t.get("type") != kind or not isinstance(oid, str):
                continue
            if not at or not event_id or not event_id.strip():
                unusable[oid] += 1
                continue
            new = AuditEvent(event_id=event_id, action=action, at=at, by=_actor(e.get("initiatedBy")),
                             as_admin=_as_admin(t) if action is AuditAction.CONSENTED else None)
            known = found[oid].setdefault(event_id, new)
            if known == new:
                continue
            if known.model_copy(update={"as_admin": new.as_admin}) == new:  # one consent, told in two ways
                found[oid][event_id] = known.model_copy(update={"as_admin": None})
                continue
            unusable[oid] += 1  # two events with one id: the creation is the one to keep
            if new.action is AuditAction.CREATED and known.action is not AuditAction.CREATED:
                found[oid][event_id] = new
    # the latest first, then by what matters most: sorted() keeps the first order inside the second
    latest = {oid: sorted(events.values(), key=lambda a: (a.at, a.event_id), reverse=True) for oid, events in found.items()}
    return {oid: sorted(events, key=lambda a: (a.action is not AuditAction.CREATED, a.as_admin is not True))
            for oid, events in latest.items()}, unusable


_AUDIT_NOTE = ("From the Entra audit log, which keeps up to 30 days, or 7 without Entra ID P1: a scan cannot read what happened before. "
               "Permissions granted directly, without a consent, are logged as other activities and are not read. "
               "Who created an identity is not always who answers for it.")


def _audit_trail(snap: TenantSnapshot, index: RecordIndex, object_id: str) -> AuditTrailSection:
    if snap.audit_events is None:
        return AuditTrailSection(status=NOT_READ, note="The Entra audit log could not be read in this scan.")
    events, unusable = index.audit.get(object_id, []), index.audit_unusable[object_id]
    return AuditTrailSection(
        **_read(snap, SRC_AUDIT_LOG), items=events[:MAX_AUDIT_EVENTS], total=len(events),
        note=_join(_AUDIT_NOTE,
                   f"{MAX_AUDIT_EVENTS} of {len(events)} events are listed." if len(events) > MAX_AUDIT_EVENTS else None,
                   f"{unusable} more event(s) came without an id of their own or a date that can be right: not listed." if unusable else None,
                   f"{snap.audit_lost} event(s) of the log could not be used: some may be about this identity."
                   if snap.audit_lost else None))


_SIGN_IN_NOTE = "A date in Microsoft's report, in preview, does not prove that the sign-in succeeded."
_APP_ONLY_NOTE = "The report can also count a partial sign-in as an app-only one: that date may not be the app's own."
_KINDS_NOT_KNOWN = "How it signed in, if it did, is not known: the report does not say, or gives a date that cannot be used."


def _activity(snap: TenantSnapshot, app_id: Optional[str], created: Optional[datetime],
              note: Optional[str] = None) -> ActivitySection:
    if snap.signin_activity is None:
        return ActivitySection(status=NOT_READ, note="The sign-in activity report could not be read in this scan.")
    if not app_id:
        return ActivitySection(status=NOT_READ, note="It has no application id, the only key of the sign-in report.")
    if app_id in snap.signin_unreadable:
        return ActivitySection(status=NOT_READ, note="Entra lists it without a sign-in date this scan can read.")
    last = snap.signin_activity.get(app_id)
    if sign_in_doubt(last, created, snap.collected_at):
        note = _join(note, "This date cannot be right: it proves neither use nor silence.")
    # an app the report does not list has none, unless a row without an application id may be its own; one it lists without a
    # kind, or with a date that cannot be used, has kinds that are not known
    unlisted = {} if app_id not in snap.signin_activity and not snap.signin_nameless else None
    kinds = None if snap.signin_kinds is None else snap.signin_kinds.get(app_id) or unlisted
    if kinds is not None and any(sign_in_doubt(at, created, snap.collected_at) for at in kinds.values()):
        kinds = None
    uses = None if kinds is None else [SignInUse(kind=k, last=kinds[k.value]) for k in SignInKind if k.value in kinds]
    note = _join(note, _SIGN_IN_NOTE if last or uses else None, _KINDS_NOT_KNOWN if uses is None else None,
                 _APP_ONLY_NOTE if any(u.kind in (SignInKind.CLIENT_APP_ONLY, SignInKind.API_APP_ONLY) for u in uses or []) else None)
    return ActivitySection(**_read(snap, SRC_SIGNIN_ACTIVITY), last_sign_in=last, uses=uses, note=note)


def _credential_use(snap: TenantSnapshot, sp_id: str, app: Optional[dict[str, Any]], creds: list[Credential], *,
                    is_managed_identity: bool, is_agent_id: bool, secrets_lost: bool) -> CredentialUseSection:
    """What the application signed in with. "Listed" is judged only when every place a credential can be was read, and only on
    sign-ins older than those reads: one added while the scan ran would look like one the application does not have."""
    if is_managed_identity:
        return CredentialUseSection(status=NOT_APPLICABLE, note="Azure handles and rotates the credentials of a managed identity.")
    report, log = snap.credential_report, snap.sign_in_log
    if report is None and log is None:
        return CredentialUseSection(status=NOT_READ, note="Neither the credential report nor the sign-in log was read in this scan.")
    key = sp_id.lower()
    reported, logged = (report or {}).get(key, {}), log.uses.get(key, {}) if log else {}
    federated = None if app is None or snap.app_federated_credentials is None else snap.app_federated_credentials.get(app["id"])
    known = {str(c.key_id).lower(): c.kind for c in creds if c.key_id}
    known_federated = {str(f.get("id")).lower() for f in federated or []}
    trusts = APP_FEDERATION.name
    all_trusts = (federated is not None and all(str(f.get("id") or "").strip() for f in federated)
                  and not lost(snap.warnings, trusts) and not lost(snap.warnings, trusts, "id"))
    # an app of another organization, or an agent, signs in with credentials that are not all visible from here
    whole = app is not None and not is_agent_id and all(c.key_id for c in creds) and not secrets_lost

    def listed(credential: str, kind: str) -> Optional[bool]:
        if credential in known or credential in known_federated:
            return True
        compared = credential in logged or snap.started_at is not None and reported[credential][1] < snap.started_at
        if not whole or not compared or kind in (signins.FEDERATED, signins.UNKNOWN) and not all_trusts:
            return None
        return False

    items = []
    for credential in {*reported, *logged}:
        said, use = reported.get(credential), logged.get(credential)
        kinds = [known.get(credential), signins.FEDERATED if credential in known_federated else None, use and use.kind, said and said[0]]
        kind = next((getattr(k, "value", k) for k in kinds if k and k != signins.UNKNOWN), signins.UNKNOWN)
        networks = sorted(use.networks.items(), key=lambda n: (n[1].last, n[0][0] or 0, n[0][1] or ""), reverse=True) if use else []
        items.append(CredentialUse(
            key_id=credential, kind=kind, listed=listed(credential, kind),
            last=max(at for at in (said and said[1], use and use.last) if at),
            sign_ins=None if log is None else use.count if use else 0,
            first_in_log=use.first if use else None, last_in_log=use.last if use else None,
            networks=[NetworkUse(asn=asn, country=country, sign_ins=n.count, first=n.first, last=n.last,
                                 addresses=list(n.latest()), address_count=n.address_count,
                                 sign_ins_without_address=n.without_address) for (asn, country), n in networks[:MAX_LISTED]],
            # past the cap of the reading they are not told apart: one more says that there are others
            network_count=None if log is None else len(networks) + (1 if use and use.networks_left_out else 0)))
    items.sort(key=lambda i: i.key_id)
    items.sort(key=lambda i: (i.listed is not False, -i.last.timestamp()))
    return CredentialUseSection(
        **_read(snap, *([SRC_CREDENTIAL_REPORT] if report is not None else []), *([SRC_SIGN_IN_LOG] if log else [])),
        items=items[:MAX_LISTED], total=len(items), log_since=log.since if log else None, log_until=log.until if log else None,
        sign_ins_without_credential=log.without_id.get(key, 0) if log else None,
        note=_join(
            "A credential missing here has no reported use, which does not prove that nobody used it.",
            None if app is not None else "The credentials on the publisher's app registration are not visible from this tenant.",
            "What an agent signs in with is on its blueprint, which is not read yet." if is_agent_id else None,
            "Networks and addresses were not read." if log is None else None))


def application_record(snap: TenantSnapshot, app: dict[str, Any], index: RecordIndex, has_local_sp: Optional[bool]) -> IdentityRecord:
    """Record of an app registration (application object). ``has_local_sp`` is None when its service principal may be one that was
    not usable."""
    owner_note = _join(None if snap.owner_status_read else _OWNER_STATUS_NOT_READ,
                       MAY_HOLD_MORE if _may_hold_more(app, what="owners") else None)
    not_here = NOT_APPLICABLE, _ON_SERVICE_PRINCIPAL
    return IdentityRecord(
        profile=ProfileSection(
            **_read(snap, SRC_APPLICATIONS),
            description=app.get("description"),
            notes=app.get("notes"),
            sign_in_audience=app.get("signInAudience"),
            publisher_domain=app.get("publisherDomain"),
            note=None if snap.owner_status_read else _PROFILE_PARTIAL,
        ),
        owners=OwnersSection(**_read(snap, SRC_APPLICATIONS), note=owner_note,
                             items=[_accountable(o, "application") for o in app.get("owners") or []]),
        sponsors=SponsorsSection(status=NOT_APPLICABLE),
        credentials=CredentialsSection(**_read(snap, SRC_APPLICATIONS), items=_credentials(app, "application"),
                                       note=MAY_HOLD_MORE if _may_hold_more(app, what="secrets") else None),
        federated_credentials=_app_federation(snap, app),
        graph_permissions=GraphPermissionsSection(status=not_here[0], note=not_here[1]),
        delegated_permissions=DelegatedPermissionsSection(status=not_here[0], note=not_here[1]),
        directory_roles=DirectoryRolesSection(status=not_here[0], note=not_here[1]),
        azure_roles=AzureRolesSection(status=not_here[0], note=not_here[1]),
        assignments=AssignmentsSection(status=NOT_APPLICABLE, note="People and groups are assigned to the service principal: "
                                                                   "see its record."),
        activity=_activity(
            snap, app.get("appId"), parse_graph_datetime(app.get("createdDateTime")),
            {True: None, None: "Whether it has a service principal in this tenant could not be read.",
             False: "No service principal in this tenant: it signs in to other tenants only."}[has_local_sp],
        ),
        audit_trail=_audit_trail(snap, index, app["id"]),
        credential_use=CredentialUseSection(status=NOT_APPLICABLE, note="It signs in as its service principal: see its record."),
    )


def api_key_record(snap: TenantSnapshot, account: dict[str, Any]) -> IdentityRecord:
    """Record of an Azure OpenAI or AI Services account seen as what its keys are: a shared static identity."""
    na = lambda note: {"status": NOT_APPLICABLE, "note": note}  # noqa: E731
    keys_live = not account.get("disable_local_auth")
    reach = "public network access " + ("could not be read" if "public_network_access" not in account else
                                        "disabled" if account["public_network_access"] == "Disabled" else "enabled")
    default = ("could not be read" if "network_default_action" not in account else account["network_default_action"] or "not set")
    where = f"in {account['location']}" if account.get("location") else "in a location that could not be read"
    return IdentityRecord(
        profile=ProfileSection(**_read(snap, SRC_AI_ACCOUNTS),
                               description=f"{account.get('kind')} account {where}",
                               note=f"Endpoint {account.get('endpoint') or 'not stated'}; {reach}; "
                                    f"network default action {default}."),
        owners=OwnersSection(**na("Azure resources have no owner field: accountability comes from tags or role assignments.")),
        sponsors=SponsorsSection(status=NOT_APPLICABLE),
        credentials=CredentialsSection(
            **_read(snap, SRC_AI_ACCOUNTS),
            items=[Credential(kind="api_key", display_name=k, held_on="resource") for k in ("key1", "key2")] if keys_live else [],
            note="Two account keys accept requests while local authentication is enabled. Their values and age are never read."
            if keys_live else "Local authentication is disabled: the account keys cannot authenticate.",
        ) if "disable_local_auth" in account else CredentialsSection(  # listed, they would look like new keys the day after
            status=NOT_READ, note="Whether local authentication is disabled could not be read: if it is not, two account keys accept requests."),
        federated_credentials=FederatedCredentialsSection(**na("Not applicable to resource keys.")),
        graph_permissions=GraphPermissionsSection(**na("Not applicable to resource keys.")),
        delegated_permissions=DelegatedPermissionsSection(**na("Not applicable to resource keys.")),
        directory_roles=DirectoryRolesSection(**na("Not applicable to resource keys.")),
        azure_roles=AzureRolesSection(**na("The identities that can read these keys are listed in the finding.")),
        assignments=AssignmentsSection(**na("Not applicable to resource keys: whoever holds a key uses it.")),
        audit_trail=AuditTrailSection(**na("Azure resources are created in Azure, not in Entra: its activity log is not read.")),
        activity=ActivitySection(status=NOT_READ, note="Key usage is in the account's diagnostic logs, which are not read."),
        credential_use=CredentialUseSection(status=NOT_READ, note="Key usage is in the account's diagnostic logs, which are not read."),
    )


def is_user_assigned(snap: TenantSnapshot, sp: dict[str, Any]) -> bool:
    """A managed identity: as its names say, or as Azure does, which lists the trusts of the user-assigned ones only."""
    return "isExplicit=True" in (sp.get("alternativeNames") or []) or sp["id"] in (snap.mi_federated_credentials or {})


def service_principal_record(
    snap: TenantSnapshot,
    sp: dict[str, Any],
    app: Optional[dict[str, Any]],
    index: RecordIndex,
    *,
    is_agent_id: bool,
    is_external_app: bool,
    app_lost: bool,
) -> IdentityRecord:
    """Record of a service principal: the identity that signs in and holds permissions and roles. ``app_lost``: it may have an app
    registration that this scan could not use, or could not match: what the registration holds is then not known."""
    sp_source = SRC_AGENT_IDENTITIES if is_agent_id else SRC_SERVICE_PRINCIPALS
    directory = (sp_source, SRC_APPLICATIONS) if app else (sp_source,)
    is_managed_identity = sp.get("servicePrincipalType") == "ManagedIdentity"

    by_design = None
    if is_managed_identity:
        by_design = "A managed identity is bound to an Azure resource and has no owners by design."
    elif is_external_app:
        by_design = "Published by another organization: its owners and app credentials live in that tenant."
    owners = [_accountable(o, "service_principal") for o in sp.get("owners") or []]
    owners += [_accountable(o, "application") for o in (app or {}).get("owners") or []]

    if not is_agent_id:
        sponsors = SponsorsSection(status=NOT_APPLICABLE)
    elif "sponsors" in sp:
        sponsors = SponsorsSection(**_read(snap, SRC_SPONSORS), items=[_accountable(s, None) for s in sp["sponsors"]])
    else:
        sponsors = SponsorsSection(
            status=NOT_READ,
            note="Sponsors could not be read (Microsoft currently documents AgentIdentity.ReadWrite.All for this read).",
        )

    creds = _credentials(sp, "service_principal") + (_credentials(app, "application") if app else [])
    cred_note = None
    if is_managed_identity:
        cred_note = "Managed identity credentials are handled by Azure and never listed."
    elif is_external_app:
        cred_note = "Credentials on the publisher's app registration are not visible from this tenant."

    def more(what: str) -> Optional[str]:
        return MAY_HOLD_MORE if app_lost or _may_hold_more(sp, app, what=what) else None

    sp_id = sp["id"]
    if app:
        federation = _app_federation(snap, app)
    elif is_managed_identity and not sp.get("alternativeNames") and not is_user_assigned(snap, sp):
        federation = FederatedCredentialsSection(status=NOT_READ, note="Whether it is a user-assigned managed identity could not be read.")
    elif is_managed_identity and not is_user_assigned(snap, sp):
        federation = FederatedCredentialsSection(
            status=NOT_APPLICABLE, note="Only user-assigned managed identities can hold federated credentials.")
    elif is_managed_identity:
        federation = (FederatedCredentialsSection(status=NOT_READ, note="Azure was not scanned or the identity could not be read.")
                      if snap.mi_federated_credentials is None
                      or "mi_federated_credentials" in snap.partial_reads and sp_id not in snap.mi_federated_credentials else
                      FederatedCredentialsSection(**_read(snap, SRC_FEDERATED_MI),
                                                  items=_federated(snap.mi_federated_credentials.get(sp_id, []), "managed_identity"),
                                                  note=_left_out(snap, "mi_federated_credentials").strip() or None))
    elif is_agent_id:
        federation = FederatedCredentialsSection(
            status=NOT_READ, note="Agent ID identities authenticate through their blueprint, whose credentials are not read yet.")
    elif app_lost:
        federation = FederatedCredentialsSection(status=NOT_READ, note=f"Its app registration could not be read. {MAY_HOLD_MORE}")
    else:
        federation = FederatedCredentialsSection(
            status=NOT_APPLICABLE, note="Federated credentials live on the app registration, in the publisher's tenant.")

    if snap.graph_app_role_assignments is None:
        perms = GraphPermissionsSection(status=NOT_READ, note="Microsoft Graph application permissions could not be read.")
    else:
        perms = GraphPermissionsSection(
            **_read(snap, SRC_GRAPH_PERMISSIONS), items=index.graph_permissions.get(sp_id, []),
            note="Application permissions on Microsoft Graph only. Those on Exchange Online and SharePoint Online are "
                 "read for third-party apps (NHI-PERM-004) but not listed here yet; other APIs are not read."
                 + _left_out(snap, "graph_permissions", GRAPH_OFFERED),
        )
    if snap.delegated_permission_grants is None:
        consents = DelegatedPermissionsSection(status=NOT_READ, note="Delegated permission grants could not be read.")
    else:
        users = index.consenters.get(sp_id, [])
        for_all = any(d.all_users for d in index.delegated_permissions.get(sp_id, []))
        people, missing = _user_consents(snap, users)
        named = any(u in snap.consenting_users for u in users[:MAX_LISTED])
        consents = DelegatedPermissionsSection(
            **_read(snap, SRC_DELEGATED_GRANTS, *([SRC_CONSENTING_USERS] if named else [])),
            items=index.delegated_permissions.get(sp_id, []), **people,
            note=_join("Consents in this tenant. A delegated permission acts as the signed-in user, within that user's "
                       "own access, which this scan does not evaluate.",
                       "Which administrator consented for every user is not in the grant: the audit trail names them only while the "
                       "log still has it." if for_all else None,
                       missing, _left_out(snap, "delegated_grants").strip()),
        )
    if snap.directory_role_assignments is None:
        roles = DirectoryRolesSection(status=NOT_READ, note="Entra directory role assignments could not be read.")
    else:
        roles = DirectoryRolesSection(
            **_read(snap, SRC_DIRECTORY_ROLES), items=index.directory_roles.get(sp_id, []),
            note="Direct assignments only: roles held through groups and PIM eligibility are not read yet."
                 + _left_out(snap, "directory_roles", ROLE_DEFINITIONS),
        )
    if snap.azure_role_assignments is None:
        azure = AzureRolesSection(status=NOT_READ, note="Azure RBAC was not scanned or could not be read.")
    else:
        azure = AzureRolesSection(
            **_read(snap, SRC_AZURE_RBAC), items=index.azure_roles.get(sp_id, []),
            note="Some subscriptions, or some assignments, could not be read: this identity may hold more roles there."
                 if "azure_role_assignments" in snap.partial_reads else None)

    return IdentityRecord(
        profile=ProfileSection(
            **_read(snap, *directory),
            description=sp.get("description"),
            notes=sp.get("notes"),
            sign_in_audience=(app or {}).get("signInAudience"),
            publisher_domain=(app or {}).get("publisherDomain"),
            note=_join(None if snap.owner_status_read else _PROFILE_PARTIAL,
                       None if "accountEnabled" in sp else "Whether it is enabled could not be read: it counts as enabled."),
        ),
        owners=OwnersSection(**_read(snap, *directory), items=owners,
                             note=_join(by_design, None if snap.owner_status_read else _OWNER_STATUS_NOT_READ,
                                        None if by_design else more("owners"))),
        sponsors=sponsors,
        credentials=CredentialsSection(**_read(snap, *directory), items=creds, note=_join(cred_note, more("secrets"))),
        federated_credentials=federation,
        graph_permissions=perms,
        delegated_permissions=consents,
        directory_roles=roles,
        azure_roles=azure,
        assignments=_assignments(snap, sp, sp_source, is_managed_identity=is_managed_identity, is_agent_id=is_agent_id),
        activity=_activity(snap, sp.get("appId"), parse_graph_datetime((app or {}).get("createdDateTime"))),
        audit_trail=_audit_trail(snap, index, sp_id),
        credential_use=_credential_use(snap, sp_id, app, creds, is_managed_identity=is_managed_identity, is_agent_id=is_agent_id,
                                       secrets_lost=_may_hold_more(sp, app, what="secrets")),
    )
