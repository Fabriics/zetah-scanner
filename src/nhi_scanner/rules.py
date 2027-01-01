"""Detection rules.

Each rule emits at most ONE finding per entity, aggregating every instance it
found (all expired secrets, all privileged role assignments, ...) into
``evidence``. That is what makes ``finding_id = sha256(tenant+entity+rule)``
stable across scans: the issue keeps its identity while it stays open.
"""

from __future__ import annotations

import json
import re
import shlex
from functools import lru_cache
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Optional

from .commands import SIGN_IN_SCOPES, quiet, safe_remediation
from .intake import subject_lost
from .inventory import Inventory
from .owasp import order as owasp_order
from .vendors import is_third_party
from .models import EntityType, FindingCategory, NHIEntity, SectionStatus, SecurityFinding, Severity
from .snapshot import EXCHANGE_ONLINE_APP_ID, RESOURCE_APIS, SHAREPOINT_ONLINE_APP_ID, TenantSnapshot
from .snapshot import creation_date, credential_metadata as _credentials, iso_utc, sign_in_doubt

GRAPH_API = "https://graph.microsoft.com/v1.0"
MS_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"

# --------------------------------------------------------------------------- #
# Knowledge base
# --------------------------------------------------------------------------- #

# Graph application permissions that lead to full tenant takeover.
TIER0_GRAPH_PERMISSIONS: dict[str, str] = {
    "RoleManagement.ReadWrite.Directory": "can assign itself (or anyone) Global Administrator",
    "AppRoleAssignment.ReadWrite.All": "can grant itself any Graph permission, including RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All": "can add credentials to any other app or service principal and act as it",
    "Directory.ReadWrite.All": "can modify users, groups and service principals across the directory",
    "UserAuthenticationMethod.ReadWrite.All": "can register a Temporary Access Pass on any user, including Global Administrators",
    "Domain.ReadWrite.All": "can federate a domain with an attacker-controlled IdP and forge sign-ins for any user",
    "Policy.ReadWrite.ConditionalAccess": "can disable Conditional Access and MFA requirements tenant-wide",
    "Policy.ReadWrite.PermissionGrant": "can rewrite consent policies to self-approve any permission",
    "PrivilegedAccess.ReadWrite.AzureADGroup": "can add itself to privileged (role-assignable) groups via PIM",
    "RoleAssignmentSchedule.ReadWrite.Directory": "can activate privileged directory roles through PIM",
    "RoleEligibilitySchedule.ReadWrite.Directory": "can make any principal eligible for privileged directory roles",
}

# Graph application permissions with tenant-wide data access or impersonation power.
HIGH_IMPACT_GRAPH_PERMISSIONS: dict[str, str] = {
    "Mail.ReadWrite": "read and modify every mailbox",
    "Mail.Read": "read every mailbox in the tenant",
    "Mail.Send": "send mail as any user (BEC / internal phishing)",
    "Files.ReadWrite.All": "read and overwrite every OneDrive/SharePoint file",
    "Files.Read.All": "read every OneDrive/SharePoint file",
    "Sites.FullControl.All": "full control of every SharePoint site",
    "Sites.ReadWrite.All": "read and write every SharePoint site",
    "Sites.Read.All": "read every SharePoint site",
    "Chat.Read.All": "read every Teams chat",
    "Chat.ReadWrite.All": "read and modify every Teams chat",
    "ChannelMessage.Read.All": "read every Teams channel message",
    "User.ReadWrite.All": "modify any user profile and properties",
    "Group.ReadWrite.All": "change membership of any non-role-assignable group",
    "Calendars.ReadWrite": "read and modify every calendar",
    "Contacts.ReadWrite": "read and modify every contact list",
    "Notes.ReadWrite.All": "read and modify every OneNote notebook",
}

# Application permissions on Exchange Online and SharePoint Online with tenant-wide reach. Graph is not the only door
# to mail and files: these APIs grant the same reach under their own names.
HIGH_IMPACT_RESOURCE_PERMISSIONS: dict[str, dict[str, str]] = {
    EXCHANGE_ONLINE_APP_ID: {
        "full_access_as_app": "read, change and send mail in every mailbox through Exchange Web Services",
        "Exchange.ManageAsApp": "run Exchange Online administration with the Entra roles it holds",
        "Mail.ReadWrite": "read and modify every mailbox",
        "Mail.Read": "read every mailbox in the tenant",
        "Mail.Send": "send mail as any user",
        "Calendars.ReadWrite.All": "read and modify every calendar",
        "Contacts.ReadWrite": "read and modify every contact list",
    },
    SHAREPOINT_ONLINE_APP_ID: {
        "Sites.FullControl.All": "full control of every SharePoint site",
        "Sites.Manage.All": "create and delete lists and libraries on every site",
        "Sites.ReadWrite.All": "read and write every SharePoint site",
        "Sites.Read.All": "read every SharePoint site",
        "User.ReadWrite.All": "modify every user profile in SharePoint",
        "TermStore.ReadWrite.All": "change the managed metadata of every site",
    },
}
_WRITE_MARKERS = ("ReadWrite", "Send", "FullControl", "Manage", "full_access")

# Agent "excessive agency": permissions that let an agent act, not just read.
AGENT_ACTION_PERMISSIONS = {
    "Mail.Send", "Mail.ReadWrite", "Files.ReadWrite.All", "Sites.ReadWrite.All", "Sites.FullControl.All",
    "Chat.ReadWrite.All", "User.ReadWrite.All", "Group.ReadWrite.All",
    "Calendars.ReadWrite", "Contacts.ReadWrite", "Notes.ReadWrite.All",
} | set(TIER0_GRAPH_PERMISSIONS)
AGENT_BROAD_READ_PERMISSIONS = {
    "Mail.Read", "Mail.ReadWrite", "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All",
    "Sites.ReadWrite.All", "Sites.FullControl.All", "Chat.Read.All", "Chat.ReadWrite.All", "ChannelMessage.Read.All",
}
# For a message in Teams, Microsoft's tables list one application permission valid across the tenant, Teamwork.Migrate.All, and no
# higher one: not Chat.ReadWrite.All. ChannelMessage.Send exists only as a delegated permission. Not judged yet: Teamwork.Migrate.All,
# the permissions given inside one chat or team, and what Chat.ReadWrite.All can do besides, such as adding an outside person to a chat.
# https://learn.microsoft.com/en-us/graph/api/chat-post-messages
APP_SEND_PERMISSIONS = frozenset({"Mail.Send"})
AGENT_EGRESS_PERMISSIONS = APP_SEND_PERMISSIONS | set(TIER0_GRAPH_PERMISSIONS)

# Built-in directory roles by templateId -> (name, severity).
PRIVILEGED_DIRECTORY_ROLES: dict[str, tuple[str, Severity]] = {
    "62e90394-69f5-4237-9190-012177145e10": ("Global Administrator", Severity.CRITICAL),
    "e8611ab8-c189-46e8-94e1-60213ab1f814": ("Privileged Role Administrator", Severity.CRITICAL),
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": ("Privileged Authentication Administrator", Severity.CRITICAL),
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": ("Application Administrator", Severity.CRITICAL),
    "158c047a-c907-4556-b7ef-446551a6b5f7": ("Cloud Application Administrator", Severity.CRITICAL),
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": ("Hybrid Identity Administrator", Severity.CRITICAL),
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": ("Conditional Access Administrator", Severity.CRITICAL),
    "c4e39bd9-1100-46d3-8c65-fb160da0071f": ("Authentication Administrator", Severity.HIGH),
    "194ae4cb-b126-40b2-bd5b-6091b380977d": ("Security Administrator", Severity.HIGH),
    "29232cdf-9323-42fd-ade2-1d097af3e4de": ("Exchange Administrator", Severity.HIGH),
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": ("SharePoint Administrator", Severity.HIGH),
    "fe930be7-5e62-47db-91af-98c3a49a38b1": ("User Administrator", Severity.HIGH),
    "3a2c62db-5318-420d-8d74-23affee5d9d5": ("Intune Administrator", Severity.HIGH),
    "fdd7a751-b60b-444a-984c-02652fe8fa1c": ("Groups Administrator", Severity.HIGH),
}

# Exchange, SharePoint and Skype hybrid setups legitimately upload a certificate to these Microsoft apps.
HYBRID_FIRST_PARTY_APPS = {
    "00000002-0000-0ff1-ce00-000000000000": "Exchange Online",
    "00000003-0000-0ff1-ce00-000000000000": "SharePoint Online",
    "00000004-0000-0ff1-ce00-000000000000": "Skype for Business Online",
}

# Delegated permissions (scopes) on Microsoft Graph. They act as the signed-in user, so each one reaches
# only what that user can reach, but for an AI client every consenting user is a path to their data.
DELEGATED_READ_SCOPES = {
    "Mail.Read", "Mail.ReadWrite", "Mail.Read.Shared", "Mail.ReadWrite.Shared", "Files.Read", "Files.ReadWrite",
    "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All", "Sites.Manage.All",
    "Sites.FullControl.All", "Chat.Read", "Chat.ReadWrite", "ChannelMessage.Read.All",
}
DELEGATED_EGRESS_SCOPES = {"Mail.Send", "Mail.Send.Shared", "Chat.ReadWrite", "ChatMessage.Send", "ChannelMessage.Send"}
# Azure Resource Manager: manage Azure as the user
ARM_APP_ID = "797f4846-ba00-4fd7-ba43-dac1f8f63013"
ARM_IMPERSONATION = "Azure Resource Manager user_impersonation"
DELEGATED_ACTION_SCOPES = DELEGATED_EGRESS_SCOPES | {
    "Mail.ReadWrite", "Files.ReadWrite", "Files.ReadWrite.All", "Sites.ReadWrite.All", "Sites.Manage.All",
    "Sites.FullControl.All", "Calendars.ReadWrite", "Contacts.ReadWrite", "Notes.ReadWrite.All", "User.ReadWrite.All",
    "Group.ReadWrite.All", "Directory.AccessAsUser.All", ARM_IMPERSONATION,
} | set(TIER0_GRAPH_PERMISSIONS)
_SCOPE_NAMES = {n.lower(): n for n in DELEGATED_READ_SCOPES | DELEGATED_ACTION_SCOPES}

# What a delegated permission consented for every user opens to the vendor of an app (NHI-PERM-005), by API: the pattern of
# the whole name, whether it hands over content or the user's power over the tenant, the severity, and the words for it.
# Names from Microsoft Graph's permissions reference; the first pattern that matches wins. Permissions limited to what a
# user picks, to the app's own folder or to basic properties are left out by the patterns, and listed as not judged.
_SEND_MAIL, _MAIL_RULES, _WRITE_TEAMS = "send mail in their name", "change their mailbox rules, forwarding included", "write in Teams in their name"
_MAIL_SCOPES = (
    (r"(Mail|Mail-Advanced)\.(Read|ReadWrite)(\.Shared)?|MailboxItem\.(Read|ReadWrite|Export|ImportExport)"
     r"|(IMAP|POP|EWS|EAS)\.AccessAsUser\.All|full_access_as_user", "user_data", Severity.HIGH, "read their mail"),
    (r"Mail\.Send(\.Shared)?|SMTP\.Send", "user_data", Severity.HIGH, _SEND_MAIL),
    (r"MailboxSettings\.ReadWrite", "user_data", Severity.HIGH, _MAIL_RULES),
    (r"Calendars\.(Read|ReadWrite)(\.Shared|\.All)?", "user_data", Severity.MEDIUM, "read their calendars"),
    (r"Contacts\.(Read|ReadWrite)(\.Shared|\.All)?", "user_data", Severity.MEDIUM, "read their contacts"),
)
_CONSENT_REACH: dict[str, tuple[tuple[str, str, Severity, str], ...]] = {
    MS_GRAPH_APP_ID: (
        *_MAIL_SCOPES,
        (r"Files\.(Read|ReadWrite)(\.All)?|Sites\.(Read|ReadWrite|Manage|FullControl)\.All", "user_data", Severity.HIGH,
         "open the files and sites they can open"),
        (r"(Chat|ChatMessage|ChannelMessage)\.(Read|ReadWrite)(\.All)?", "user_data", Severity.HIGH, "read their Teams messages"),
        (r"(ChatMessage|ChannelMessage)\.(Send|Edit)", "user_data", Severity.HIGH, _WRITE_TEAMS),
        (r"(OnlineMeetingTranscript|OnlineMeetingRecording|OnlineMeetingAiInsight|CallTranscripts|CallRecordings|CallAiInsights)"
         r"\.Read\.All", "user_data", Severity.HIGH, "read what was said in their meetings"),
        (r"OnlineMeetingArtifact\.Read\.All", "user_data", Severity.MEDIUM, "read who attended their meetings"),
        (r"Group-Conversation\.(Read|ReadWrite)\.All", "user_data", Severity.HIGH, "read the conversations of their groups"),
        (r"AiEnterpriseInteraction\.Read", "user_data", Severity.HIGH, "read what they asked Copilot"),
        (r"Notes\.(Read|ReadWrite)(\.All)?", "user_data", Severity.HIGH, "read their notebooks"),
        ("|".join(re.escape(n) for n in sorted({
            *TIER0_GRAPH_PERMISSIONS, "Directory.AccessAsUser.All", "Directory.ReadWrite.All", "User.ReadWrite.All",
            "Group.ReadWrite.All", "GroupMember.ReadWrite.All", "DelegatedPermissionGrant.ReadWrite.All", "Application.ReadUpdate.All",
            "AgentIdentityBlueprint.AddRemoveCreds.All", "User-PasswordProfile.ReadWrite.All", "User.ReadUpdate.All",
            "User.ManageIdentities.All", "User.EnableDisableAccount.All", "Domain-InternalFederation.ReadWrite.All",
            "Organization.ReadWrite.All", "PublicKeyInfrastructure.ReadWrite.All", "Synchronization.ReadWrite.All",
            "EntitlementManagement.ReadWrite.All", "LifecycleWorkflows.ReadWrite.All", "RoleManagement-Authorization.ReadWrite.All"}))
         + r"|Policy\.ReadWrite\.[A-Za-z]+|DeviceManagement[A-Za-z]+\.(ReadWrite|PrivilegedOperations)\.All"
         r"|(RoleManagement|RoleManagementPolicy|RoleAssignmentSchedule|RoleEligibilitySchedule|PrivilegedAccess"
         r"|PrivilegedAssignmentSchedule|PrivilegedEligibilitySchedule)\.ReadWrite\.[A-Za-z]+|UserAuthMethod-[A-Za-z]+\.ReadWrite\.All",
         "user_power", Severity.HIGH, "change the tenant with the rights of whoever signs in, an administrator included"),
        (r"DeviceLocalCredential\.Read\.All|BitlockerKey\.Read\.All", "user_power", Severity.HIGH,
         "read the local administrator passwords or the disk recovery keys the user can read"),
        (r"eDiscovery\.(Read|ReadWrite)\.All", "user_power", Severity.HIGH, "read the eDiscovery cases of an administrator who signs in"),
    ),
    EXCHANGE_ONLINE_APP_ID: (
        *_MAIL_SCOPES,
        (r"Exchange\.(Manage|ManageV2|AdminAPI\.Manage)", "user_power", Severity.HIGH, "administer Exchange Online as an administrator who signs in"),
    ),
    SHAREPOINT_ONLINE_APP_ID: (
        (r"AllSites\.FullControl", "user_power", Severity.HIGH,
         "control the files and sites they can open, and administer SharePoint as an administrator who signs in"),
        (r"AllSites\.(Read|Write|Manage)|MyFiles\.(Read|Write)|Sites\.Search\.All", "user_data", Severity.HIGH,
         "open the files and sites they can open"),
    ),
    ARM_APP_ID: (
        (r"user_impersonation", "user_power", Severity.HIGH, "manage Azure with the roles of whoever signs in"),
    ),
}
_CONSENT_APIS = {MS_GRAPH_APP_ID: "Microsoft Graph", ARM_APP_ID: "Azure Resource Manager", **RESOURCE_APIS}
# The same permissions for an AI client, by the names of _consent_scopes(): those that open mail, files, chats or the user's power
_REACHES_FAR, _ADMIN_POWER = (re.compile("|".join(
    ("" if app_id == MS_GRAPH_APP_ID else re.escape(_CONSENT_APIS[app_id] + " ")) + f"(?:{pattern})"
    for app_id, reach in _CONSENT_REACH.items() for pattern, impact, sev, _ in reach if sev is Severity.HIGH and impact in impacts),
    re.IGNORECASE) for impacts in (("user_data", "user_power"), ("user_power",)))
# NHI-AGENT-006, by the same names: those of the table that let an app read content, and those that let it send content out. Exchange
# Web Services and ActiveSync give the whole mailbox, sending included; IMAP and POP cannot send. MailboxSettings.ReadWrite cannot send
# either, but a rule it creates forwards the mail that arrives: it is a way out for mail only. Group.Read.All reads "calendar,
# conversations, files, and other group content", and Group.ReadWrite.All forwards a conversation to any address
# (https://learn.microsoft.com/graph/api/post-forward). Sharing a file or inviting someone to an event is not counted as sending.
_READS_CONTENT = re.compile("|".join(
    ("" if app_id == MS_GRAPH_APP_ID else re.escape(_CONSENT_APIS[app_id] + " ")) + f"(?:{pattern})"
    for app_id, reach in _CONSENT_REACH.items() for pattern, impact, sev, why in reach
    if sev is Severity.HIGH and impact == "user_data" and why not in (_SEND_MAIL, _MAIL_RULES, _WRITE_TEAMS))
    + "|" + re.escape(_CONSENT_APIS[SHAREPOINT_ONLINE_APP_ID]) + r" AllSites\.FullControl|Group\.(Read|ReadWrite)\.All", re.IGNORECASE)
_EXCHANGE = f"({re.escape(_CONSENT_APIS[EXCHANGE_ONLINE_APP_ID])} )?"
_READS_MAIL = re.compile(f"{_EXCHANGE}(?:{_MAIL_SCOPES[0][0]})", re.IGNORECASE)
_MAIL_RULE = re.compile(rf"{_EXCHANGE}MailboxSettings\.ReadWrite", re.IGNORECASE)
_SENDS_CONTENT = re.compile(
    rf"{_EXCHANGE}(Mail\.Send(\.Shared)?|SMTP\.Send|(EWS|EAS)\.AccessAsUser\.All|full_access_as_user)"
    r"|Chat\.ReadWrite|(ChatMessage|ChannelMessage)\.Send|(Group-Conversation|Group)\.ReadWrite\.All", re.IGNORECASE)
_SCOPE_WRITES = re.compile(r"write|send|edit|update|creds|enable|manage|fullcontrol|accessasuser|full_access|import|user_impersonation|privileged", re.IGNORECASE)
_ONLY_SIGN_IN = {s.lower() for s in SIGN_IN_SCOPES}  # not worth a line
_FEW_USERS = 100  # an app only so many users can sign in to, assigned one by one, is one level lower
# Mail clients that run on the user's device, from the list Microsoft keeps for its consent policies: their tokens are usually there,
# not at the vendor. Two more on that list are judged as any other app: Spark, because where it keeps the tokens was not verified, and
# eM Client, because attackers can keep a copy of a whole compromised mailbox with it
# (https://www.triskelelabs.com/resources/business-email-compromise-bec)
_DEVICE_MAIL_CLIENTS = {
    "f8d98a96-0999-43f5-8af3-69971c7bb423", "8acd33ea-7197-4a96-bc33-d7cc7101262f",
    "2cee05de-2b8f-45a2-8289-2a06ca32c4c8", "9e5f94bc-e8a4-4e73-b8be-63364c29d753"}  # Apple Mail, Samsung, Android, Thunderbird

AZURE_ACCESS_CONTROL_ROLES = {"Owner", "User Access Administrator", "Role Based Access Control Administrator"}
MULTI_TENANT_AUDIENCES = {"AzureADMultipleOrgs", "AzureADandPersonalMicrosoftAccount"}


@dataclass
class RuleConfig:
    dormant_days: int = 90
    max_secret_lifetime_days: int = 365
    expiring_soon_days: int = 30
    # attack chains: most identities a chain may pass through after its door (NHI-CHAIN-001, NHI-CHAIN-002)
    chain_max_hops: int = 3


# --------------------------------------------------------------------------- #
# Context
# --------------------------------------------------------------------------- #


@dataclass
class RuleContext:
    tenant_id: str
    now: datetime
    snap: TenantSnapshot
    inv: Inventory
    cfg: RuleConfig
    graph_perms: dict[str, list[dict[str, str]]] = field(default_factory=dict)  # spId -> [{permission, assignment_id}]
    app_role_ids: dict[str, str] = field(default_factory=dict)  # assignment_id -> appRoleId, which names no permission by itself
    # spId -> application permissions on Exchange Online and SharePoint Online: [{api_app_id, permission, assignment_id}]
    resource_perms: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    dir_roles: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # spId -> [{role, severity, ...}]
    azure_roles: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # spId -> [{role, scope, level, id}]
    privileged_sp_ids: set[str] = field(default_factory=set)
    # client spId -> {"all_users": [grants], "users": {principalId: [grants]}}
    consents: dict[str, dict[str, Any]] = field(default_factory=dict)
    # consenting user id -> privileged Entra roles they hold tenant-wide: [{"role", "severity"}]
    admin_users: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    msgraph_sp_id: Optional[str] = None
    cache: dict[str, Any] = field(default_factory=dict)  # work shared by several rules, such as the attack chains

    def finding(self, entity: NHIEntity, rule_id: str, **fields: Any) -> SecurityFinding:
        if "remediation_cli" in fields:
            fields["remediation_cli"] = safe_remediation(fields["remediation_cli"])
        return SecurityFinding.create(tenant_id=self.tenant_id, entity=entity, rule_id=rule_id, **fields)

    def perms(self, entity: NHIEntity) -> set[str]:
        return {p["permission"] for p in self.graph_perms.get(entity.entity_id, [])}


def _scope_level(scope: str) -> str:
    s = scope.lower().rstrip("/")
    if s == "":
        return "root"
    if "/providers/microsoft.management/managementgroups/" in s:
        return "management_group"
    parts = s.split("/")
    if len(parts) == 3:
        return "subscription"
    if len(parts) == 5 and parts[3] == "resourcegroups":
        return "resource_group"
    return "resource"


def build_context(snap: TenantSnapshot, inv: Inventory, cfg: RuleConfig, now: datetime) -> RuleContext:
    ctx = RuleContext(tenant_id=snap.tenant_id, now=now, snap=snap, inv=inv, cfg=cfg)

    perms: dict[str, list[dict[str, str]]] = defaultdict(list)
    for a in snap.graph_app_role_assignments or []:
        name = snap.graph_app_roles.get(a["appRoleId"])
        if name:
            perms[a["principalId"]].append({"permission": name, "assignment_id": a["id"]})
            ctx.app_role_ids[a["id"]] = a["appRoleId"]
    ctx.graph_perms = dict(perms)

    rperms: dict[str, list[dict[str, str]]] = defaultdict(list)
    for api, assignments in (snap.resource_app_role_assignments or {}).items():
        names = snap.resource_app_roles.get(api, {})
        for a in assignments or []:
            # an app role the API no longer lists is still a grant: keep its id
            rperms[a["principalId"]].append({
                "api_app_id": api, "permission": names.get(a["appRoleId"]) or a["appRoleId"], "assignment_id": a["id"],
            })
            ctx.app_role_ids[a["id"]] = a["appRoleId"]
    ctx.resource_perms = dict(rperms)

    roles: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in snap.directory_role_assignments or []:
        rdef = snap.directory_role_definitions.get(a["roleDefinitionId"], {})
        template = rdef.get("templateId") or a["roleDefinitionId"]
        if template in PRIVILEGED_DIRECTORY_ROLES:
            name, sev = PRIVILEGED_DIRECTORY_ROLES[template]
            scope = a.get("directoryScopeId") or "/"
            # limited to an administrative unit or a single application: not a tenant-wide role
            scoped = scope != "/"
            roles[a["principalId"]].append({
                "role": f"{name} (scoped)" if scoped else name,
                "severity": Severity.MEDIUM if scoped else sev,
                "assignment_id": a["id"],
                "directory_scope": scope,
            })
    ctx.dir_roles = dict(roles)

    az: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ra in snap.azure_role_assignments or []:
        az[ra["principalId"]].append({**ra, "level": _scope_level(ra["scope"])})
    ctx.azure_roles = dict(az)

    for uid, assignments in (snap.consenting_user_roles or {}).items():
        for a in assignments:
            rdef = snap.directory_role_definitions.get(a["roleDefinitionId"], {})
            template = rdef.get("templateId") or a["roleDefinitionId"]
            if template in PRIVILEGED_DIRECTORY_ROLES and (a.get("directoryScopeId") or "/") == "/":
                name, sev = PRIVILEGED_DIRECTORY_ROLES[template]
                ctx.admin_users.setdefault(uid, []).append({"role": name, "severity": sev})

    for sp in snap.service_principals:
        if sp.get("appId") == MS_GRAPH_APP_ID:
            ctx.msgraph_sp_id = sp["id"]
    for g in snap.delegated_permission_grants or []:
        c = ctx.consents.setdefault(g["clientId"], {"all_users": [], "users": defaultdict(list)})
        if g.get("consentType") == "AllPrincipals":
            c["all_users"].append(g)
        elif g.get("principalId"):
            c["users"][g["principalId"]].append(g)

    for sp_id, plist in ctx.graph_perms.items():
        if any(p["permission"] in TIER0_GRAPH_PERMISSIONS for p in plist):
            ctx.privileged_sp_ids.add(sp_id)
    for sp_id, rlist in ctx.dir_roles.items():
        if any(r["severity"] is Severity.CRITICAL for r in rlist):
            ctx.privileged_sp_ids.add(sp_id)
    for sp_id, alist in ctx.azure_roles.items():
        if any(a["roleName"] in AZURE_ACCESS_CONTROL_ROLES and a["level"] != "resource" for a in alist):
            ctx.privileged_sp_ids.add(sp_id)
    return ctx


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #

RuleFn = Callable[[RuleContext], list[SecurityFinding]]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: FindingCategory
    requires: Optional[str]  # "signin" | "azure" | "graph_permissions" | "directory_roles" | "delegated_grants" | "federation" | None
    title: str  # what the rule checks, for reports
    action: str  # the remediation in one line, for reports
    fn: RuleFn
    # OWASP entries every finding of this rule is an instance of (owasp.py); empty when none fits, never a loose match
    owasp: tuple[str, ...] = ()


RULES: list[Rule] = []


def rule(
    rule_id: str, category: FindingCategory, requires: Optional[str] = None, *, title: str, action: str,
    owasp: tuple[str, ...],
) -> Callable[[RuleFn], RuleFn]:
    # every rule states its OWASP mapping, even when it is empty, so a new rule cannot forget it; an unknown entry
    # fails here, at import, before the rule is registered
    codes = tuple(owasp_order(list(owasp)))

    def deco(fn: RuleFn) -> RuleFn:
        RULES.append(Rule(rule_id, category, requires, title, action, fn, codes))
        return fn
    return deco


def run_rules(ctx: RuleContext) -> tuple[list[SecurityFinding], list[str]]:
    available = {
        "signin": ctx.snap.signin_activity is not None,
        "azure": ctx.snap.azure_role_assignments is not None,
        "graph_permissions": ctx.snap.graph_app_role_assignments is not None,
        "directory_roles": ctx.snap.directory_role_assignments is not None,
        "delegated_grants": ctx.snap.delegated_permission_grants is not None,
        "federation": ctx.snap.app_federated_credentials is not None or ctx.snap.mi_federated_credentials is not None,
        "ai_accounts": ctx.snap.ai_accounts is not None,
    }
    findings: list[SecurityFinding] = []
    evaluated: list[str] = []
    for r in RULES:
        if r.requires and not available[r.requires]:
            continue
        evaluated.append(r.rule_id)
        for f in r.fn(ctx):
            assert f.rule_id == r.rule_id and f.category is r.category, f"rule {r.rule_id} emitted inconsistent finding"
            f.owasp = list(r.owasp)  # validated on assignment
            findings.append(f)
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.entity_name))
    return findings, evaluated


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _active(creds: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    return [c for c in creds if c["end"] is None or c["end"] > now]


def _iso(d: Optional[datetime]) -> Optional[str]:
    return iso_utc(d) if d else None


def _app_entities(ctx: RuleContext) -> list[tuple[NHIEntity, dict[str, Any]]]:
    return [
        (e, ctx.inv.app_by_app_id[e.app_id])
        for e in ctx.inv.entities
        if e.entity_type is EntityType.APP_REGISTRATION
    ]


def _sp_entities(ctx: RuleContext) -> list[NHIEntity]:
    return [e for e in ctx.inv.entities if e.entity_type not in (EntityType.APP_REGISTRATION, EntityType.API_KEY)]


def _is_managed_identity(entity: NHIEntity) -> bool:
    return entity.raw_metadata.get("servicePrincipalType") == "ManagedIdentity"


def _app_cred_delete(app_id: Optional[str], cred: dict[str, Any]) -> str:
    return (f"az ad app credential delete --id {app_id} --key-id {cred['key_id']}"
            + (" --cert" if cred["kind"] == "certificate" else ""))


def _sp_cred_delete(sp_id: str, cred: dict[str, Any]) -> str:
    return (f"az ad sp credential delete --id {sp_id} --key-id {cred['key_id']}"
            + (" --cert" if cred["kind"] == "certificate" else ""))


def _hold(command: str) -> str:
    """Comment a command out: pasting a whole block must never remove a credential still in use.

    Every line is commented, so a value carrying a line break cannot start a live command.
    """
    return "\n".join(f"# {line}" for line in command.splitlines() or [""])


_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _name(value: Optional[str], placeholder: str) -> str:
    """A tenant-chosen name goes into a command only if it is a plain Azure name; otherwise a placeholder."""
    return value if isinstance(value, str) and _SAFE_NAME.fullmatch(value) else placeholder


_FEDERATED_EXAMPLE = json.dumps({
    "name": "github-main",
    "issuer": "https://token.actions.githubusercontent.com",
    "subject": "repo:<ORG>/<REPO>:ref:refs/heads/main",
    "audiences": ["api://AzureADTokenExchange"],
}, separators=(",", ":"))


def _federation_steps(app_id: Optional[str], then_delete: list[str]) -> list[str]:
    steps = [
        "# 1. Add a federated credential for the workload. Adapt issuer and subject, here for GitHub Actions:",
        _hold(f"az ad app federated-credential create --id {app_id} --parameters '{_FEDERATED_EXAMPLE}'"),
        "# 2. Switch the workload to it and confirm it signs in.",
    ]
    if then_delete:
        steps += ["# 3. Only then delete the old secrets:", *map(_hold, then_delete)]
    return steps


def _blast_radius(ctx: RuleContext, sp_id: Optional[str]) -> str:
    if not sp_id:
        return "It has no service principal in this tenant, so its direct blast radius here is limited."
    parts = []
    tier0 = sorted(ctx.perms(ctx.inv.by_id[sp_id]) & set(TIER0_GRAPH_PERMISSIONS)) if sp_id in ctx.inv.by_id else []
    if tier0:
        parts.append(f"Graph {', '.join(tier0)}")
    roles = [r["role"] for r in ctx.dir_roles.get(sp_id, [])]
    if roles:
        parts.append(f"directory role(s) {', '.join(sorted(set(roles)))}")
    az = [f"{a['roleName']} on {a['level'].replace('_', ' ')}" for a in ctx.azure_roles.get(sp_id, [])
          if a["roleName"] in AZURE_ACCESS_CONTROL_ROLES | {"Contributor"}]
    if az:
        parts.append(f"Azure {', '.join(sorted(set(az)))}")
    if not parts:
        return "Whoever holds it inherits every permission granted to the identity."
    return f"Whoever holds it inherits {'; '.join(parts)} — a direct privilege-escalation path."


# --------------------------------------------------------------------------- #
# secret_hygiene
# --------------------------------------------------------------------------- #


@rule(
    "NHI-SEC-001", FindingCategory.SECRET_HYGIENE,
    title="Expired credentials still attached",
    action="Delete expired secrets and certificates",
    owasp=("NHI1:2025",),
)
def expired_credentials(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity, app in _app_entities(ctx):
        expired = [c for c in _credentials(app) if c["end"] and c["end"] <= ctx.now]
        if not expired:
            continue
        evidence = [
            {"kind": c["kind"], "key_id": c["key_id"], "display_name": c["display_name"],
             "expired_on": _iso(c["end"]), "days_expired": (ctx.now - c["end"]).days}
            for c in expired
        ]
        cmds = [_app_cred_delete(entity.app_id, c) for c in expired]
        out.append(ctx.finding(
            entity, "NHI-SEC-001",
            category=FindingCategory.SECRET_HYGIENE,
            severity=Severity.LOW,
            title=f"{len(expired)} expired credential(s) still attached",
            description=(
                f"App registration '{entity.display_name}' still carries {len(expired)} expired "
                f"secret/certificate(s), the oldest expired {max(e['days_expired'] for e in evidence)} days ago. "
                "They no longer authenticate but signal an unmanaged rotation process."
            ),
            attack_path_context=(
                "Expired credentials cannot mint tokens, but stale credential slots hide which secrets are "
                "actually in use, making a newly planted attacker secret harder to spot during review."
            ),
            remediation_cli="\n".join(cmds),
            evidence={"credentials": evidence, "max_days_expired": max(e["days_expired"] for e in evidence)},
        ))
    return out


@rule(
    "NHI-SEC-002", FindingCategory.SECRET_HYGIENE,
    title="Long-lived client secrets",
    action="Replace with workload identity federation, or rotate to secrets of 180 days or less",
    owasp=("NHI7:2025",),
)
def long_lived_secrets(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    limit = ctx.cfg.max_secret_lifetime_days
    for entity, app in _app_entities(ctx):
        long_lived = []
        for c in _active(_credentials(app), ctx.now):
            if c["kind"] != "client_secret" or not c["start"] or not c["end"]:
                continue
            lifetime = (c["end"] - c["start"]).days
            if lifetime > limit:
                long_lived.append({**c, "lifetime_days": lifetime})
        if not long_lived:
            continue
        worst = max(c["lifetime_days"] for c in long_lived)
        sp_id = entity.raw_metadata.get("service_principal_id")
        out.append(ctx.finding(
            entity, "NHI-SEC-002",
            category=FindingCategory.SECRET_HYGIENE,
            # +1 tolerates the leap day in the portal's "24 months" option
            severity=Severity.HIGH if worst > 2 * limit + 1 or sp_id in ctx.privileged_sp_ids else Severity.MEDIUM,
            title=f"Client secret valid for {worst} days",
            description=(
                f"'{entity.display_name}' has {len(long_lived)} active client secret(s) with a lifetime above "
                f"{limit} days (longest: {worst} days). Long-lived static secrets end up in config files, "
                "CI variables and chat history."
            ),
            attack_path_context=(
                "A leaked long-lived secret stays valid for months without anyone noticing. "
                + _blast_radius(ctx, sp_id)
            ),
            remediation_cli="\n".join(
                _federation_steps(entity.app_id, [_app_cred_delete(entity.app_id, c) for c in long_lived])
            ),
            evidence={
                "max_lifetime_days": worst,
                "policy_max_days": limit,
                "credentials": [
                    {"key_id": c["key_id"], "display_name": c["display_name"], "lifetime_days": c["lifetime_days"],
                     "expires_on": _iso(c["end"])}
                    for c in long_lived
                ],
            },
        ))
    return out


@rule(
    "NHI-SEC-003", FindingCategory.SECRET_HYGIENE,
    title="Multiple active client secrets",
    action="Keep the one secret in use and delete the others",
    owasp=("NHI2:2025",),
)
def multiple_active_secrets(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity, app in _app_entities(ctx):
        secrets = [c for c in _active(_credentials(app), ctx.now) if c["kind"] == "client_secret"]
        if len(secrets) < 2:
            continue
        out.append(ctx.finding(
            entity, "NHI-SEC-003",
            category=FindingCategory.SECRET_HYGIENE,
            severity=Severity.MEDIUM,
            title=f"{len(secrets)} active client secrets",
            description=(
                f"'{entity.display_name}' has {len(secrets)} simultaneously valid client secrets. Only one should "
                "exist outside a short rotation window; extra secrets are usually forgotten copies."
            ),
            attack_path_context=(
                "Every additional valid secret is another place the identity can leak from, and an attacker-added "
                "secret blends in among legitimate ones. " + _blast_radius(ctx, entity.raw_metadata.get("service_principal_id"))
            ),
            remediation_cli="\n".join([
                f"az ad app credential list --id {entity.app_id} -o table",
                "# Find the secret in use in the workload configuration and the sign-in logs, then delete only the others:",
                *[_hold(_app_cred_delete(entity.app_id, c)) for c in secrets],
            ]),
            evidence={"active_secret_count": len(secrets), "key_ids": [c["key_id"] for c in secrets]},
        ))
    return out


@rule(
    "NHI-SEC-004", FindingCategory.SECRET_HYGIENE,
    title="Credentials on the service principal object",
    action="Remove the credentials and investigate who added them",
    owasp=("NHI3:2025",),
)
def credentials_on_service_principal(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _sp_entities(ctx):
        sp = ctx.inv.sp_by_id[entity.entity_id]
        # SAML enterprise apps legitimately keep their token-signing certificate on the SP,
        # and managed identities always hold a platform-managed one
        if sp.get("preferredSingleSignOnMode") == "saml" or _is_managed_identity(entity):
            continue
        creds = _active(_credentials(sp), ctx.now)
        if not creds:
            continue
        first_party = entity.raw_metadata.get("is_microsoft_first_party")
        evidence = {
            "microsoft_first_party": bool(first_party),
            "credentials": [
                {"kind": c["kind"], "key_id": c["key_id"], "display_name": c["display_name"],
                 "created": _iso(c["start"]), "expires_on": _iso(c["end"])}
                for c in creds
            ],
        }
        deletes = [_hold(_sp_cred_delete(entity.entity_id, c)) for c in creds]
        hybrid_app = HYBRID_FIRST_PARTY_APPS.get(entity.app_id or "") if first_party else None
        if hybrid_app and all(c["kind"] == "certificate" for c in creds):
            out.append(ctx.finding(
                entity, "NHI-SEC-004",
                category=FindingCategory.SECRET_HYGIENE,
                severity=Severity.MEDIUM,
                title=f"Certificate on {hybrid_app}: confirm it belongs to the hybrid setup",
                description=(
                    f"Service principal '{entity.display_name}' has {len(creds)} certificate(s). Hybrid "
                    f"{hybrid_app} deployments upload one here, so this is usually expected, but the same "
                    "technique has been used for persistence."
                ),
                attack_path_context=(
                    "A certificate that the hybrid administrators do not recognise would let its holder act as "
                    "this Microsoft service. " + _blast_radius(ctx, entity.entity_id)
                ),
                remediation_cli="\n".join([
                    f"az ad sp credential list --id {entity.entity_id} --cert -o table",
                    "# Hybrid features depend on this certificate. Delete it only if its administrators do not "
                    "recognise it:",
                    *deletes,
                ]),
                evidence=evidence,
            ))
            continue
        out.append(ctx.finding(
            entity, "NHI-SEC-004",
            category=FindingCategory.SECRET_HYGIENE,
            severity=Severity.CRITICAL if first_party or entity.entity_id in ctx.privileged_sp_ids else Severity.HIGH,
            title=("Credentials added to a Microsoft first-party service principal" if first_party
                   else "Credentials set directly on the service principal"),
            description=(
                f"Service principal '{entity.display_name}' has {len(creds)} credential(s) set on the service "
                "principal object itself. These do not appear under 'Certificates & secrets' in the portal and are "
                "a well-known persistence technique (Solorigate / Midnight Blizzard)."
            ),
            attack_path_context=(
                "An attacker with Application.ReadWrite.All or Application Administrator can silently add a secret "
                "here and authenticate as this identity indefinitely. " + _blast_radius(ctx, entity.entity_id)
            ),
            remediation_cli="\n".join([
                "# Check who added them in the Entra audit log, activity Add service principal credentials, then delete "
                "what nobody recognises:",
                *deletes,
            ]),
            evidence=evidence,
        ))
    return out


@rule(
    "NHI-SEC-005", FindingCategory.SECRET_HYGIENE,
    title="All credentials expire soon",
    action="Plan the rotation now, preferably to federated credentials",
    owasp=(),
)
def secrets_expiring_soon(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    horizon = ctx.now + timedelta(days=ctx.cfg.expiring_soon_days)
    for entity, app in _app_entities(ctx):
        active = _active(_credentials(app), ctx.now)
        soon = [c for c in active if c["end"] and c["end"] <= horizon]
        # only a problem if nothing valid will remain after they expire
        if not soon or any(c["end"] is None or c["end"] > horizon for c in active):
            continue
        days_left = min((c["end"] - ctx.now).days for c in soon)
        end_date = (ctx.now + timedelta(days=180)).date().isoformat()
        rotation = [
            "# or, if a new secret is unavoidable, store it in Key Vault so it never reaches the terminal:",
            _hold(f"az keyvault secret set --vault-name \"<VAULT_NAME>\" --name rotated-{entity.app_id} -o none "
                  "--value \"<NEW_SECRET>\""),
            # Not joined here, because zsh runs a command substitution even in a line that starts with "#". Prose, not a
            # held command: enabled by itself it would print the secret.
            "# In place of NEW_SECRET write a command substitution, a dollar sign and round brackets, around: "
            f"az ad app credential reset --id {entity.app_id} --append --display-name rotated "
            f"--end-date {end_date} --query password -o tsv",
        ] if any(c["kind"] == "client_secret" for c in soon) else [
            "# or upload the renewed certificate, keeping the current one until the workload has switched:",
            f"az ad app credential reset --id {entity.app_id} --append --cert \"@<NEW_CERTIFICATE_FILE>\"",
        ]
        out.append(ctx.finding(
            entity, "NHI-SEC-005",
            category=FindingCategory.SECRET_HYGIENE,
            severity=Severity.LOW,
            title=f"All credentials expire within {days_left} days",
            description=(
                f"Every valid credential of '{entity.display_name}' expires within {ctx.cfg.expiring_soon_days} "
                "days and no replacement exists yet. Unplanned expiry causes outages and rushed, insecure rotations."
            ),
            attack_path_context=(
                "Emergency rotations are when secrets get pasted into tickets and chats, or issued with "
                "multi-year lifetimes 'to avoid this next time'."
            ),
            remediation_cli="\n".join(_federation_steps(entity.app_id, []) + rotation),
            evidence={"days_until_expiry": days_left,
                      "credentials": [{"key_id": c["key_id"], "expires_on": _iso(c["end"])} for c in soon]},
        ))
    return out


# --------------------------------------------------------------------------- #
# dormant_nhi
# --------------------------------------------------------------------------- #


# --------------------------------------------------------------------------- #
# secret_hygiene: workload identity federation
# --------------------------------------------------------------------------- #

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
# GitHub's issuers: github.com, or an enterprise with data residency (token.actions.<name>.ghe.com), alone or with the
# enterprise's name as the path. Anything else that merely starts the same way ("...githubusercontent.com.example.net")
# is another host, with other keys. Whatever starts like GitHub's is one or the other, never left out: capitals, a port
# or a final slash count as GitHub although Entra may not match them with its token, because it is better to show a trust
# that may be dead than to hide a live one.
_GITHUB_HOST = r"token\.actions\.(?:githubusercontent\.com|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.ghe\.com)"
_GITHUB_ISSUER_EXACT = re.compile(rf"https://{_GITHUB_HOST}(?:/[a-z0-9_-]+)?", re.ASCII)
_STARTS_LIKE_GITHUB = re.compile(rf"https://{_GITHUB_HOST}", re.IGNORECASE | re.ASCII)
_GITHUB_SUBJECT = re.compile(r"^repo:(?P<repo>[^:]+)(?::(?P<rest>.*))?$")
_MAIN_BRANCHES = {"main", "master"}
_ESCALATE = {Severity.HIGH: Severity.CRITICAL, Severity.MEDIUM: Severity.HIGH}


def _starts_like_github(issuer: Any) -> bool:
    return isinstance(issuer, str) and _STARTS_LIKE_GITHUB.match(issuer.strip()) is not None


def is_github_issuer(issuer: Any) -> bool:
    return _starts_like_github(issuer) and not _foreign_hosts(issuer)


def github_issuer_as_written(issuer: str) -> bool:
    """A GitHub issuer spelled as GitHub writes it in its tokens: Microsoft says the two must match."""
    return _GITHUB_ISSUER_EXACT.fullmatch(issuer) is not None


def _foreign_hosts(issuer: str) -> list[str]:
    """The hosts an issuer names that are not GitHub's: after any "user@", without port and final dot. Some parsers end
    the host at a backslash and others do not, so it is read both ways: one that leads elsewhere is enough."""
    rest = issuer.strip().lower().removeprefix("https://")
    hosts = []
    for end in (r"[/?#\\]", r"[/?#]"):
        authority = re.split(end, rest, maxsplit=1)[0]
        host = re.sub(r":\d*$", "", authority.rsplit("@", 1)[-1]).rstrip(".")
        if host and host not in hosts and re.fullmatch(_GITHUB_HOST, host, re.ASCII) is None:
            hosts.append(host)
    return hosts


def imitates_github(issuer: Any) -> bool:
    """An issuer that starts exactly like GitHub's and names another host: the tokens it vouches for are not GitHub's.
    Other look-alikes (a missing letter, http) are not recognised."""
    return _starts_like_github(issuer) and bool(_foreign_hosts(issuer))


def imitation_text(issuer: str) -> str:
    # the end of a host name says whose it is
    hosts = [f"'{h if len(h) <= 80 else '...' + h[-80:]}'" for h in _foreign_hosts(issuer)]
    return f"the issuer only starts like GitHub's, it is at {' or '.join(hosts)}: whoever controls that address can issue the token"


def github_subject_risk(subject: Optional[str]) -> Optional[tuple[Severity, str]]:
    """How broadly a GitHub Actions federated credential admits workflows; None when it is bound to main/master."""
    if not subject:
        return Severity.HIGH, ("flexible credential: Graph v1.0 and the stable Azure Resource Manager API do not "
                               "return its matching expression, so the repositories and branches it admits are unknown")
    m = _GITHUB_SUBJECT.match(subject)
    if not m:
        return Severity.MEDIUM, "custom subject format: check which workflows it admits"
    rest = m.group("rest")
    if rest is None or rest == "":
        return Severity.HIGH, "any workflow of the repository gets the token"
    if rest == "pull_request":
        return Severity.HIGH, "any pull request of the repository gets the token, from any branch a contributor pushes"
    if rest.startswith("environment:"):
        return Severity.MEDIUM, (f"environment '{rest.split(':', 1)[1]}': as safe as its deployment protection rules, "
                                 "which live in GitHub and are not read")
    if rest.startswith("ref:refs/heads/"):
        branch = rest.removeprefix("ref:refs/heads/")
        if branch in _MAIN_BRANCHES:
            return None
        return Severity.MEDIUM, f"branch '{branch}': anyone who can push to it gets the token unless it is protected"
    if rest.startswith("ref:refs/tags/"):
        return Severity.MEDIUM, "tags: anyone with write access can push one unless tag rulesets protect them"
    return Severity.MEDIUM, "uncommon subject: check which workflows it admits"


def github_trust_risk(f: dict[str, Any]) -> Optional[tuple[Severity, str]]:
    """The same of a whole credential: one whose subject was lost is not said to be flexible."""
    if subject_lost(f):
        return Severity.HIGH, "the subject of the credential could not be read, so the repositories and branches it admits are unknown"
    return github_subject_risk(f.get("subject"))


def trust_subject(f: dict[str, Any]) -> str:
    return f.get("subject") or ("(not read)" if subject_lost(f) else "(flexible)")


def _federation_targets(ctx: RuleContext) -> list[tuple[NHIEntity, list[dict[str, Any]], Optional[str], Optional[str]]]:
    """(entity holding the credentials, credentials, service principal id that acts, app id for app registrations)."""
    out = []
    if ctx.snap.app_federated_credentials is not None:
        for entity, app in _app_entities(ctx):
            sp = ctx.inv.sp_entity_by_app_id.get(app["appId"])
            out.append((entity, ctx.snap.app_federated_credentials.get(app["id"], []), sp.entity_id if sp else None, app["appId"]))
    if ctx.snap.mi_federated_credentials is not None:
        for entity in _sp_entities(ctx):
            if _is_managed_identity(entity):
                out.append((entity, ctx.snap.mi_federated_credentials.get(entity.entity_id, []), entity.entity_id, None))
    return out


def _canonical_issuer(issuer: str) -> str:
    """A GitHub issuer as it goes into a command, with a placeholder for the enterprise's name: who can edit the credential
    may have written another enterprise there, and the new one would keep the trust in it."""
    start = _STARTS_LIKE_GITHUB.match(issuer.strip()).group().lower()
    path = issuer.strip()[len(start):].partition("/")[2].strip("/")
    host = GITHUB_ISSUER if start == GITHUB_ISSUER else "https://token.actions.<ENTERPRISE>.ghe.com"
    return host + ("/<ENTERPRISE>" if path else "")


_SAFE_AUDIENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._-]{0,599}")


def _audiences(f: dict[str, Any]) -> list[str]:
    """The audiences of a credential for a command, where they sit between quotes: one with any character that could
    close them becomes a placeholder."""
    return [a if isinstance(a, str) and _SAFE_AUDIENCE.fullmatch(a) else "<AUDIENCE>"
            for a in f.get("audiences") or ["api://AzureADTokenExchange"]]


def _names_an_enterprise(f: dict[str, Any]) -> bool:
    return "<ENTERPRISE>" in _canonical_issuer(f["issuer"])


def _federation_fix(app_id: Optional[str], f: dict[str, Any]) -> str:
    better = "repo:<ORG>/<REPO>:environment:production"
    # an update keeps what it does not name: with another enterprise in the issuer, the new subject would be theirs to match
    issuer = _canonical_issuer(f["issuer"]) if _names_an_enterprise(f) else None
    if subject_lost(f):
        look = f"# The subject of '{_name(f.get('name'), 'this credential')}' could not be read: look at it in the portal before you change it"
        return f"{look}\n{_federation_fix(app_id, {**f, 'subject': '(not read)'})}"
    if app_id and not f.get("subject"):
        # a flexible credential has no subject to change: replace it with one bound to a single subject
        params = json.dumps({"name": f"{_name(f.get('name'), 'github')}-bound", "issuer": _canonical_issuer(f["issuer"]), "subject": better,
                             "audiences": _audiences(f)}, separators=(",", ":"))
        return "\n".join([
            f"# '{_name(f.get('name'), 'this credential')}' is flexible: create a bound credential, move the workflow to it, "
            "then delete the old one",
            _hold(f"az ad app federated-credential create --id {app_id} --parameters '{params}'"),
            _federation_removal(app_id, f),
        ])
    if app_id:
        params = json.dumps({**({"issuer": issuer} if issuer else {}), "subject": better}, separators=(",", ":"))
        return _hold(f"az ad app federated-credential update --id {app_id} "
                     f"--federated-credential-id {_name(f.get('id'), '"<CREDENTIAL_ID>"')} --parameters '{params}'")
    return _hold(f"az identity federated-credential update {_identity_credential(f)}"
                 + (f' --issuer "{issuer}"' if issuer else "") + f' --subject "{better}"')


def _identity_credential(f: dict[str, Any]) -> str:
    """The arguments that name one federated credential of a managed identity."""
    parts = (f.get("identity_id") or "").split("/")
    lower = [p.lower() for p in parts]
    rg = parts[lower.index("resourcegroups") + 1] if "resourcegroups" in lower[:-1] else None
    sub = parts[lower.index("subscriptions") + 1] if "subscriptions" in lower[:-1] else None
    return (f"--name {_name(f.get('name'), '"<CREDENTIAL_NAME>"')} --identity-name {_name(parts[-1], '"<IDENTITY_NAME>"')} "
            f"--resource-group {_name(rg, '"<RESOURCE_GROUP>"')} --subscription {_name(sub, '"<SUBSCRIPTION_ID>"')}")


def _federation_removal(app_id: Optional[str], f: dict[str, Any]) -> str:
    if app_id:
        return _hold(f"az ad app federated-credential delete --id {app_id} "
                     f"--federated-credential-id {_name(f.get('id'), '"<CREDENTIAL_ID>"')}")
    return _hold(f"az identity federated-credential delete {_identity_credential(f)}")


@rule(
    "NHI-SEC-006", FindingCategory.SECRET_HYGIENE, requires="federation",
    title="GitHub Actions trust bound too loosely, or an issuer that imitates GitHub's",
    action="Remove a trust in an issuer that is not GitHub's; bind the others to a protected environment or the main branch",
    owasp=("NHI6:2025",),
)
def loose_github_federation(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity, creds, sp_id, app_id in _federation_targets(ctx):
        loose, fakes = [], []
        for f in creds:
            if imitates_github(f.get("issuer")):
                fakes.append((f, Severity.HIGH, imitation_text(f["issuer"])))
            elif is_github_issuer(f.get("issuer")):
                risk = github_trust_risk(f)
                if risk:
                    doubt = ("" if github_issuer_as_written(f["issuer"]) else "; the issuer is not written as GitHub writes "
                             "it, so Entra may refuse the token")
                    loose.append((f, risk[0], risk[1] + doubt))
        risky = fakes + loose
        if not risky:
            continue
        severity = max((sev for _, sev, _ in risky), key=lambda s: s.rank)
        privileged = sp_id in ctx.privileged_sp_ids
        if privileged:
            severity = _ESCALATE.get(severity, severity)
        lines = [f"{trust_subject(f)}: {why}" for f, _, why in risky]
        title, trusts, context, fix = [], [], [], []
        if fakes:
            title.append(f"{len(fakes)} trust(s) imitate GitHub Actions with another issuer")
            trusts.append("an issuer that imitates GitHub's")
            context.append("Adding a trust in an issuer the attacker controls is a known way to keep access. This one also "
                           "reads like GitHub's, so it can pass for a normal pipeline: whoever controls that address can "
                           "sign in as this identity, whatever the subject says.")
            fix += ["# Not GitHub: find out who added this trust and when "
                    f"({'Entra audit log' if app_id else 'Azure activity log'}), then remove it.",
                    "# Any workload that signs in through this issuer stops working:"]
            fix += [_federation_removal(app_id, f) for f, _, _ in fakes]
        if loose:
            title.append(f"GitHub Actions can sign in as this identity from {len(loose)} loosely bound trust(s)")
            trusts.append("GitHub Actions tokens")
            context.append("Workload identity federation removes the secret, not the trust: a GitHub token whose subject "
                           "matches signs in as this identity, with no secret to steal. Whoever can open that pull request, "
                           "push to that branch or run in that environment gets the identity.")
            fix += ["# Narrow each trust: change the environment or branch of the workflow first, then the credential:"]
            if any(_names_an_enterprise(f) for f, _, _ in loose):
                fix.append("# ENTERPRISE is the name of your own GitHub enterprise. If the issuer in the evidence names another one, "
                           "delete that trust instead.")
            fix += [_federation_fix(app_id, f) for f, _, _ in loose]
            fix += ["# In GitHub: require reviewers and protected branches on that environment.",
                    "# Repositories created, renamed or transferred since 15 July 2026, or opted in, write the subject with an id "
                    "after each name, as in repo:ORG@ORG_ID/REPO@REPO_ID: copy it from GitHub."]
        out.append(ctx.finding(
            entity, "NHI-SEC-006",
            category=FindingCategory.SECRET_HYGIENE,
            severity=severity,
            title="; ".join(title),
            description=f"'{entity.display_name}' trusts {' and '.join(trusts)} with: " + "; ".join(lines) + ".",
            attack_path_context=" ".join(context) + " " + _blast_radius(ctx, sp_id),
            remediation_cli="\n".join(fix),
            evidence={"credentials": [{"name": f.get("name"), "issuer": f.get("issuer"), "subject": f.get("subject"),
                                       "risk": why} for f, _, why in risky], "privileged": privileged},
        ))
    return out


# --------------------------------------------------------------------------- #
# secret_hygiene: static keys of AI accounts
# --------------------------------------------------------------------------- #

# Built-in roles whose actions cover Microsoft.CognitiveServices/accounts/listKeys/action (explicitly or by wildcard)
KEY_READER_ROLES = {
    "Owner", "Contributor", "Cognitive Services Contributor", "Cognitive Services User", "Azure AI Administrator",
    "Cognitive Services Language Owner", "Foundry Owner", "Foundry Account Owner", "Foundry User",
}


def _key_readers(ctx: RuleContext, resource_id: str) -> list[dict[str, str]]:
    """Non-human identities holding a role that can list the account's keys, at its scope or above."""
    rid = resource_id.lower()
    out = []
    for sp_id, roles in ctx.azure_roles.items():
        for ra in roles:
            scope = ra["scope"].lower().rstrip("/")
            if ra["roleName"] in KEY_READER_ROLES and (scope == "" or rid == scope or rid.startswith(scope + "/")):
                e = ctx.inv.by_id.get(sp_id)
                out.append({"identity": e.display_name if e else sp_id, "id": sp_id, "role": ra["roleName"], "scope": ra["scope"]})
    return sorted(out, key=lambda r: (r["identity"], r["role"]))


@rule(
    "NHI-SEC-007", FindingCategory.SECRET_HYGIENE, requires="ai_accounts",
    title="AI account accepts static keys",
    action="Disable local authentication and use Entra ID with managed identities",
    owasp=("NHI4:2025", "NHI7:2025", "ASI03:2026"),
)
def ai_account_key_auth(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in ctx.inv.entities:
        if entity.entity_type is not EntityType.API_KEY or not entity.raw_metadata.get("local_auth_enabled"):
            continue
        meta = entity.raw_metadata
        public = meta.get("public_network_access") != "Disabled" and meta.get("network_default_action") != "Deny"
        readers = _key_readers(ctx, meta["resource_id"])
        name = entity.display_name.removesuffix(" (keys)")
        known, network = meta.get("local_auth_read", True), meta.get("network_read", True)
        anywhere = "" if not public else " from the internet" if network else ", perhaps from the internet"
        out.append(ctx.finding(
            entity, "NHI-SEC-007",
            category=FindingCategory.SECRET_HYGIENE,
            severity=Severity.HIGH if public else Severity.MEDIUM,
            title=f"{meta.get('kind')} account {'accepts' if known else 'may accept'} static API keys{anywhere}",
            description=(
                (f"'{name}' has local authentication enabled" if known else
                 f"Whether local authentication is disabled on '{name}' could not be read, so it is treated as enabled")
                + f": {'' if known else 'if it is not, '}two account keys accept requests with no identity behind "
                "them, no owner and no expiry."
                + (" Network access is restricted, which limits where a key works." if not public else
                   " Public network access is open, so a copied key works from anywhere." if network else
                   " Which networks can reach it could not be read whole, so it is treated as open to all of them.")
                + (f" {len(readers)} non-human identit{'y' if len(readers) == 1 else 'ies'} can read the keys." if readers else "")
            ),
            attack_path_context=(
                "LLMjacking: keys copied into environment variables, pipelines or tools leak, and the attacker runs "
                "models on this account's quota and bill. A key cannot be traced to who used it, and every copy keeps "
                "working until the key is regenerated."
                + (f" Identities that can list the keys, and so mint that access: {', '.join(sorted({r['identity'] for r in readers}))}."
                   if readers else "")
            ),
            remediation_cli="\n".join([
                "# 1. Give each workload a managed identity with Cognitive Services OpenAI User, and switch it to Entra ID tokens.",
                "# 2. Then turn the keys off. Propagation can take up to several hours:",
                _hold(f"az resource update --ids {shlex.quote(str(meta['resource_id']))} --set properties.disableLocalAuth=true"),
                "# Enforce it everywhere with the Azure Policy 'Azure AI Services resources should have key access disabled'.",
            ]),
            evidence={"kind": meta.get("kind"), "endpoint": meta.get("endpoint"), "public_network_access": meta.get("public_network_access"),
                      "network_default_action": meta.get("network_default_action"), "key_readers": readers,
                      **({} if known else {"local_auth_read": False}), **({} if network else {"network_read": False})},
        ))
    return out


def _dormancy_targets(ctx: RuleContext) -> list[tuple[NHIEntity, list[dict[str, Any]], str]]:
    """(entity holding live credentials, its active credentials, related SP id).

    The sign-in report only covers sign-ins into THIS tenant, so app
    registrations without a local service principal or open to other tenants /
    personal accounts are skipped: their real usage is not observable here.
    Disabled identities cannot sign in, Microsoft first-party service principals
    are not the tenant's to disable, and managed identities hold a platform
    certificate that is rotated automatically, so none of them is a target.
    """
    targets = []
    for entity, app in _app_entities(ctx):
        sp_id = entity.raw_metadata.get("service_principal_id")
        if not sp_id or not entity.is_enabled or app.get("signInAudience") in (*MULTI_TENANT_AUDIENCES, "PersonalMicrosoftAccount"):
            continue
        creds = _active(_credentials(app), ctx.now)
        if creds:
            targets.append((entity, creds, sp_id))
    for entity in _sp_entities(ctx):
        if entity.raw_metadata.get("is_tenant_owned_app"):
            continue  # covered through its app registration
        if (not entity.is_enabled or entity.raw_metadata.get("is_microsoft_first_party")
                or _is_managed_identity(entity)):
            continue
        creds = _active(_credentials(ctx.inv.sp_by_id[entity.entity_id]), ctx.now)
        if creds:
            targets.append((entity, creds, entity.entity_id))
    return targets


def audience_not_read(entity: NHIEntity) -> bool:
    """Whether the app of this identity may accept other tenants, and nothing read says so. A vendor's app, an agent
    identity and a managed identity have no audience to read here, and only their sign-ins here depend on this tenant."""
    raw = entity.raw_metadata
    if raw.get("is_external_app") is True or raw.get("servicePrincipalType") in ("ManagedIdentity", "ServiceIdentity", "AgentIdentity"):
        return False
    return not (entity.record and entity.record.profile.sign_in_audience)


def _ask_first(entity: NHIEntity, days: Optional[int], unknown: str, short: str) -> Optional[str]:
    """Why to ask before disabling, or None when the silence is long enough and nothing about it is unknown."""
    if days is None:
        return unknown
    if days < RuleConfig.dormant_days:  # a scan can set a lower threshold than the one that makes silence a reason
        return short
    return "Which tenants the app accepts was not read: it may sign in elsewhere." if audience_not_read(entity) else None


def _disable_cmds(entity: NHIEntity, sp_id: str, creds: list[dict[str, Any]], ask: Optional[str]) -> str:
    deletes = [
        _app_cred_delete(entity.app_id, c) if entity.entity_type is EntityType.APP_REGISTRATION
        else _sp_cred_delete(entity.entity_id, c)
        for c in creds
    ]
    disable = f"az ad sp update --id {sp_id} --set accountEnabled=false"
    return "\n".join([
        *([f"# {ask} Ask before you run step 1."] if ask else []),
        "# 1. Disable the identity. This is reversible: set accountEnabled=true to undo it.",
        _hold(disable) if ask else disable,
        "# 2. After an observation period with no impact, remove its credentials:",
        *map(_hold, deletes),
    ])


@rule(
    "NHI-DORM-001", FindingCategory.DORMANT_NHI, requires="signin",
    title="Dormant identity with valid credentials",
    action="Confirm that nothing needs it; then disable it, and remove its credentials once nothing breaks",
    owasp=("NHI1:2025",),
)
def dormant_with_credentials(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity, creds, sp_id in _dormancy_targets(ctx):
        last = entity.last_sign_in
        if last is None or sign_in_doubt(last, entity.created_datetime, ctx.now):
            continue  # a date that cannot be right proves no silence: run_scan names these identities in a warning
        idle = (ctx.now - last).days
        if idle < ctx.cfg.dormant_days:
            continue
        privileged = sp_id in ctx.privileged_sp_ids
        out.append(ctx.finding(
            entity, "NHI-DORM-001",
            category=FindingCategory.DORMANT_NHI,
            severity=Severity.HIGH if privileged else Severity.MEDIUM,
            title=f"Dormant for {idle} days with {len(creds)} valid credential(s)",
            description=(
                f"'{entity.display_name}' had its last sign-in activity {idle} days ago but still holds {len(creds)} valid "
                "credential(s). Nobody would notice if it started signing in again."
            ),
            attack_path_context=(
                "Dormant identities with live credentials are prime targets: their activity is not baselined, "
                "so an attacker using a leaked secret blends in. " + _blast_radius(ctx, sp_id)
            ),
            remediation_cli=_disable_cmds(entity, sp_id, creds, _ask_first(
                entity, idle, "", f"Silent for {idle} days only: it may be a monthly or quarterly job.")),
            evidence={"last_sign_in": _iso(last), "days_inactive": idle, "threshold_days": ctx.cfg.dormant_days,
                      "active_credentials": len(creds), "privileged": privileged},
        ))
    return out


@rule(
    "NHI-DORM-002", FindingCategory.DORMANT_NHI, requires="signin",
    title="Never-used identity with valid credentials",
    action="Confirm the business purpose; otherwise disable it, then remove its credentials",
    owasp=("NHI1:2025",),
)
def never_used_with_credentials(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity, creds, sp_id in _dormancy_targets(ctx):
        if entity.last_sign_in is not None or not entity.app_id or entity.app_id in ctx.snap.signin_unreadable:
            continue  # without an app id nothing could be looked up: run_scan counts it in a warning
        created = creation_date(entity.created_datetime, ctx.now)
        age = (ctx.now - created).days if created else None
        if age is not None and age < ctx.cfg.dormant_days:
            continue
        privileged = sp_id in ctx.privileged_sp_ids
        out.append(ctx.finding(
            entity, "NHI-DORM-002",
            category=FindingCategory.DORMANT_NHI,
            severity=Severity.HIGH if privileged else Severity.MEDIUM,
            title="Never signed in, yet holds valid credentials",
            description=(
                f"'{entity.display_name}' has no recorded sign-in"
                + (f" in the {age} days since it was created" if age is not None else "")
                + f" but holds {len(creds)} valid credential(s). It is either abandoned or not yet in use."
                + (" Its creation date was not read or cannot be right, so it may be new." if age is None else "")
            ),
            attack_path_context=(
                "Unused identities with credentials and permissions are free attack surface: first use by an "
                "attacker raises no anomaly because there is no history. " + _blast_radius(ctx, sp_id)
            ),
            remediation_cli=_disable_cmds(entity, sp_id, creds, _ask_first(
                entity, age, "Its creation date was not read or cannot be right: it may be new.",
                f"Created {age} days ago: it may not have started working yet.")
                or ("The sign-in report has rows without an application id: it may have signed in."
                    if ctx.snap.signin_nameless else None)),
            evidence={"created": _iso(entity.created_datetime), "age_days": age, "threshold_days": ctx.cfg.dormant_days,
                      "active_credentials": len(creds), "privileged": privileged},
        ))
    return out


# --------------------------------------------------------------------------- #
# excessive_graph_permissions
# --------------------------------------------------------------------------- #


def _revoke_app_roles(sp_id: str, assignments: list[dict[str, str]]) -> str:
    return "\n".join(
        f"az rest --method DELETE --url {GRAPH_API}/servicePrincipals/{sp_id}/appRoleAssignments/{a['assignment_id']}"
        f"  # {quiet(a['permission'])}"
        for a in assignments
    )


@rule(
    "NHI-PERM-001", FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS, requires="graph_permissions",
    title="Tenant-takeover Graph permissions",
    action="Revoke the permission and grant a least-privileged alternative",
    owasp=("NHI5:2025",),
)
def tier0_graph_permissions(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _sp_entities(ctx):
        hits = [p for p in ctx.graph_perms.get(entity.entity_id, []) if p["permission"] in TIER0_GRAPH_PERMISSIONS]
        if not hits:
            continue
        names = sorted({p["permission"] for p in hits})
        out.append(ctx.finding(
            entity, "NHI-PERM-001",
            category=FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS,
            severity=Severity.CRITICAL,
            title=f"Tenant-takeover Graph permission: {', '.join(names)}",
            description=(
                f"'{entity.display_name}' holds Microsoft Graph application permission(s) {', '.join(names)}. "
                "Application permissions apply tenant-wide with no user in the loop."
            ),
            attack_path_context=(
                "Compromise of this identity is equivalent to Global Administrator: "
                + "; ".join(f"{n} {TIER0_GRAPH_PERMISSIONS[n]}" for n in names) + "."
                + (" The identity has no owner, so no one is accountable for it." if entity.is_orphaned else "")
            ),
            remediation_cli=_revoke_app_roles(entity.entity_id, hits),
            evidence={"permissions": names, "assignments": hits, "orphaned": entity.is_orphaned},
        ))
    return out


@rule(
    "NHI-PERM-002", FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS, requires="graph_permissions",
    title="Tenant-wide data access",
    action="Scope access down with resource-specific consent or access policies",
    owasp=("NHI5:2025",),
)
def high_impact_graph_permissions(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _sp_entities(ctx):
        hits = [p for p in ctx.graph_perms.get(entity.entity_id, []) if p["permission"] in HIGH_IMPACT_GRAPH_PERMISSIONS]
        if not hits:
            continue
        names = sorted({p["permission"] for p in hits})
        out.append(ctx.finding(
            entity, "NHI-PERM-002",
            category=FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS,
            severity=Severity.HIGH,
            title=f"Tenant-wide data access: {', '.join(names)}",
            description=(
                f"'{entity.display_name}' can {'; '.join(HIGH_IMPACT_GRAPH_PERMISSIONS[n] for n in names)}. "
                "Consider resource-specific consent or Exchange application access policies to scope it down."
            ),
            attack_path_context=(
                "A stolen token for this identity gives silent, tenant-wide access to business data: "
                "bulk exfiltration of mail/files and impersonation without touching any user account or MFA."
            ),
            remediation_cli=_revoke_app_roles(entity.entity_id, hits),
            evidence={"permissions": names, "assignments": hits},
        ))
    return out


@rule(
    "NHI-PERM-003", FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS, requires="directory_roles",
    title="Privileged Entra directory role",
    action="Remove the role or replace it with a narrowly scoped one",
    owasp=("NHI5:2025",),
)
def privileged_directory_roles(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _sp_entities(ctx):
        roles = ctx.dir_roles.get(entity.entity_id)
        if not roles:
            continue
        top = max(roles, key=lambda r: r["severity"].rank)
        sev = top["severity"]
        names = sorted({r["role"] for r in roles})
        out.append(ctx.finding(
            entity, "NHI-PERM-003",
            category=FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS,
            severity=sev,
            title=f"Privileged Entra role: {', '.join(names)}",
            description=(
                f"Service principal '{entity.display_name}' is a permanent member of {', '.join(names)}. "
                "Workload identities are excluded from most MFA and Conditional Access controls."
            ),
            attack_path_context=(
                f"Anyone who can authenticate as this identity operates as {top['role']}"
                + (" and can take over the entire tenant." if sev is Severity.CRITICAL else
                   ", limited to the administrative unit or application of the assignment."
                   if sev is Severity.MEDIUM else ", with control over a sensitive slice of the tenant.")
            ),
            remediation_cli="\n".join(
                f"az rest --method DELETE --url {GRAPH_API}/roleManagement/directory/roleAssignments/{r['assignment_id']}"
                f"  # {quiet(r['role'])}"
                for r in roles
            ),
            evidence={"roles": [{k: (v.value if isinstance(v, Severity) else v) for k, v in r.items()} for r in roles]},
        ))
    return out


# --------------------------------------------------------------------------- #
# azure_rbac_privilege
# --------------------------------------------------------------------------- #


def _is_write(permission: str) -> bool:
    return permission in TIER0_GRAPH_PERMISSIONS or any(m in permission for m in _WRITE_MARKERS)


def _vendor_permissions(ctx: RuleContext, sp_id: str) -> list[dict[str, Any]]:
    """Every application permission of a service principal, on Graph and on the other APIs read, judged one by one."""
    out = []
    for p in ctx.graph_perms.get(sp_id, []):
        name = p["permission"]
        if name in TIER0_GRAPH_PERMISSIONS:
            impact, sev, why = "tenant_takeover", Severity.CRITICAL, TIER0_GRAPH_PERMISSIONS[name]
        elif name in HIGH_IMPACT_GRAPH_PERMISSIONS:
            impact, sev, why = "tenant_wide_data", Severity.HIGH, HIGH_IMPACT_GRAPH_PERMISSIONS[name]
        else:
            impact, sev, why = "tenant_wide", Severity.MEDIUM, None
        out.append({"api": "Microsoft Graph", "permission": name, "write": _is_write(name), "impact": impact,
                    "severity": sev, "why": why, "assignment_id": p["assignment_id"]})
    for p in ctx.resource_perms.get(sp_id, []):
        api, name = p["api_app_id"], p["permission"]
        why = HIGH_IMPACT_RESOURCE_PERMISSIONS.get(api, {}).get(name)
        impact, sev = ("tenant_wide_data", Severity.HIGH) if why else ("tenant_wide", Severity.MEDIUM)
        out.append({"api": RESOURCE_APIS[api], "permission": name, "write": _is_write(name), "impact": impact,
                    "severity": sev, "why": why, "assignment_id": p["assignment_id"]})
    return sorted(out, key=lambda p: (-p["severity"].rank, p["api"], p["permission"]))


@rule(
    "NHI-PERM-004", FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS, requires="graph_permissions",
    title="Third-party app with tenant-wide access",
    action="Confirm with the vendor what the service needs, then revoke the rest",
    owasp=("NHI3:2025", "NHI5:2025"),
)
def third_party_tenant_wide_access(ctx: RuleContext) -> list[SecurityFinding]:
    entities = [e for e in _sp_entities(ctx) if is_third_party(e)]
    by_vendor: dict[str, list[str]] = defaultdict(list)
    for e in entities:
        by_vendor[e.raw_metadata.get("appOwnerOrganizationId")].append(e.display_name)
    not_read = sorted(RESOURCE_APIS[api] for api, v in (ctx.snap.resource_app_role_assignments or {}).items() if v is None)
    if ctx.snap.resource_app_role_assignments is None:
        not_read = sorted(RESOURCE_APIS.values())

    out = []
    for entity in entities:
        perms = _vendor_permissions(ctx, entity.entity_id)
        if not perms:
            continue
        sev = max((p["severity"] for p in perms), key=lambda s: s.rank)
        vendor = entity.raw_metadata.get("appOwnerOrganizationId")
        publisher = entity.raw_metadata.get("verifiedPublisher")
        writes = [f"{p['permission']} ({p['api']})" for p in perms if p["write"]]
        listed = [f"{p['permission']} ({p['api']})" for p in perms]
        reach = [p["why"] for p in perms if p["why"]]
        siblings, sibling_count, same_vendor = _siblings(by_vendor[vendor], entity)
        out.append(ctx.finding(
            entity, "NHI-PERM-004",
            category=FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS,
            severity=sev,
            title=f"Third-party app with tenant-wide access: {', '.join(listed[:3])}"
                  + (f" and {len(listed) - 3} more" if len(listed) > 3 else ""),
            description=(
                f"'{entity.display_name}' is published by another organization (tenant {vendor}"
                + (f", verified publisher {publisher}" if publisher else ", no verified publisher") + ") "
                f"and holds {len(perms)} application permission(s) valid across this tenant"
                + (f", {len(writes)} of them able to write or send: {', '.join(writes)}" if writes else "")
                + ". Its credentials live in the publisher's tenant: they cannot be seen, rotated or revoked from here."
            ),
            attack_path_context=(
                "If the vendor is breached, the attacker signs in as this app with credentials that never pass "
                "through this tenant, with no user, no MFA and no Conditional Access for users in the way"
                + "." + (" What this app can do: " + "; ".join(reach) + "." if reach else "")
                + same_vendor
                + (" The app is disabled, so it cannot sign in until someone enables it." if not entity.is_enabled else "")
            ),
            remediation_cli="\n".join([
                "# 1. Ask the vendor which of these permissions the service needs, and why.",
                "# 2. Revoke the rest. Revoking breaks the integration of the vendor if it still uses them:",
                *(_hold(line) for line in _revoke_app_roles(entity.entity_id, perms).splitlines()),
                "# 3. If the service is no longer used, disable it. This is reversible with accountEnabled=true:",
                _hold(f"az ad sp update --id {entity.entity_id} --set accountEnabled=false"),
            ]),
            evidence={
                "vendor_tenant_id": vendor,
                "verified_publisher": publisher,
                "permissions": [{k: (v.value if isinstance(v, Severity) else v) for k, v in p.items() if k != "why"}
                                for p in perms],
                "write_permissions": writes,
                "account_enabled": entity.is_enabled if entity.raw_metadata.get("enabled_read", True) else None,  # None: not read
                "last_sign_in": _iso(entity.last_sign_in),
                "sign_in_read": ctx.snap.signin_activity is not None and entity.app_id not in ctx.snap.signin_unreadable,
                "other_apps_from_vendor": siblings,
                "other_apps_from_vendor_count": sibling_count,
                "apis_not_read": not_read,
            },
        ))
    return out


def _siblings(names: list[str], entity: NHIEntity) -> tuple[list[str], int, str]:
    """The other apps of the vendor, for the evidence and the text of each: at most _LISTED, or a thousand apps would write a
    million names; how many they are; and the sentence."""
    others = sorted(n for n in names if n != entity.display_name)
    listed, more = others[:_LISTED], len(others) - _LISTED
    text = f" The same vendor also publishes {', '.join(listed)}{f' and {more} more' if more > 0 else ''} in this tenant." if others else ""
    return listed, len(others), text


def _who_can_sign_in(ctx: RuleContext, entity: NHIEntity) -> tuple[Optional[bool], Optional[int], Optional[int], str]:
    """Whether the app requires an assignment, how many users and groups hold one, and the words for it. The numbers are None
    unless every assignment was read and understood: one that names nobody, or a type nobody knows, may be a group."""
    a = entity.record.assignments if entity.record else None
    required = a.assignment_required if a is not None and a.status is SectionStatus.READ else None
    rows = (ctx.snap.app_assignments or {}).get(entity.entity_id) or []
    users = groups = None
    if required is not None and a.total == (a.users or 0) + (a.groups or 0) + (a.service_principals or 0) \
            and all(isinstance(r.get("principalId"), str) and r["principalId"].strip() for r in rows):
        users, groups = a.users, a.groups
    if not entity.is_enabled:
        who = "The app is disabled: nobody can sign in to it until it is enabled again."
    elif required is None:
        who = "Whether the app requires an assignment was not read, so any user may be able to sign in to it."
    elif not required:
        who = "The app requires no assignment: every user of the tenant can sign in to it."
    elif users is None:
        who = "The app requires an assignment, but not all of those who hold one could be read."
    elif groups:
        who = (f"The app requires an assignment: {users} user(s) and the members of {groups} group(s) assigned to it can sign in, "
               "and Global Administrators.")
    elif users:
        who = f"The app requires an assignment, and {users} user(s) hold one: only they can sign in to it, and Global Administrators."
    else:
        who = "The app requires an assignment and no user holds one: only Global Administrators can sign in to it."
    return required, users, groups, who


def _consented_for_all(ctx: RuleContext, sp_id: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """The delegated permissions an administrator consented for every user: those that open data or power, judged one by
    one, and the others, which are named and not judged."""
    api_of = _api_of(ctx)
    judged: list[dict[str, Any]] = []
    others: dict[tuple[str, str], dict[str, str]] = {}
    for g in ctx.consents.get(sp_id, {}).get("all_users", []):
        app_id, api_name = api_of.get(g.get("resourceId"), (None, None))
        for scope in {s.lower(): s for s in (g.get("scope") or "").split()}.values():
            for pattern, impact, sev, why in _CONSENT_REACH.get(app_id, ()):
                if re.fullmatch(pattern, scope, re.IGNORECASE):
                    judged.append({"api": _CONSENT_APIS[app_id], "permission": scope, "write": bool(_SCOPE_WRITES.search(scope)),
                                   "impact": impact, "severity": sev, "why": why, "grant_id": str(g.get("id") or "unknown")})
                    break
            else:
                if app_id != MS_GRAPH_APP_ID or scope.lower() not in _ONLY_SIGN_IN:
                    api_id = str(g.get("resourceId"))
                    others[api_id, scope.lower()] = {"api": _CONSENT_APIS.get(app_id) or api_name or "unknown", "api_id": api_id,
                                                     "permission": scope}
    judged.sort(key=lambda p: (-p["severity"].rank, p["api"], p["permission"], p["grant_id"]))
    return judged, sorted(others.values(), key=lambda p: (p["api"], p["api_id"], p["permission"]))


def _narrow_consents(ctx: RuleContext, sp_id: str, judged: list[dict[str, Any]]) -> list[str]:
    """For each consent behind the finding, the call that leaves only the sign-in, or removes it. Never one that writes another
    permission back: the consent may have changed since the scan, and the line would give it again."""
    grants = {p["grant_id"] for p in judged}
    lines = []
    for g in ctx.consents[sp_id]["all_users"]:
        if not g.get("id") or g["id"] not in grants:
            continue
        url = f"{GRAPH_API}/oauth2PermissionGrants/{g['id']}"
        scopes = {s.lower() for s in (g.get("scope") or "").split()}
        kept = [s for s in SIGN_IN_SCOPES if s.lower() in scopes]
        if kept and ctx.msgraph_sp_id == g.get("resourceId"):
            lines.append(f"az rest --method PATCH --url {url} --body '{{\"scope\":\"{' '.join(kept)}\"}}'")
        else:
            lines.append(f"az rest --method DELETE --url {url}")
    return lines


@rule(
    "NHI-PERM-005", FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS, requires="delegated_grants",
    title="Third-party app consented for every user",
    action="Keep only the consents the service needs, and let only the people who use it sign in",
    owasp=("NHI3:2025", "NHI5:2025"),
)
def third_party_consented_for_every_user(ctx: RuleContext) -> list[SecurityFinding]:
    not_judged: list[str] = ctx.cache.setdefault("consents_not_judged", [])
    entities = [e for e in _sp_entities(ctx) if is_third_party(e)]
    by_vendor: dict[str, list[str]] = defaultdict(list)
    for e in entities:
        by_vendor[e.raw_metadata.get("appOwnerOrganizationId")].append(e.display_name)

    out = []
    for entity in entities:
        perms, others = _consented_for_all(ctx, entity.entity_id)
        if not perms:
            if others:
                not_judged.append(entity.app_id or entity.entity_id)
            continue
        sev = max((p["severity"] for p in perms), key=lambda s: s.rank)
        # who can sign in to the app: the consent covers everybody, an assignment can narrow it. It says less when the app takes
        # the rights of who signs in: a tool for three administrators is the worst case, not the best
        required, users, groups, who = _who_can_sign_in(ctx, entity)
        few = required and groups == 0 and users is not None and users <= _FEW_USERS
        on_device = str(entity.app_id).lower() in _DEVICE_MAIL_CLIENTS
        if (few or on_device) and all(p["impact"] == "user_data" for p in perms):
            sev = _LOWER.get(sev, sev)
        vendor = entity.raw_metadata.get("appOwnerOrganizationId")
        publisher = entity.raw_metadata.get("verifiedPublisher")
        listed = list({(p["api"], p["permission"].lower()): f"{p['permission']} ({p['api']})" for p in perms}.values())
        writes = list(dict.fromkeys(f"{p['permission']} ({p['api']})" for p in perms if p["write"]))
        changes = {p["why"] for p in perms if p["write"]}
        reach = [re.sub(r"^(read|open) ", r"\1 and change ", why) if why in changes else why
                 for why in dict.fromkeys(p["why"] for p in perms)]
        siblings, sibling_count, same_vendor = _siblings(by_vendor[vendor], entity)
        own = ctx.consents[entity.entity_id]["users"]
        out.append(ctx.finding(
            entity, "NHI-PERM-005",
            category=FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS,
            severity=sev,
            title=f"Third-party app consented for every user: {', '.join(listed[:3])}"
                  + (f" and {len(listed) - 3} more" if len(listed) > 3 else ""),
            description=(
                f"'{entity.display_name}' is published by another organization (tenant {vendor}"
                + (f", verified publisher {publisher}" if publisher else ", no verified publisher") + "). "
                f"{len(listed)} delegated permission(s) that open data or power are consented to it for every user of this tenant. For "
                f"each user who signs in, the app can {'; '.join(reach)}. {who}"
            ),
            attack_path_context=(
                ("This is a mail client from Microsoft's list of the common ones: it normally runs on the user's device and keeps its "
                 "tokens there. What is at risk is a compromised version of the app, or a lost device, more than the vendor's servers. "
                 "How many users signed in is not known from here."
                 if on_device else
                 "An app of a vendor can keep the tokens of the users who signed in and renew them while they are away: Microsoft says to "
                 "assume it with any delegated permission. If it keeps them on the vendor's servers, a breach there hands over the tokens "
                 "and the app's own credentials that renew them: whoever takes both reaches the data of each of those users, within what "
                 "each can open, with no new sign-in and no consent prompt. Where the tokens are kept, and how many users signed in, is "
                 "not known from here.")
                + same_vendor
                + (" The app is disabled, so its tokens cannot be renewed until someone enables it." if not entity.is_enabled else "")
            ),
            remediation_cli="\n".join([
                "# 1. Ask the vendor which of these permissions the service needs, and why.",
                "# 2. Take back the consent for every user. As written, each line leaves the sign-in at most, and removes the",
                "#    permissions not judged too: an administrator then consents again to the ones the service needs. The",
                "#    integration stops working until then. Where the tenant lets users consent by themselves, they can do it again:",
                *(_hold(line) for line in _narrow_consents(ctx, entity.entity_id, perms)[:_LISTED]),
                *([f"#    Users with a consent of their own to this app: {len(own)}. It stays until it is removed too."] if own else []),
                "# 3. Let only the people who use it sign in. Assign them first, or they are locked out:",
                _hold(f"az ad sp update --id {entity.entity_id} --set appRoleAssignmentRequired=true"),
                "# 4. If the service is no longer used, disable it. This is reversible with accountEnabled=true:",
                _hold(f"az ad sp update --id {entity.entity_id} --set accountEnabled=false"),
                *_ISSUED_TOKENS,
            ]),
            evidence={
                "vendor_tenant_id": vendor,
                "verified_publisher": publisher,
                "permissions": [{k: (v.value if isinstance(v, Severity) else v) for k, v in p.items() if k != "why"}
                                for p in perms],
                "write_permissions": writes,
                "assignment_required": required,
                "assigned_users": users,  # None: not read, or not all of it
                "assigned_groups": groups,
                "users_with_own_consent": len(own),
                "device_mail_client": on_device,  # why the severity is one level lower, when it is
                "permissions_not_judged": others[:_LISTED],
                "permissions_not_judged_count": len(others),
                "account_enabled": entity.is_enabled if entity.raw_metadata.get("enabled_read", True) else None,  # None: not read
                "last_sign_in": _iso(entity.last_sign_in),
                "sign_in_read": ctx.snap.signin_activity is not None and entity.app_id not in ctx.snap.signin_unreadable,
                "other_apps_from_vendor": siblings,
                "other_apps_from_vendor_count": sibling_count,
            },
        ))
    return out


@rule(
    "NHI-RBAC-001", FindingCategory.AZURE_RBAC_PRIVILEGE, requires="azure",
    title="Azure access-control role",
    action="Remove Owner / User Access Administrator; grant narrower roles",
    owasp=("NHI5:2025",),
)
def azure_access_control_roles(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _sp_entities(ctx):
        hits = [a for a in ctx.azure_roles.get(entity.entity_id, [])
                if a["roleName"] in AZURE_ACCESS_CONTROL_ROLES and a["level"] != "resource"]
        if not hits:
            continue
        broad = [a for a in hits if a["level"] in {"root", "management_group", "subscription"}]
        out.append(ctx.finding(
            entity, "NHI-RBAC-001",
            category=FindingCategory.AZURE_RBAC_PRIVILEGE,
            severity=Severity.CRITICAL if broad else Severity.HIGH,
            title=f"Azure {hits[0]['roleName']} on {len(hits)} scope(s)",
            description=(
                f"'{entity.display_name}' holds role-assignment-capable Azure roles "
                f"({', '.join(sorted({a['roleName'] for a in hits}))}) at "
                f"{', '.join(sorted({a['level'].replace('_', ' ') for a in hits}))} scope."
            ),
            attack_path_context=(
                "These roles can grant any role to any principal. A compromised workload can make an attacker "
                "identity Owner, read Key Vault secrets, run commands on VMs and pivot to every managed identity "
                "in scope — lateral movement from one leaked secret to the whole Azure estate."
            ),
            remediation_cli="\n".join(f"az role assignment delete --ids {shlex.quote(str(a['id']))}" for a in hits),
            evidence={"assignments": [{"role": a["roleName"], "scope": a["scope"], "level": a["level"],
                                       "assignment_id": a["id"]} for a in hits]},
        ))
    return out


@rule(
    "NHI-RBAC-002", FindingCategory.AZURE_RBAC_PRIVILEGE, requires="azure",
    title="Broad Azure Contributor",
    action="Re-scope Contributor to the resource groups actually needed",
    owasp=("NHI5:2025",),
)
def azure_broad_contributor(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _sp_entities(ctx):
        hits = [a for a in ctx.azure_roles.get(entity.entity_id, [])
                if a["roleName"] == "Contributor" and a["level"] in {"root", "management_group", "subscription"}]
        if not hits:
            continue
        out.append(ctx.finding(
            entity, "NHI-RBAC-002",
            category=FindingCategory.AZURE_RBAC_PRIVILEGE,
            severity=Severity.HIGH,
            title=f"Contributor on {len(hits)} subscription-level scope(s)",
            description=(
                f"'{entity.display_name}' is Contributor at subscription or management-group scope. "
                "Pipelines rarely need more than a few resource groups."
            ),
            attack_path_context=(
                "Contributor can deploy and modify any resource: run code on VMs and Automation accounts, read "
                "storage keys, and attach privileged managed identities to attacker-controlled resources."
            ),
            remediation_cli="\n".join([
                "# 1. Grant Contributor only where it is needed. Repeat for each resource group:",
                f"az role assignment create --assignee {entity.app_id} --role Contributor "
                "--scope \"<RESOURCE_GROUP_SCOPE>\"",
                "# 2. Confirm the workload still runs, then remove the broad assignment:",
                *[_hold(f"az role assignment delete --ids {shlex.quote(str(a['id']))}") for a in hits],
            ]),
            evidence={"assignments": [{"role": a["roleName"], "scope": a["scope"], "level": a["level"],
                                       "assignment_id": a["id"]} for a in hits]},
        ))
    return out


# --------------------------------------------------------------------------- #
# ai_agent_governance
# --------------------------------------------------------------------------- #


def _agents(ctx: RuleContext) -> list[NHIEntity]:
    return [e for e in ctx.inv.entities if e.entity_type is EntityType.AI_AGENT]


@rule(
    "NHI-AGENT-001", FindingCategory.AI_AGENT_GOVERNANCE,
    title="Orphaned AI agent",
    action="Assign an accountable owner or, for Entra Agent ID identities, a sponsor",
    owasp=("NHI1:2025",),
)
def orphaned_agent(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _agents(ctx):
        if not entity.is_orphaned:
            continue
        app_obj = entity.raw_metadata.get("application_object_id")
        agent_id = "entra_agent_id" in entity.raw_metadata.get("agent_classification_signals", [])
        if agent_id:
            remediation = (
                f"az rest --method POST --url '{GRAPH_API}/servicePrincipals/{entity.entity_id}"
                f"/microsoft.graph.agentIdentity/sponsors/$ref' "
                f"--body '{{\"@odata.id\":\"{GRAPH_API}/directoryObjects/<SPONSOR_OBJECT_ID>\"}}'"
            )
        elif app_obj:
            remediation = f"az ad app owner add --id {entity.app_id} --owner-object-id \"<OWNER_OBJECT_ID>\""
        else:
            remediation = (
                f"az rest --method POST --url '{GRAPH_API}/servicePrincipals/{entity.entity_id}/owners/$ref' "
                f"--body '{{\"@odata.id\":\"{GRAPH_API}/directoryObjects/<OWNER_OBJECT_ID>\"}}'"
            )
        out.append(ctx.finding(
            entity, "NHI-AGENT-001",
            category=FindingCategory.AI_AGENT_GOVERNANCE,
            severity=Severity.CRITICAL if entity.entity_id in ctx.privileged_sp_ids else Severity.HIGH,
            title="Orphaned AI agent: no accountable owner",
            description=(
                f"AI agent '{entity.display_name}' has "
                + ("no owner or sponsor. " if agent_id else "no human owner on its service principal or app registration. ") +
                "No one reviews its permissions, prompts, tools or behaviour."
            ),
            attack_path_context=(
                "Autonomous agents act on untrusted input (mail, documents, chats). Without an owner, prompt-"
                "injection abuse or permission creep goes unnoticed and there is nobody to page during an incident."
            ),
            remediation_cli=remediation,
            evidence={"classification_signals": entity.raw_metadata.get("agent_classification_signals", []),
                      "permissions": sorted(ctx.perms(entity))},
        ))
    return out


@rule(
    "NHI-AGENT-002", FindingCategory.AI_AGENT_GOVERNANCE, requires="graph_permissions",
    title="AI agent with excessive agency",
    action="Replace tenant-wide application permissions with delegated or scoped access",
    owasp=("NHI5:2025", "ASI03:2026"),
)
def agent_excessive_agency(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _agents(ctx):
        acting = sorted(ctx.perms(entity) & AGENT_ACTION_PERMISSIONS)
        if not acting:
            continue
        out.append(ctx.finding(
            entity, "NHI-AGENT-002",
            category=FindingCategory.AI_AGENT_GOVERNANCE,
            severity=Severity.HIGH,
            title=f"AI agent with tenant-wide write/act permissions ({len(acting)})",
            description=(
                f"AI agent '{entity.display_name}' can take actions across the tenant via application "
                f"permissions: {', '.join(acting)}. Agents should use delegated, user-scoped access or "
                "resource-specific consent."
            ),
            attack_path_context=(
                "OWASP LLM06 Excessive Agency: a single injected instruction in content the agent processes can "
                "make it use its own tenant-wide rights. It "
                + "; it ".join(TIER0_GRAPH_PERMISSIONS.get(p) or f"can {HIGH_IMPACT_GRAPH_PERMISSIONS[p]}" for p in acting) + "."
            ),
            remediation_cli=_revoke_app_roles(
                entity.entity_id, [p for p in ctx.graph_perms.get(entity.entity_id, []) if p["permission"] in acting]
            ),
            evidence={"action_permissions": acting},
        ))
    return out


@rule(
    "NHI-AGENT-003", FindingCategory.AI_AGENT_GOVERNANCE, requires="graph_permissions",
    title="AI agent data-exfiltration path",
    action="Remove the egress permission or split read and send capabilities",
    owasp=("NHI5:2025", "ASI02:2026"),
)
def agent_exfiltration_path(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _agents(ctx):
        perms = ctx.perms(entity)
        reads = sorted(perms & AGENT_BROAD_READ_PERMISSIONS)
        egress = sorted(perms & AGENT_EGRESS_PERMISSIONS)
        if not reads or not egress:
            continue
        out.append(ctx.finding(
            entity, "NHI-AGENT-003",
            category=FindingCategory.AI_AGENT_GOVERNANCE,
            severity=Severity.CRITICAL,
            title="AI agent can read tenant data and send it out (exfiltration path)",
            description=(
                f"AI agent '{entity.display_name}' combines broad read access ({', '.join(reads)}) with an "
                f"egress channel ({', '.join(egress)}): the 'lethal trifecta' of private data, untrusted input "
                "and external communication."
            ),
            attack_path_context=(
                "Indirect prompt injection: an attacker emails or shares a document containing instructions; the "
                f"agent reads it, collects data via {reads[0]} and exfiltrates it via {egress[0]} — no credential "
                "theft required."
                + (" An application access policy in Exchange can limit which mailboxes it reaches: this scan does not read it."
                   if any(p.startswith("Mail.") for p in (*reads, *egress)) else "")
            ),
            remediation_cli=_revoke_app_roles(
                entity.entity_id, [p for p in ctx.graph_perms.get(entity.entity_id, []) if p["permission"] in egress]
            ),
            evidence={"read_permissions": reads, "egress_permissions": egress},
        ))
    return out


@rule(
    "NHI-AGENT-004", FindingCategory.AI_AGENT_GOVERNANCE,
    title="AI agent using static secrets",
    action="Move the agent to a managed identity or federated credentials",
    owasp=("NHI2:2025", "ASI03:2026"),
)
def agent_static_secret(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _agents(ctx):
        app = ctx.inv.app_by_app_id.get(entity.app_id or "")
        app_secrets = [c for c in _active(_credentials(app), ctx.now) if c["kind"] == "client_secret"] if app else []
        sp_secrets = [c for c in _active(_credentials(ctx.inv.sp_by_id[entity.entity_id]), ctx.now)
                      if c["kind"] == "client_secret"]
        sources = app_secrets + sp_secrets
        if not sources:
            continue
        deletes = ([_app_cred_delete(entity.app_id, c) for c in app_secrets]
                   + [_sp_cred_delete(entity.entity_id, c) for c in sp_secrets])
        steps = (
            ["# Best option on Azure: host the agent with a managed identity. Otherwise:",
             *_federation_steps(entity.app_id, deletes)]
            if app else
            ["# This app is registered in another tenant: ask its vendor how to authenticate without a secret.",
             "# Once it no longer uses the secret, delete it:", *map(_hold, deletes)]
        )
        out.append(ctx.finding(
            entity, "NHI-AGENT-004",
            category=FindingCategory.AI_AGENT_GOVERNANCE,
            severity=Severity.MEDIUM,
            title="AI agent authenticates with a static client secret",
            description=(
                f"AI agent '{entity.display_name}' uses {len(sources)} client secret(s) instead of a managed "
                "identity or workload identity federation."
            ),
            attack_path_context=(
                "Agent runtimes expose their environment to tools and code interpreters; a secret in an env var or "
                "config file can be read back through the agent itself and replayed from anywhere."
            ),
            remediation_cli="\n".join(steps),
            evidence={"client_secrets": [{"key_id": c["key_id"], "expires_on": _iso(c["end"])} for c in sources]},
        ))
    return out


@rule(
    "NHI-AGENT-005", FindingCategory.AI_AGENT_GOVERNANCE,
    title="Multi-tenant AI agent",
    action="Restrict the sign-in audience to this organization",
    owasp=("NHI9:2025", "ASI04:2026"),
)
def agent_multi_tenant(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _agents(ctx):
        app = ctx.inv.app_by_app_id.get(entity.app_id or "")
        audience = (app or {}).get("signInAudience")
        if audience not in MULTI_TENANT_AUDIENCES:
            continue
        out.append(ctx.finding(
            entity, "NHI-AGENT-005",
            category=FindingCategory.AI_AGENT_GOVERNANCE,
            severity=Severity.HIGH if ctx.perms(entity) else Severity.MEDIUM,
            title="AI agent registered as multi-tenant",
            description=(
                f"The app behind AI agent '{entity.display_name}' accepts sign-ins from any Entra tenant "
                f"(signInAudience={audience})."
            ),
            attack_path_context=(
                "Its credentials authenticate in every tenant that consented to it; a compromise of this agent is "
                "a supply-chain compromise for all of them, and anyone can attempt consent phishing with its name."
            ),
            remediation_cli=f"az ad app update --id {entity.app_id} --sign-in-audience AzureADMyOrg",
            evidence={"sign_in_audience": audience},
        ))
    return out


# --------------------------------------------------------------------------- #
# ai_agent_governance: delegated consents to AI clients
# --------------------------------------------------------------------------- #

_ISSUED_TOKENS = (
    "# Access tokens already issued stay valid until they expire: usually within 90 minutes, up to 28 hours for the apps that",
    "# use continuous access evaluation.",
)
_NAMED = 20  # permissions named in a sentence
_LISTED = 50  # grants and users listed in evidence and remediation; the counts stay exact


@dataclass
class _ConsentPath:
    """The users for whom an AI client's consented scopes pass a test, and the grants that give them."""

    all_users: bool
    users: list[str]
    scopes: set[str]
    grants: list[dict[str, Any]]
    for_all: list[str]  # the relevant scopes consented for every user, also when others only for some
    some: int  # users on the path who have a relevant scope that is not for every user
    held: list[frozenset[str]]  # the different sets of scopes that pass the test, each held by at least one user


@lru_cache(maxsize=None)
def _opens_data(scope: str) -> bool:
    return scope in DELEGATED_READ_SCOPES or scope in DELEGATED_ACTION_SCOPES or bool(_REACHES_FAR.fullmatch(scope)) or _reads(scope)


@lru_cache(maxsize=None)
def _reads(scope: str) -> bool:
    return bool(_READS_CONTENT.fullmatch(scope))


@lru_cache(maxsize=None)
def _sends(scope: str) -> bool:
    return bool(_SENDS_CONTENT.fullmatch(scope))


_EWS = re.compile(r"\bEWS\.", re.IGNORECASE)


def _read_and_send(scopes: Iterable[str]) -> tuple[list[str], list[str]]:
    """What reads content and what lets it out, among the permissions one user gave. A mailbox rule lets out only mail."""
    names = sorted(scopes)
    mail = any(map(_READS_MAIL.fullmatch, names))
    return list(filter(_reads, names)), [s for s in names if _sends(s) or mail and _MAIL_RULE.fullmatch(s)]


# https://techcommunity.microsoft.com/blog/exchange/exchange-online-ews-your-time-is-almost-up/4492361
# https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/deprecation-of-ews-exchange-online
_EWS_ENDS = (" (Microsoft has been turning off Exchange Web Services in Exchange Online since October 2026, for good on April 1, 2027: "
             "this path is open only while they still work in the organization)")


def _way_out(held: Iterable[frozenset[str]]) -> str:
    """One path to tell, with two permissions of the same user: by a permission that sends by itself when there is one, and through
    Exchange Web Services only when there is no other, mailbox rules included."""
    held = list(held)
    live = [way for scopes in held if all(way := _read_and_send(s for s in scopes if not _EWS.search(s)))]
    ways = live or [_read_and_send(scopes) for scopes in held]
    ends = "" if live else _EWS_ENDS
    for reads, sends in ways:
        if out := next(filter(_sends, sends), None):
            read = next((r for r in reads if r != out), out)
            return (f"it reads that user's data and sends it out via {out}, which allows both" if read == out else
                    f"it reads that user's data via {read} and sends it out via {out}") + ends
    reads, sends = ways[0]
    return (f"it reads that user's mail via {next(filter(_READS_MAIL.fullmatch, reads))} and gets it out via {sends[0]}, with a rule that "
            "forwards what the user receives (outside the organization only where its outbound mail policy allows it)")


def _api_of(ctx: RuleContext) -> dict[Any, tuple[Any, Any]]:
    if "api_of" not in ctx.cache:
        ctx.cache["api_of"] = {sp["id"]: (sp.get("appId"), sp.get("displayName")) for sp in ctx.snap.service_principals}
    return ctx.cache["api_of"]


def _one_spelling(ctx: RuleContext) -> dict[tuple[Any, Any, str], str]:
    """A permission that the consents of one app write with different capitals is still one. Capitals sort first."""
    if "spelling" not in ctx.cache:
        out: dict[tuple[Any, Any, str], str] = {}
        for g in ctx.snap.delegated_permission_grants or []:
            for scope in (g.get("scope") or "").split():
                key = (g.get("clientId"), g.get("resourceId"), scope.lower())
                out[key] = min(scope, out.get(key, scope))
        ctx.cache["spelling"] = out
    return ctx.cache["spelling"]


def _consent_scopes(ctx: RuleContext, grants: list[dict[str, Any]]) -> set[str]:
    """Microsoft Graph's by their name, those of the other APIs that open data with the API in front."""
    out: set[str] = set()
    spelling = _one_spelling(ctx)
    for g in grants:
        app_id = _api_of(ctx).get(g.get("resourceId"), (None, None))[0]
        for scope in (g.get("scope") or "").split():
            low = scope.lower()
            scope = spelling[g.get("clientId"), g.get("resourceId"), low]
            if low == "offline_access":
                out.add("offline_access")
            elif app_id == MS_GRAPH_APP_ID:
                out.add(_SCOPE_NAMES.get(low, scope))
            elif app_id == ARM_APP_ID and low == "user_impersonation":
                out.add(ARM_IMPERSONATION)
            elif app_id in _CONSENT_REACH:
                out.add(f"{_CONSENT_APIS[app_id]} {scope}")
    return out


def _consent_path(
    ctx: RuleContext, entity: NHIEntity, test: Callable[[set[str]], bool], relevant: Callable[[str], bool],
) -> Optional[_ConsentPath]:
    """A user's effective scopes are those consented for all users plus the ones they consented themselves.

    ``grants`` keeps only the grants that carry a ``relevant`` scope: revoking them closes the path.
    """
    c = ctx.consents.get(entity.entity_id)
    if not c:
        return None
    carries = lambda g: any(map(relevant, _consent_scopes(ctx, [g])))  # noqa: E731
    tenant_scopes = _consent_scopes(ctx, c["all_users"])
    all_users = test(tenant_scopes)
    scopes = set(tenant_scopes) if all_users else set()
    grants = [g for g in c["all_users"] if carries(g)]
    held: set[frozenset[str]] = {frozenset(tenant_scopes)} if all_users else set()
    users = []
    some = 0
    for user, user_grants in sorted(c["users"].items()):
        effective = tenant_scopes | _consent_scopes(ctx, user_grants)
        if test(effective):
            users.append(user)
            some += any(map(relevant, effective - tenant_scopes))
            scopes |= effective
            held.add(frozenset(effective))
            grants += [g for g in user_grants if carries(g)]
    if not all_users and not users:
        return None
    return _ConsentPath(all_users=all_users, users=users, scopes=scopes, grants=grants,
                        for_all=sorted(filter(relevant, tenant_scopes)), some=some,
                        held=sorted(held, key=sorted))


def _admins(ctx: RuleContext, path: _ConsentPath) -> list[dict[str, Any]]:
    """Consenting users on this path who hold a privileged Entra role: the agent acts with their rights."""
    out = []
    for uid in path.users:
        roles = ctx.admin_users.get(uid)
        if roles:
            user = ctx.snap.consenting_users.get(uid, {})
            out.append({"user": user.get("userPrincipalName") or uid, "id": uid,
                        "roles": sorted({r["role"] for r in roles}), "account_enabled": user.get("accountEnabled")})
    return out


def _admin_sentence(admins: list[dict[str, Any]]) -> str:
    if not admins:
        return ""
    names = "; ".join(f"{a['user']} ({', '.join(a['roles'])})" for a in admins[:5])
    return (f" Among the consenting users {'is' if len(admins) == 1 else 'are'} {len(admins)} administrator"
            f"{'' if len(admins) == 1 else 's'}: {names}. For them the agent acts with administrator rights.")


_RAISE = {Severity.MEDIUM: Severity.HIGH, Severity.HIGH: Severity.CRITICAL}
_LOWER = {Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW}


def _named(scopes: list[str]) -> str:
    """For a text: the evidence has them all."""
    return ", ".join(scopes[:_NAMED]) + (f" and {len(scopes) - _NAMED} more" if len(scopes) > _NAMED else "")


def _who(path: _ConsentPath) -> str:
    # not "by" users: an administrator can also write a consent for a single user
    some = f"for {path.some} user{'s' if path.some != 1 else ''}"
    if not path.for_all:
        return some
    everybody = "by an administrator for every user of the tenant"
    return f"{everybody} ({_named(path.for_all)}) and {some} (the others)" if path.some else everybody


def _revoke_grants(entity: NHIEntity, grants: list[dict[str, Any]]) -> str:
    read = f"az rest --url {GRAPH_API}/servicePrincipals/{entity.entity_id}/oauth2PermissionGrants"  # no quotes: quiet() changes them
    nameless = sum(1 for g in grants if not g.get("id"))
    grants = [g for g in grants if g.get("id")]
    # a consent for every user is commented out: without it the app stops for the whole tenant
    lines = [
        _hold(f"az rest --method DELETE --url {GRAPH_API}/oauth2PermissionGrants/{g['id']}") + "  # all users"
        if g.get("consentType") == "AllPrincipals" else
        f"az rest --method DELETE --url {GRAPH_API}/oauth2PermissionGrants/{g['id']}  # user {quiet(str(g.get('principalId')))}"
        for g in grants[:_LISTED]
    ]
    if nameless:
        lines.append(f"# {nameless} more came without an id: read them again with {read}")
    if len(grants) > _LISTED:
        lines.append(
            f"# ...and {len(grants) - _LISTED} more. List them: {read}"
        )
    lines += [
        *_ISSUED_TOKENS,
        "# To stop every sign-in of this app in the tenant at once instead:",
        _hold(f"az ad sp update --id {entity.entity_id} --set accountEnabled=false"),
    ]
    return "\n".join(lines)


def _consent_evidence(path: _ConsentPath, **extra: Any) -> dict[str, Any]:
    return {
        "all_users": path.all_users,
        "user_count": len(path.users),
        "user_ids": path.users[:_LISTED],
        "scopes_for_all_users": path.for_all,
        **extra,
        "grant_ids": [g["id"] for g in path.grants if g.get("id")][:_LISTED],
    }


@rule(
    "NHI-AGENT-006", FindingCategory.AI_AGENT_GOVERNANCE, requires="delegated_grants",
    title="AI client with delegated read and send",
    action="Revoke the consent, or split reading and sending across separate apps",
    owasp=("NHI5:2025", "ASI01:2026", "ASI02:2026"),
)
def agent_delegated_exfiltration_path(ctx: RuleContext) -> list[SecurityFinding]:
    out = []
    for entity in _agents(ctx):
        path = _consent_path(ctx, entity, lambda s: all(_read_and_send(s)), lambda _s: True)
        if not path:
            continue
        each = [_read_and_send(scopes) for scopes in path.held]
        reads, egress = (sorted({s for way in each for s in way[i]}) for i in (0, 1))
        # again, for the consents that carry one of them: only those are to revoke
        path = _consent_path(ctx, entity, lambda s: all(_read_and_send(s)), {*reads, *egress}.__contains__) or path
        external = entity.raw_metadata.get("is_external_app") is True
        admins = _admins(ctx, path)
        severity = Severity.HIGH if path.all_users else Severity.MEDIUM
        out.append(ctx.finding(
            entity, "NHI-AGENT-006",
            category=FindingCategory.AI_AGENT_GOVERNANCE,
            severity=_RAISE.get(severity, severity) if admins else severity,
            title="AI client can read users' data and send it out on their behalf",
            description=(
                f"AI client '{entity.display_name}' holds delegated permissions that combine reading data "
                f"({_named(reads)}) with an egress channel ({_named(egress)}), consented {_who(path)}."
            ),
            attack_path_context=(
                "Indirect prompt injection: a mail or document with hidden instructions reaches the agent while it "
                f"acts for a user; {_way_out(path.held)}. Each "
                "consenting user is one such path, limited to what that user can access."
                + (" The app is disabled, so Microsoft issues it no new tokens: the path opens again when someone enables it."
                   if not entity.is_enabled else "")
                + (" The app is published by another organization, so the data also passes through a third party."
                   if external else "")
                + _admin_sentence(admins)
            ),
            remediation_cli=_revoke_grants(entity, path.grants),
            evidence=_consent_evidence(path, read_scopes=reads, egress_scopes=egress, external_app=external,
                                       admin_consenters=admins),
        ))
    return out


@rule(
    "NHI-AGENT-008", FindingCategory.AI_AGENT_GOVERNANCE, requires="delegated_grants",
    title="AI client with persistent delegated access",
    action="Revoke the consent and require admin approval for AI apps",
    owasp=("NHI7:2025", "ASI03:2026"),
)
def agent_persistent_delegated_access(ctx: RuleContext) -> list[SecurityFinding]:
    """offline_access does not have to be in the consent. Microsoft: "If any delegated permission is granted, offline_access is
    implicitly granted" (https://learn.microsoft.com/entra/identity-platform/scopes-oidc). An app asks for it when a user signs in,
    so whether it holds a refresh token is not known from here: the finding says it can."""
    out = []
    for entity in _agents(ctx):
        path = _consent_path(ctx, entity, lambda s: any(map(_opens_data, s)), _opens_data)
        if not path:
            continue
        scopes = sorted(filter(_opens_data, path.scopes))
        written = "offline_access" in path.scopes
        external = entity.raw_metadata.get("is_external_app") is True
        admins = _admins(ctx, path)
        severity = Severity.HIGH if path.all_users or external or entity.is_orphaned else Severity.MEDIUM
        out.append(ctx.finding(
            entity, "NHI-AGENT-008",
            category=FindingCategory.AI_AGENT_GOVERNANCE,
            severity=_RAISE.get(severity, severity) if admins else severity,
            title="AI client can keep acting for users while they are offline",
            description=(
                f"AI client '{entity.display_name}' holds delegated permissions that open users' data or act for them "
                f"({_named(scopes)}), consented {_who(path)}. "
                + ("It can keep renewing its tokens and act for those users while they are not signed in: " if entity.is_enabled else
                   "The app is disabled, so its tokens cannot be renewed until someone enables it. From then on it can act for those "
                   "users while they are not signed in: ")
                + ("offline_access is among the consented permissions." if written else
                   "offline_access is not among the consented permissions, but Microsoft grants it implicitly with any of them.")
            ),
            attack_path_context=(
                "A refresh token renews the access until it expires or is revoked, and for most apps each use makes it last longer. "
                "Whoever takes it, with the app's own credentials where it has any, from the agent's runtime, from the user's "
                "device or from a compromised vendor, acts with each "
                "user's rights without the user. Whether the agent holds such tokens is not known from here."
                + (" The administrative permissions among these give only what each user's own rights allow."
                   if any(map(_ADMIN_POWER.fullmatch, scopes)) else "")
                + (" While the app is disabled no token can be renewed." if not entity.is_enabled else "")
                + (" The app is published by another organization." if external else "")
                + (" The app has no owner, so no one reviews these consents." if entity.is_orphaned else "")
                + _admin_sentence(admins)
            ),
            remediation_cli=(
                _revoke_grants(entity, path.grants)
                + "\n# Then require admin approval for new consents: Entra admin center, Enterprise apps, Consent "
                  "and permissions."
            ),
            evidence=_consent_evidence(path, scopes=[*(["offline_access"] if written else []), *scopes],
                                       offline_access_consented=written, external_app=external,
                                       orphaned=entity.is_orphaned, admin_consenters=admins),
        ))
    return out


# Attack chains join the facts above across identities; their rules register on import, after every other rule.
from . import chains  # noqa: E402,F401
