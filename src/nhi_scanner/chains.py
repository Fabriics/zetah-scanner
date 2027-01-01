"""Attack chains: from a door an attacker can open, across identities, to tenant takeover or tenant-wide data.

A rule sees one identity at a time. A chain joins them: a pull request that signs in as a pipeline, the pipeline that
controls the resource behind a managed identity, the managed identity that owns the subscription. Each identity may
look acceptable on its own; the path through them is not.

The engine is facts plus rules, in the style of Datalog, with the depth as a parameter:

    door(X, how)           an attacker can act as X, or steer X (an AI agent that reads mail and documents)
    controls(X, Y, how)    whoever acts as X can obtain a token for Y
    goal(Y, what)          a token for Y is tenant takeover, Azure takeover or tenant-wide data

    reaches(Y, G, 0)    :- goal(Y, G).
    reaches(X, G, n+1)  :- controls(X, Y, _), reaches(Y, G, n), n + 1 <= max_hops.
    chain(D, G)         :- door(D, _), reaches(D, G, n), n >= 1.

It is evaluated backwards from the goals, a breadth-first search on reversed links, so every identity is reached once
for each goal. Azure links are not stored pair by pair: the search finds who controls a managed identity by looking up
the scopes above its resource in an index of role assignments, so a pipeline with Contributor on a subscription of
thousands of functions costs one entry, not thousands. A new kind of door, link or goal is a new fact builder here;
the search does not change.

Only chains that cross at least two identities are reported: an identity that is both a door and a goal is already
the finding of its own rule (NHI-SEC-006, NHI-PERM-001, NHI-AGENT-003 and the others). Every step cites the read
that proves it. A door is proven to exist, never to have been used. A step that rests on something the data does not
show is marked as not proven and says what would have to be true; a chain with such a step is reported as possible,
one severity lower.

A finding tells one chain, and lists the other roads: the ones still open once the link it says to remove is gone. There
is one for each first link and goal, because the first link is where a chain is cut: removing them all closes the identity.
Two chains that share the first link and the goal, and part later, are told once.

Role assignments at management-group scope are not followed down to the subscriptions under them (the hierarchy
is not read): chains through them are missed, never invented. The same holds for the blueprint of Entra Agent ID, whose
credentials act for the agents created from it: that link is not followed yet. Those gaps hold for every scan; reads that were
missing in this scan are named in each finding.

Facts come from fields Microsoft sets: an app cannot make itself a managed identity, and a scope only covers a
resource at a path boundary. The one exception is that an identity is an AI agent: when Microsoft does not say so
(Entra Agent ID), it is inferred from names and tags its owners choose, and a door that rests on it is not proven.
Tenant text never reaches a command line: commands are built from ids in the shape Microsoft gives them.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

from .commands import CONTROL, is_safe_live
from .intake import subject_lost
from .models import EntityType, FindingCategory, NHIEntity, SecurityFinding, Severity
from .snapshot import (
    EXCHANGE_ONLINE_APP_ID, SHAREPOINT_ONLINE_APP_ID, SRC_APPLICATIONS, SRC_AZURE_RBAC, SRC_DIRECTORY_ROLES,
    SRC_FEDERATED_APPS, SRC_FEDERATED_MI, SRC_GRAPH_PERMISSIONS, SRC_RESOURCE_PERMISSIONS, SRC_SERVICE_PRINCIPALS,
    credential_metadata,
)
from . import recheck
from . import rules as r
from .recheck import Recheck

# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

# Doors, most realistic first: the order decides which door a chain is told from when an identity has several.
AGENT_INPUT = "agent_input"  # anyone who can send a mail or share a document the agent reads
FOREIGN_ISSUER = "foreign_issuer"  # whoever controls an address that imitates GitHub's issuer
GITHUB_ACTIONS = "github_actions"  # anyone who can run a workflow the federated credential trusts
THIRD_PARTY = "third_party"  # a breach at the vendor that publishes the app
CLIENT_SECRET = "client_secret"  # a client secret that leaks

# Links
OWNS = "owns"  # Application.ReadWrite.OwnedBy plus ownership: add a credential to the owned app and sign in as it
AZURE_CONTROL = "azure_control"  # Owner, Contributor or User Access Administrator over the resource of a managed identity

# Goals
TENANT_TAKEOVER = "tenant_takeover"
AZURE_TAKEOVER = "azure_takeover"
TENANT_DATA = "tenant_data"
# Each goal is searched on its own, so an identity that already holds one (Owner of a subscription) still leads to
# another (tenant takeover through a managed identity under it). NHI-CHAIN-001 tells the tenant one first.
GOALS = (TENANT_TAKEOVER, AZURE_TAKEOVER, TENANT_DATA)
TAKEOVERS = (TENANT_TAKEOVER, AZURE_TAKEOVER)  # the goals of NHI-CHAIN-001

# What an AI agent reads that a stranger can write: mail, files, sites, chats. Reading them is what makes it steerable.
UNTRUSTED_INPUT_PERMISSIONS = frozenset(r.AGENT_BROAD_READ_PERMISSIONS)
# Channels a steered agent can send something out with, without anyone holding its token.
EGRESS_PERMISSIONS = r.APP_SEND_PERMISSIONS
OWNED_BY_PERMISSION = "Application.ReadWrite.OwnedBy"
# Agent signals Microsoft sets; any other signal (a name, a tag) is chosen by the identity's owners.
_AGENT_SIGNALS_FROM_MICROSOFT = {"entra_agent_id", "entra_agent_blueprint"}
# Azure roles that let a principal run code as, or mint tokens for, a managed identity under its scope.
# User Access Administrator first grants itself Contributor. Narrower roles that can do the same on one kind of
# resource (Website Contributor, Virtual Machine Contributor, Managed Identity Contributor) are not followed yet:
# chains through them are missed, never invented.
AZURE_CONTROL_ROLES = frozenset({"Owner", "Contributor", "User Access Administrator"})
# A system-assigned identity is reached by running code on its resource, so only resources that run code count: a
# storage account or a key vault with its own identity is not a way in. User-assigned identities are reached through
# their own federated credentials, whatever they are attached to.
CODE_RESOURCE_TYPES = frozenset({
    "microsoft.web/sites", "microsoft.compute/virtualmachines", "microsoft.compute/virtualmachinescalesets",
    "microsoft.containerinstance/containergroups", "microsoft.app/containerapps", "microsoft.app/jobs",
    "microsoft.logic/workflows", "microsoft.automation/automationaccounts",
})
# Tenant-wide data: Graph application permissions, and the same reach on Exchange Online and SharePoint Online.
DATA_PERMISSIONS = frozenset(r.AGENT_BROAD_READ_PERMISSIONS)
DATA_RESOURCE_PERMISSIONS: dict[str, frozenset[str]] = {
    EXCHANGE_ONLINE_APP_ID: frozenset({"full_access_as_app", "Mail.Read", "Mail.ReadWrite"}),
    SHAREPOINT_ONLINE_APP_ID: frozenset({"Sites.FullControl.All", "Sites.ReadWrite.All", "Sites.Read.All"}),
}
# Azure scopes whose Owner or User Access Administrator holds a whole subscription or more.
_TAKEOVER_LEVELS = {"root", "management_group", "subscription"}

# The other roads of a finding: how many are written out in full (the total is always given), and how many links a scan may
# look at to find a way around an identity that the shortest way passes through twice.
MAX_OTHER_ROADS = 10
DETOUR_BUDGET = 200_000

# Ids go into commands only in the shape Microsoft gives them (never starting with "-", which az would read as an
# option); anything else leaves the step without a command.
_OBJECT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
_ARM_ID = re.compile(r"/[A-Za-z0-9/._-]{1,1024}")


def _ids_ok(*ids: object) -> bool:
    return all(isinstance(i, str) and _OBJECT_ID.fullmatch(i) for i in ids)


def _condition_unknown(ra: dict[str, Any], goal: bool = False) -> Optional[str]:
    """Why a role that grants roles may be narrower than its name says; None when the read shows no condition."""
    what = "the roles that take over the subscription" if goal else "a role that reaches the next step"
    if "condition" not in ra:
        return f"no condition on the role assignment stops it granting {what}: conditions were not read"
    if ra["condition"]:
        return f"the condition on the role assignment still lets it grant {what}: check the condition"
    return None


def _scope_key(scope: object) -> str:
    return str(scope or "").lower().rstrip("/")


def _scopes_above(resource_id: str) -> Iterator[str]:
    """The resource and every scope above it, root first, in the form ``_scope_key`` gives."""
    parts = _scope_key(resource_id).split("/")
    for k in range(1, len(parts) + 1):
        yield "/".join(parts[:k])


def _runs_code(resource_id: str) -> bool:
    parts = _scope_key(resource_id).split("/")
    if "providers" not in parts:
        return False
    i = len(parts) - 1 - parts[::-1].index("providers")
    return len(parts) >= i + 4 and f"{parts[i + 1]}/{parts[i + 2]}" in CODE_RESOURCE_TYPES


@dataclass(frozen=True)
class Proof:
    source: str  # the read, as the identity record cites it
    item: str  # what that read returned, in one line
    recheck: Optional[Recheck] = None  # the call that shows it again; None when an id is not in Microsoft's shape


@dataclass(frozen=True)
class Step:
    kind: str  # "door" | "control" | "goal"
    how: str  # one of the constants above
    identity_id: str
    text: str
    proofs: tuple[Proof, ...]
    to_id: Optional[str] = None  # links only: the identity whose token is obtained
    proven: bool = True  # False when the step rests on something the data does not show
    assumption: Optional[str] = None  # what has to be true: the attacker's starting point, or what is not shown
    fix: Optional[str] = None  # the az command that removes this step alone
    fix_text: Optional[str] = None
    consequence: Optional[str] = None  # what the fix takes away from the identity that holds the link


@dataclass
class _Facts:
    nodes: dict[str, NHIEntity] = field(default_factory=dict)
    doors: dict[str, list[Step]] = field(default_factory=dict)  # identity -> doors, most realistic first
    owns_out: dict[str, list[Step]] = field(default_factory=lambda: defaultdict(list))  # holder -> ownership links
    owns_in: dict[str, list[Step]] = field(default_factory=lambda: defaultdict(list))  # owned -> ownership links
    # Azure: scope -> [(holder, role assignment)], and each reachable managed identity -> its resource
    control_at: dict[str, list[tuple[str, dict[str, Any]]]] = field(default_factory=lambda: defaultdict(list))
    managed: dict[str, str] = field(default_factory=dict)
    under: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))  # scope -> managed identities below
    goals: dict[str, dict[str, Step]] = field(default_factory=lambda: defaultdict(dict))  # identity -> goal -> step


# --------------------------------------------------------------------------- #
# Facts
# --------------------------------------------------------------------------- #


def _graph_assignments(ctx: r.RuleContext, sp_id: str, names: frozenset[str] | set[str]) -> list[dict[str, str]]:
    return sorted((p for p in ctx.graph_perms.get(sp_id, []) if p["permission"] in names),
                  key=lambda p: (p["permission"], p["assignment_id"]))


def _perm_proofs(ctx: r.RuleContext, sp_id: str, assignments: list[dict[str, str]]) -> tuple[Proof, ...]:
    return tuple(Proof(SRC_GRAPH_PERMISSIONS, f"application permission {p['permission']} (assignment {p['assignment_id']})",
                       recheck.app_permission(sp_id, p["assignment_id"], ctx.app_role_ids.get(p["assignment_id"]))) for p in assignments)


def _nodes(ctx: r.RuleContext) -> dict[str, NHIEntity]:
    """Identities that sign in with a token: service principals, managed identities and agents, enabled only."""
    kinds = (EntityType.SERVICE_PRINCIPAL, EntityType.MANAGED_IDENTITY, EntityType.AI_AGENT)
    return {e.entity_id: e for e in ctx.inv.entities
            if e.entity_type in kinds and e.entity_id in ctx.inv.sp_by_id and e.is_enabled}


def _doors(ctx: r.RuleContext, e: NHIEntity) -> list[Step]:
    out: list[Step] = []
    sp = ctx.inv.sp_by_id[e.entity_id]
    app = ctx.inv.app_by_app_id.get(e.app_id) if e.app_id else None

    if e.entity_type is EntityType.AI_AGENT:
        reads = _graph_assignments(ctx, e.entity_id, UNTRUSTED_INPUT_PERMISSIONS)
        if reads:
            signals = list(e.raw_metadata.get("agent_classification_signals") or [])
            by_microsoft = bool(_AGENT_SIGNALS_FROM_MICROSOFT & set(signals))
            names = sorted({p["permission"] for p in reads})
            assumption = "the agent follows instructions found in the content it reads (prompt injection)"
            if not by_microsoft:
                assumption += ("; and it is an AI agent at all: Microsoft does not say so, it is inferred from its "
                               "name or tags, which its owners choose")
            out.append(Step(
                "door", AGENT_INPUT, e.entity_id,
                f"'{e.display_name}' is an AI agent that reads mail, files or chats ({', '.join(names)}): anyone "
                "who can mail or share with the tenant could give it instructions in a crafted message or document",
                _perm_proofs(ctx, e.entity_id, reads) + (Proof(
                    SRC_SERVICE_PRINCIPALS, "classified as an AI agent: " + ", ".join(signals),
                    recheck.object_fields("servicePrincipals", e.entity_id, "id,displayName,servicePrincipalType,tags")),),
                proven=by_microsoft, assumption=assumption,
            ))

    def credential_check(src: str, f: dict[str, Any]) -> Optional[Recheck]:
        return (recheck.app_federated(app["id"], f.get("id")) if src == SRC_FEDERATED_APPS and app
                else recheck.identity_federated(e.raw_metadata.get("azure_resource_id"), f.get("name")))

    federated: list[tuple[str, dict[str, Any]]] = []
    if app and ctx.snap.app_federated_credentials is not None:
        federated += [(SRC_FEDERATED_APPS, f) for f in ctx.snap.app_federated_credentials.get(app["id"], [])]
    if ctx.snap.mi_federated_credentials is not None:
        federated += [(SRC_FEDERATED_MI, f) for f in ctx.snap.mi_federated_credentials.get(e.entity_id, [])]
    fakes = [(src, f) for src, f in federated if r.imitates_github(f.get("issuer"))]
    if fakes:  # its owner writes the subject too, so no subject makes it narrower
        out.append(Step(
            "door", FOREIGN_ISSUER, e.entity_id,
            f"'{e.display_name}' trusts tokens that are not GitHub's: {r.imitation_text(fakes[0][1]['issuer'])}",
            tuple(Proof(s, f"federated credential {x.get('name') or x.get('id')}: issuer {x['issuer']}", credential_check(s, x))
                  for s, x in fakes),
            assumption="whoever controls that address is hostile, or is breached",
        ))
    loose = []
    for src, f in federated:
        if not r.is_github_issuer(f.get("issuer")):
            continue
        risk = r.github_trust_risk(f)
        if risk and risk[0] is Severity.HIGH:
            loose.append((src, f, risk[1]))
    # a subject Graph returns, on an issuer written as GitHub writes it, proves the door; prefer it
    loose.sort(key=lambda t: (not t[1].get("subject"), not r.github_issuer_as_written(t[1]["issuer"])))
    if loose:
        src, f, why = loose[0]
        unknown = not f.get("subject")
        odd_issuer = not r.github_issuer_as_written(f["issuer"])
        out.append(Step(
            "door", GITHUB_ACTIONS, e.entity_id,
            f"GitHub Actions can sign in as '{e.display_name}': {why}",
            # of a lost subject the proof is the issuer, in the words of the proofs above: who reads them knows no other form
            tuple(Proof(s, f"federated credential {x.get('name') or x.get('id')}: "
                           + (f"issuer {x['issuer']}" if subject_lost(x) else
                              f"subject {x.get('subject') or '(flexible, not returned by Graph)'}"), credential_check(s, x))
                  for s, x, _ in loose),
            proven=not unknown and not odd_issuer,
            assumption=("the attacker can run a workflow the credential trusts: write access to the repository, or "
                        "pull requests from forks given write tokens"
                        + ("" if not unknown else "; and its subject, which could not be read, admits such a workflow"
                           if subject_lost(f) else
                           "; and the matching expression, not returned by Graph v1.0, admits such a workflow")
                        + ("; and Entra accepts GitHub's token although the issuer is not written as GitHub writes it"
                           if odd_issuer else "")),
        ))

    if e.raw_metadata.get("is_external_app") and not e.raw_metadata.get("is_microsoft_first_party"):
        out.append(Step(
            "door", THIRD_PARTY, e.entity_id,
            f"'{e.display_name}' is published by another organization: its credentials live in the vendor's tenant",
            (Proof(SRC_SERVICE_PRINCIPALS, f"appOwnerOrganizationId {e.raw_metadata.get('appOwnerOrganizationId')}",
                   recheck.object_fields("servicePrincipals", e.entity_id, "id,appOwnerOrganizationId")),),
            assumption="the vendor, or its app, is breached",
        ))

    secrets = []
    for obj, src, where in ((app, SRC_APPLICATIONS, "applications"), (sp, SRC_SERVICE_PRINCIPALS, "servicePrincipals")):
        if obj:
            check = recheck.object_fields(where, obj.get("id"), "id,appId,passwordCredentials")
            secrets += [(src, c, check) for c in r._active(credential_metadata(obj), ctx.now) if c["kind"] == "client_secret"]
    if secrets:
        out.append(Step(
            "door", CLIENT_SECRET, e.entity_id,
            f"'{e.display_name}' signs in with {len(secrets)} client secret(s): whoever holds one acts as it",
            tuple(Proof(src, f"client secret {c['key_id']}, valid until {r._iso(c['end']) or 'no end date'}", check)
                  for src, c, check in secrets),
            assumption="a secret leaks, from a repository, a pipeline log, a laptop or a configuration file",
        ))
    return out


def _sp_lock(ctx: r.RuleContext, target: NHIEntity) -> Optional[bool]:
    """Whether the app instance property lock stops new sign-in credentials on this service principal; None if unknown.

    The lock is set on the application, so for another organization's app it is never visible from this tenant.
    """
    app = ctx.inv.app_by_app_id.get(target.app_id) if target.app_id else None
    if not app or "servicePrincipalLockConfiguration" not in app:
        return None
    lock = app.get("servicePrincipalLockConfiguration")
    if lock is None:
        return False  # read, and the app has no lock configured
    if not isinstance(lock, dict) or lock.get("isEnabled") is None:
        return None
    return bool(lock.get("isEnabled") and (lock.get("allProperties") or lock.get("credentialsWithUsageVerify")))


def _ownership(ctx: r.RuleContext, facts: _Facts) -> None:
    owned: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for kind, objs in (("application", ctx.snap.applications), ("service_principal", ctx.snap.service_principals)):
        for obj in objs:
            for o in obj.get("owners") or []:
                if isinstance(o, dict) and str(o.get("@odata.type", "")).lower().endswith("serviceprincipal") \
                        and isinstance(o.get("id"), str) and o["id"] in facts.nodes:
                    owned[o["id"]].append((kind, obj))

    for x_id in sorted(owned):
        owned_by = _graph_assignments(ctx, x_id, {OWNED_BY_PERMISSION})
        if not owned_by:
            continue  # an owner without a Graph permission cannot call Graph to add the credential
        x = facts.nodes[x_id]
        for kind, obj in sorted(owned[x_id], key=lambda t: (t[0], str(t[1].get("id", "")))):
            target = ctx.inv.sp_entity_by_app_id.get(obj.get("appId")) if kind == "application" else facts.nodes.get(obj.get("id"))
            if target is None or target.entity_id not in facts.nodes or target.entity_id == x_id:
                continue
            proven, assumption = True, None
            if kind == "application":
                owner_proof = Proof(SRC_APPLICATIONS, f"owner of application {obj.get('appId')}",
                                    recheck.owners("applications", obj.get("id"), x_id))
                fix = (f"az ad app owner remove --id {obj.get('appId')} --owner-object-id {x_id}"
                       if _ids_ok(obj.get("appId"), x_id) else None)
            else:
                if r._is_managed_identity(target):
                    continue  # Microsoft manages a managed identity's credentials; owners do not add them (not followed)
                lock = _sp_lock(ctx, target)
                if lock:
                    continue  # the app instance lock refuses new credentials on this service principal
                if lock is None:
                    proven, assumption = False, "the app instance property lock is off for this app (not read)"
                owner_proof = Proof(SRC_SERVICE_PRINCIPALS, f"owner of service principal {target.entity_id}",
                                    recheck.owners("servicePrincipals", target.entity_id, x_id))
                fix = (f"az rest --method DELETE --url '{r.GRAPH_API}/servicePrincipals/{target.entity_id}/owners/{x_id}/$ref'"
                       if _ids_ok(target.entity_id, x_id) else None)
            step = Step(
                "control", OWNS, x_id,
                f"'{x.display_name}' owns '{target.display_name}' and holds {OWNED_BY_PERMISSION}: it can add a "
                f"credential to it and sign in as it",
                _perm_proofs(ctx, x_id, owned_by) + (owner_proof,),
                to_id=target.entity_id, proven=proven, assumption=assumption, fix=fix,
                fix_text=f"remove '{x.display_name}' from the owners of '{target.display_name}'",
                consequence=(f"'{x.display_name}' can no longer update, rotate the credentials of or delete "
                             f"'{target.display_name}': if that is its job, give it to another identity, and check "
                             f"'{target.display_name}' keeps an owner"),
            )
            facts.owns_out[x_id].append(step)
            facts.owns_in[target.entity_id].append(step)


def _azure(ctx: r.RuleContext, facts: _Facts) -> None:
    for y in facts.nodes.values():
        resource = str(y.raw_metadata.get("azure_resource_id") or "")
        if not r._is_managed_identity(y) or not resource.startswith("/subscriptions/"):
            continue
        if y.raw_metadata.get("managed_identity_kind") == "user_assigned" or _runs_code(resource):
            facts.managed[y.entity_id] = resource
            for scope in _scopes_above(resource):
                facts.under[scope].append(y.entity_id)
    if not facts.managed:
        return
    for x_id in sorted(facts.nodes):
        for ra in sorted(ctx.azure_roles.get(x_id, []), key=lambda a: str(a["id"])):
            if ra["roleName"] in AZURE_CONTROL_ROLES:
                facts.control_at[_scope_key(ra["scope"])].append((x_id, ra))


def _azure_step(ctx: r.RuleContext, facts: _Facts, x_id: str, ra: dict[str, Any], y_id: str) -> Step:
    x, y = facts.nodes[x_id], facts.nodes[y_id]
    resource = facts.managed[y_id]
    user_assigned = y.raw_metadata.get("managed_identity_kind") == "user_assigned"
    route = ("add a federated credential to it, or attach it to a resource it creates, and get its tokens"
             if user_assigned else "run its own code on that resource and get its tokens")
    uaa = ra["roleName"] == "User Access Administrator"
    return Step(
        "control", AZURE_CONTROL, x_id,
        f"'{x.display_name}' holds {ra['roleName']} over the resource of the managed identity '{y.display_name}': "
        f"it can {'grant itself Contributor, then ' if uaa else ''}{route}",
        (Proof(SRC_AZURE_RBAC, f"{ra['roleName']} on {ra['scope']} (assignment {ra['id']})", recheck.azure_role(ra["id"], x_id)),
         Proof(SRC_SERVICE_PRINCIPALS, f"managed identity of {resource}",
               recheck.object_fields("servicePrincipals", y_id, "id,alternativeNames"))),
        to_id=y_id, proven=not (uaa and _condition_unknown(ra)),
        assumption=_condition_unknown(ra) if uaa else None,
        fix=f"az role assignment delete --ids {ra['id']}" if _ARM_ID.fullmatch(str(ra["id"])) else None,
        fix_text=f"remove {ra['roleName']} of '{x.display_name}' on {ra['scope']}",
        consequence=(f"'{x.display_name}' loses {ra['roleName']} on {ra['scope']}: if it deploys or manages resources "
                     f"there, give it the role only where it works, outside the resource of '{y.display_name}'"),
    )


def _azure_in(facts: _Facts, y_id: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """(holder, role assignment) for every Azure link into this managed identity, through the index of scopes."""
    resource = facts.managed.get(y_id)
    if resource:
        for scope in _scopes_above(resource):
            for x_id, ra in facts.control_at.get(scope, ()):
                if x_id != y_id:
                    yield x_id, ra


def _goals(ctx: r.RuleContext, facts: _Facts) -> None:
    for y_id in sorted(facts.nodes):
        y = facts.nodes[y_id]
        tier0 = _graph_assignments(ctx, y_id, set(r.TIER0_GRAPH_PERMISSIONS))
        roles = sorted((d for d in ctx.dir_roles.get(y_id, []) if d["severity"] is Severity.CRITICAL),
                       key=lambda d: d["assignment_id"])
        azure = sorted((a for a in ctx.azure_roles.get(y_id, [])
                        if a["roleName"] in r.AZURE_ACCESS_CONTROL_ROLES and a["level"] in _TAKEOVER_LEVELS),
                       key=lambda a: str(a["id"]))
        if tier0 or roles:
            what = sorted({p["permission"] for p in tier0}) + [d["role"] for d in roles]
            facts.goals[y_id][TENANT_TAKEOVER] = Step(
                "goal", TENANT_TAKEOVER, y_id,
                f"'{y.display_name}' can take over the tenant ({', '.join(what)})",
                _perm_proofs(ctx, y_id, tier0) + tuple(Proof(SRC_DIRECTORY_ROLES, f"{d['role']} (assignment {d['assignment_id']})",
                                                        recheck.directory_role(d["assignment_id"], y_id))
                                            for d in roles),
            )
        if azure:
            azure.sort(key=lambda a: _condition_unknown(a) is not None)  # an assignment read without a condition first
            why = _condition_unknown(azure[0], goal=True)
            facts.goals[y_id][AZURE_TAKEOVER] = Step(
                "goal", AZURE_TAKEOVER, y_id,
                f"'{y.display_name}' controls who can access Azure ({azure[0]['roleName']} on {azure[0]['scope']})",
                tuple(Proof(SRC_AZURE_RBAC, f"{a['roleName']} on {a['scope']} (assignment {a['id']})", recheck.azure_role(a["id"], y_id))
                      for a in azure),
                proven=why is None, assumption=why,
            )
        reads = _graph_assignments(ctx, y_id, DATA_PERMISSIONS)
        resource = sorted((p for p in ctx.resource_perms.get(y_id, [])
                           if p["permission"] in DATA_RESOURCE_PERMISSIONS.get(p["api_app_id"], frozenset())),
                          key=lambda p: (p["api_app_id"], p["permission"], p["assignment_id"]))
        if reads or resource:
            what = sorted({p["permission"] for p in reads} | {p["permission"] for p in resource})
            mail = any(w.startswith("Mail.") or w == "full_access_as_app" for w in what)
            facts.goals[y_id][TENANT_DATA] = Step(
                "goal", TENANT_DATA, y_id,
                f"'{y.display_name}' reads data across the whole tenant ({', '.join(what)})"
                + ("; an Exchange application access policy, not read here, can limit which mailboxes" if mail else ""),
                _perm_proofs(ctx, y_id, reads) + tuple(Proof(SRC_RESOURCE_PERMISSIONS,
                                                  f"application permission {p['permission']} on {p['api_app_id']} "
                                                  f"(assignment {p['assignment_id']})",
                                                  recheck.app_permission(y_id, p["assignment_id"], ctx.app_role_ids.get(p["assignment_id"]))) for p in resource),
            )


def build_facts(ctx: r.RuleContext) -> _Facts:
    facts = _Facts(nodes=_nodes(ctx))
    facts.doors = {x: d for x in sorted(facts.nodes) if (d := _doors(ctx, facts.nodes[x]))}
    _ownership(ctx, facts)
    _azure(ctx, facts)
    _goals(ctx, facts)
    return facts


# --------------------------------------------------------------------------- #
# Search
# --------------------------------------------------------------------------- #


def _azure_proven(ra: dict[str, Any]) -> bool:
    return not (ra["roleName"] == "User Access Administrator" and _condition_unknown(ra))


def _reaches(ctx: r.RuleContext, facts: _Facts, family: str, max_hops: int,
             proven_only: bool = False) -> tuple[dict[str, int], dict[str, Step], dict[str, bool]]:
    """reaches(X, goal, n): fewest links from each identity to the goal, the first of them, and whether the whole
    way from there is proven. Level by level, so that among equally short ways a proven one is kept. With
    proven_only, unproven goals and links are left out: a longer proven way is not hidden by a shorter possible one."""
    level = [y for y in sorted(facts.goals) if family in facts.goals[y]
             and (facts.goals[y][family].proven or not proven_only)]
    dist = {y: 0 for y in level}
    sure = {y: facts.goals[y][family].proven for y in level}
    nxt: dict[str, Step] = {}
    n = 0
    while level and n < max_hops:
        best: dict[str, tuple[tuple[bool, str, str, str], Any]] = {}
        for y in level:
            # candidates not reached yet; a step is built only for the one that is kept
            for st in facts.owns_in.get(y, ()):
                x = st.identity_id
                if x in dist or (proven_only and not st.proven):
                    continue
                key = (not (st.proven and sure[y]), OWNS, st.fix or st.text, y)
                if x not in best or key < best[x][0]:
                    best[x] = (key, st)
            for x, ra in _azure_in(facts, y):
                if x in dist or (proven_only and not _azure_proven(ra)):
                    continue
                key = (not (_azure_proven(ra) and sure[y]), AZURE_CONTROL, str(ra["id"]), y)
                if x not in best or key < best[x][0]:
                    best[x] = (key, ra)
        n += 1
        for x in sorted(best):
            (unsure, how, _, y), ref = best[x]
            dist[x], sure[x] = n, not unsure
            nxt[x] = ref if how == OWNS else _azure_step(ctx, facts, x, ref, y)
        level = sorted(best)
    return dist, nxt, sure


@dataclass(frozen=True)
class Chain:
    door: Step
    steps: tuple[Step, ...]  # door, links, goal
    other_doors: tuple[str, ...]

    @property
    def identities(self) -> list[str]:
        return [self.steps[0].identity_id] + [s.to_id for s in self.steps if s.kind == "control"]  # type: ignore[misc]

    @property
    def proven(self) -> bool:
        return all(s.proven for s in self.steps)


def _steered_links(ctx: r.RuleContext, facts: _Facts, x: str) -> list[tuple[str, str, Any]]:
    """(target, how, role assignment or ownership link) a steered agent can use without anyone holding its token.

    Only tuples: the step, with its text, is built for the one link a chain keeps.
    """
    out: list[tuple[str, str, Any]] = []
    for ra in sorted(ctx.azure_roles.get(x, []), key=lambda a: str(a["id"])):
        if ra["roleName"] in AZURE_CONTROL_ROLES:
            out += [(y_id, AZURE_CONTROL, ra) for y_id in facts.under.get(_scope_key(ra["scope"]), ()) if y_id != x]
    if _graph_assignments(ctx, x, EGRESS_PERMISSIONS):
        out += [(st.to_id, OWNS, st) for st in facts.owns_out.get(x, []) if st.to_id != x]  # type: ignore[misc]
    return out


def _steered_step(ctx: r.RuleContext, facts: _Facts, x: str, y: str, how: str, ref: Any) -> Step:
    """The link as a steered agent uses it. It relies on the agent's tools, which are not read."""
    if how == AZURE_CONTROL:
        st = _azure_step(ctx, facts, x, ref, y)
        return Step(st.kind, st.how, st.identity_id, st.text + "; the code it deploys sends the token out itself",
                    st.proofs, st.to_id, False,
                    "the agent's tools can call Azure Resource Manager with its token"
                    + (f"; {st.assumption}" if st.assumption else ""),
                    st.fix, st.fix_text, st.consequence)
    egress = _graph_assignments(ctx, x, EGRESS_PERMISSIONS)
    names = ", ".join(sorted({p["permission"] for p in egress}))
    return Step(ref.kind, ref.how, ref.identity_id, ref.text + f", then send the new credential out with {names}",
                ref.proofs + _perm_proofs(ctx, x, egress), ref.to_id, False,
                "the agent's tools can call Microsoft Graph with its token"
                + (f"; {ref.assumption}" if ref.assumption else ""),
                ref.fix, ref.fix_text, ref.consequence)


def _walk(facts: _Facts, family: str, door: Step, path: list[Step], here: str, dist: dict[str, int],
          nxt: dict[str, Step]) -> Chain:
    while dist[here] > 0:
        path.append(nxt[here])
        here = nxt[here].to_id  # type: ignore[assignment]
    return Chain(door, tuple([door, *path, facts.goals[here][family]]), ())


@dataclass
class _Search:
    """What the search for chains leaves for the search for the other roads."""
    facts: _Facts
    max_hops: int
    # goal -> what _reaches gives, with the proven links alone and with all of them
    ways: dict[str, dict[bool, tuple[dict[str, int], dict[str, Step], dict[str, bool]]]] = field(default_factory=dict)
    nearest: dict[tuple[str, str, bool], list[str]] = field(default_factory=dict)
    budget: int = DETOUR_BUDGET
    cut_short: bool = False  # a detour of the finding at hand was not searched to the end


def _told(found: list[Chain]) -> Chain:
    """One chain out of the same road seen from each door: a proven one first, then the most realistic door."""
    best = min(range(len(found)), key=lambda k: (not found[k].proven, k))
    return Chain(found[best].door, found[best].steps, tuple(f.door.how for k, f in enumerate(found) if k != best))


def find_chains(ctx: r.RuleContext) -> dict[str, dict[str, Chain]]:
    """Entry identity -> goal -> its shortest chain, told from a door that makes it proven if one does, else from
    the most realistic door. Cached on the context."""
    cached = ctx.cache.get("chains")
    if cached is not None:
        return cached
    facts = build_facts(ctx)
    max_hops = max(1, ctx.cfg.chain_max_hops)
    search = _Search(facts, max_hops)
    steered: dict[str, list[tuple[str, str, Any]]] = {}
    out: dict[str, dict[str, Chain]] = {}
    for family in GOALS:
        dist, nxt, sure = _reaches(ctx, facts, family, max_hops)
        p_dist, p_nxt, p_sure = _reaches(ctx, facts, family, max_hops, proven_only=True)
        search.ways[family] = {True: (p_dist, p_nxt, p_sure), False: (dist, nxt, sure)}
        for x, doors in facts.doors.items():
            found: list[Chain] = []
            for door in doors:
                # A door that opens straight onto a goal is one identity, already the finding of its own rule. A
                # steered agent is never its own goal here: nobody holds its token, so it always needs a link.
                if door.how == AGENT_INPUT:
                    if x not in steered:
                        steered[x] = _steered_links(ctx, facts, x)
                    firsts = [(dist[y], not sure[y], y, how, str(ref["id"]) if how == AZURE_CONTROL else ref.fix or "", ref)
                              for y, how, ref in steered[x] if dist.get(y, max_hops) <= max_hops - 1]
                    if not firsts:
                        continue
                    _, _, y, how, _, ref = min(firsts, key=lambda t: t[:5])
                    path = [_steered_step(ctx, facts, x, y, how, ref)]
                    found.append(_walk(facts, family, door, path, y, dist, nxt))
                    continue
                # a proven way if there is one, even longer; otherwise the shortest
                for d, n in ((p_dist, p_nxt), (dist, nxt)):
                    if 1 <= d.get(x, 0) <= max_hops:
                        found.append(_walk(facts, family, door, [], x, d, n))
                        break
            if found:
                out.setdefault(x, {})[family] = _told(found)
    ctx.cache["chains"] = out
    ctx.cache["chain_search"] = search
    return out


# --------------------------------------------------------------------------- #
# The other roads
# --------------------------------------------------------------------------- #


def _link_key(how: str, ref: Any) -> tuple[str, str]:
    """What is removed to cut a link: a role assignment, or one ownership (of an app, or of its service principal)."""
    if isinstance(ref, Step):
        ends = "(assignment " if how == AZURE_CONTROL else "owner of "
        return how, next(p.item for p in ref.proofs if (p.source == SRC_AZURE_RBAC if how == AZURE_CONTROL
                                                        else p.item.startswith(ends)))
    return how, f"{ref['roleName']} on {ref['scope']} (assignment {ref['id']})"


def _links_out(ctx: r.RuleContext, facts: _Facts, x: str) -> dict[tuple[str, str], Any]:
    """Every link that starts from an identity, by what removes it."""
    out: dict[tuple[str, str], Any] = {_link_key(OWNS, st): st for st in facts.owns_out.get(x, [])}
    for ra in ctx.azure_roles.get(x, []):
        if ra["roleName"] in AZURE_CONTROL_ROLES and _scope_key(ra["scope"]) in facts.under:
            out[_link_key(AZURE_CONTROL, ra)] = ra
    return out


def _targets(facts: _Facts, how: str, ref: Any) -> list[str]:
    return [ref.to_id] if how == OWNS else facts.under.get(_scope_key(ref["scope"]), [])


def _link_proven(how: str, ref: Any) -> bool:
    return ref.proven if how == OWNS else _azure_proven(ref)


def _detour(ctx: r.RuleContext, s: _Search, x: str, targets: list[str], family: str, proven_only: bool,
            ends_at_x: bool, back_by_owns: bool) -> Optional[list[tuple[str, str, Any, str]]]:
    """The shortest way from any of these identities to the goal that does not go through x, or with back_by_owns only on
    to what x owns: [(from, how, link, to)], with the first entry (None, None, None, start). Only for the few whose
    shortest way does: level by level, forward, leaving out what is too far from the goal even through x."""
    dist = s.ways[family][proven_only][0]
    limit = s.max_hops - 1
    came: dict[str, tuple[Any, Any, Any]] = {}

    def back(y: str) -> list[tuple[Any, Any, Any, str]]:
        path = []
        while True:
            z, how, ref = came[y]
            path.append((z, how, ref, y))
            if z is None:
                return path[::-1]
            y = z

    if s.budget < 0:
        s.cut_short = True
        return None
    level = []
    for y in sorted(set(targets) - {x}):
        s.budget -= 1
        if dist.get(y, limit + 1) <= limit:
            came[y] = (None, None, None)
            level.append(y)
    for n in range(limit + 1):
        for y in level:
            if dist[y] == 0 and (y != x or ends_at_x):
                return back(y)
        following = []
        for z in level if n < limit else ():
            for (how, _), ref in sorted(_links_out(ctx, s.facts, z).items(), key=lambda kv: kv[0]):
                if (proven_only and not _link_proven(how, ref)) or (z == x and how != OWNS):
                    continue
                for w in _targets(s.facts, how, ref):
                    s.budget -= 1
                    if s.budget < 0:
                        s.cut_short = True
                        return None
                    if w == x and ends_at_x and dist.get(x) == 0:
                        return back(z) + [(z, how, ref, x)]
                    if w not in came and (w != x or back_by_owns) and w != z and n + 1 + dist.get(w, limit + 1) <= limit:
                        came[w] = (z, how, ref)
                        following.append(w)
        level = following
    return None


def _onward(ctx: r.RuleContext, s: _Search, x: str, how: str, ref: Any, family: str, proven_only: bool,
            agent: bool, egress: bool, ends_at_x: bool = False) -> Optional[tuple[str, tuple[Step, ...]]]:
    """(next identity, links after it) of the shortest way to a goal that starts with this link and is still there when
    the other links of x are gone."""
    dist, nxt, sure = s.ways[family][proven_only]
    limit = s.max_hops - 1
    if how == OWNS:
        near = [ref.to_id]
    else:
        key = (_scope_key(ref["scope"]), family, proven_only)
        if key not in s.nearest:  # two are enough: one of them is not x
            s.nearest[key] = sorted(s.facts.under.get(key[0], []), key=lambda y: (dist.get(y, limit + 1), not sure.get(y), y))[:2]
        near = s.nearest[key]
    y = next((y for y in near if y != x), None)
    if y is None or dist.get(y, limit + 1) > limit:
        return None
    # Back through x and out by another of its links, the road falls with that link. Only a steered agent that cannot send a
    # credential out needs the way back: with a token for itself it uses what it owns. If a door already gives that token,
    # what it owns is a road of its own.
    back_by_owns = agent and not egress and all(d.how == AGENT_INPUT for d in s.facts.doors[x])
    links: list[Step] = []
    here = y
    while dist[here] > 0:
        links.append(nxt[here])
        here = nxt[here].to_id  # type: ignore[assignment]
    # a road that ends at x is one only when the caller says so: x may be a goal by a role that is to be removed
    if all(st.identity_id != x or (back_by_owns and st.how == OWNS) for st in links) and (ends_at_x or here != x):
        return y, tuple(links)
    way = _detour(ctx, s, x, _targets(s.facts, how, ref), family, proven_only, ends_at_x, back_by_owns)
    if way is None:
        return None
    return way[0][3], tuple(ln if h == OWNS else _azure_step(ctx, s.facts, z, ln, w) for z, h, ln, w in way[1:])


def _own_azure_roles(ctx: r.RuleContext, x: str, proven_only: bool) -> set[tuple[str, str]]:
    """The roles that make an identity a goal in Azure by itself, by what removes them."""
    return {_link_key(AZURE_CONTROL, ra) for ra in ctx.azure_roles.get(x, [])
            if ra["roleName"] in r.AZURE_ACCESS_CONTROL_ROLES and ra["level"] in _TAKEOVER_LEVELS
            and not (proven_only and _condition_unknown(ra))}


def other_roads(ctx: r.RuleContext, told: Chain,
                families: tuple[str, ...]) -> tuple[list[Chain], list[tuple[str, tuple[str, str]]], bool]:
    """The chains of the same identity that start with another link than the one that is told, or that reach another goal:
    (the ones to write out, (goal, first link) of all of them, whether the search was cut short).

    One road for each goal comes before the rest, another goal than the told one first: a long list hides none of them.
    """
    find_chains(ctx)
    s: _Search = ctx.cache["chain_search"]
    s.cut_short = False
    x = told.door.identity_id
    doors = s.facts.doors[x]
    token_doors = [d for d in doors if d.how != AGENT_INPUT]
    agent_doors = [d for d in doors if d.how == AGENT_INPUT]
    egress = bool(agent_doors) and bool(_graph_assignments(ctx, x, EGRESS_PERMISSIONS))
    door_proven = any(d.proven for d in token_doors)
    told_key = (told.steps[-1].how, _link_key(told.steps[1].how, told.steps[1]))
    links = _links_out(ctx, s.facts, x)

    ranked: list[tuple[Any, ...]] = []
    own = _own_azure_roles(ctx, x, False)
    # An identity that controls Azure by itself has no chain to it, unless the roles that give it that control are among the
    # links to remove. Then the roads to Azure that are left are to be told now. So Azure comes last, and again: its own
    # roads can add those roles, first the ones that give control for sure and then the ones that may.
    order = [g for g in families if g != AZURE_TAKEOVER] + [g for g in families if g == AZURE_TAKEOVER] * 3
    for n, family in enumerate(order):
        again = family in order[:n]
        to_remove = {told_key[1]} | {entry[0][3] for entry in ranked}
        is_goal = {p: s.ways[family][p][0].get(x) == 0 for p in (True, False)}
        if again and not is_goal[False]:
            break
        after = {p: is_goal[p] and family == AZURE_TAKEOVER and _own_azure_roles(ctx, x, p) <= to_remove for p in is_goal}
        for key, ref in links.items():
            if (family, key) == told_key or (again and key in to_remove):
                continue
            how, by_token, by_agent = key[0], None, None
            for proven_only in (True, False):
                if by_token or not token_doors or (proven_only and not _link_proven(how, ref)) \
                        or (is_goal[proven_only] and (not after[proven_only] or key in to_remove)):
                    continue
                by_token = _onward(ctx, s, x, how, ref, family, proven_only, False, egress)
            if agent_doors and not again and (how == AZURE_CONTROL or egress):
                # a steered agent that comes back to itself has arrived only if it controls Azure by itself: decided below
                late = family == AZURE_TAKEOVER and is_goal[False] and key not in own
                by_agent = _onward(ctx, s, x, how, ref, family, False, True, egress, not late)
            if not by_token and not by_agent:
                continue
            on = by_token or by_agent
            end = on[1][-1].to_id if on[1] else on[0]  # type: ignore[index]
            proven = bool(by_token) and door_proven and _link_proven(how, ref) and all(st.proven for st in on[1]) \
                and s.facts.goals[end][family].proven  # type: ignore[index]
            ranked.append(((not proven, families.index(family), len(on[1]), key), family, ref, by_token, by_agent))  # type: ignore[index]
    # ... and only if it still does once the links to remove are gone: otherwise that road falls with them
    if agent_doors and AZURE_TAKEOVER in families and s.ways[AZURE_TAKEOVER][False][0].get(x) == 0 \
            and not own <= {told_key[1]} | {entry[0][3] for entry in ranked}:
        have = {told_key} | {(entry[1], entry[0][3]) for entry in ranked}
        for key, ref in links.items():
            if (AZURE_TAKEOVER, key) not in have and (key[0] == AZURE_CONTROL or egress):
                on = _onward(ctx, s, x, key[0], ref, AZURE_TAKEOVER, False, True, egress, True)
                if on:
                    ranked.append(((True, families.index(AZURE_TAKEOVER), len(on[1]), key), AZURE_TAKEOVER, ref, None, on))
    ranked.sort(key=lambda t: t[0])
    first_of: dict[str, tuple[Any, ...]] = {}
    for entry in ranked:
        first_of.setdefault(entry[1], entry)
    shown = sorted(first_of.values(), key=lambda entry: entry[1] == told.steps[-1].how)
    shown = (shown + [entry for entry in ranked if entry not in shown])[:MAX_OTHER_ROADS]

    out = []
    for (_, _, _, (how, _)), family, ref, by_token, by_agent in shown:
        found = []
        for door in doors:
            on = by_agent if door.how == AGENT_INPUT else by_token
            if not on:
                continue
            y, rest = on
            if door.how == AGENT_INPUT:
                first = _steered_step(ctx, s.facts, x, y, how, ref)
            else:
                first = ref if how == OWNS else _azure_step(ctx, s.facts, x, ref, y)
            end = rest[-1].to_id if rest else y
            found.append(Chain(door, (door, first, *rest, s.facts.goals[end][family]), ()))  # type: ignore[index]
        out.append(_told(found))
    return out, [(entry[1], entry[0][3]) for entry in ranked], s.cut_short


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #

_DOOR_TITLE = {
    AGENT_INPUT: "a mail or document this AI agent reads",
    FOREIGN_ISSUER: "an issuer that imitates GitHub's",
    GITHUB_ACTIONS: "a GitHub Actions workflow",
    THIRD_PARTY: "a breach at this app's vendor",
    CLIENT_SECRET: "a leaked client secret",
}
_DOOR_SHORT = {AGENT_INPUT: "AI agent input", FOREIGN_ISSUER: "imitated GitHub", GITHUB_ACTIONS: "GitHub Actions",
               THIRD_PARTY: "vendor breach", CLIENT_SECRET: "leaked secret"}
_GOAL_TITLE = {
    TENANT_TAKEOVER: "tenant takeover",
    AZURE_TAKEOVER: "Azure subscription takeover",
    TENANT_DATA: "tenant-wide data",
}
_LOWER = {Severity.CRITICAL: Severity.HIGH, Severity.HIGH: Severity.MEDIUM}


def not_read(ctx: r.RuleContext) -> list[str]:
    """Reads that were missing or partial: chains through them cannot be seen, so "no other chain" is not proven."""
    snap = ctx.snap
    resource = snap.resource_app_role_assignments
    missing = {
        "agent_identities": False,  # never None: an unreadable list leaves agents out and is a partial read
        "owner_lists": False,  # the same: owners beyond the ones Graph returns with the object
        # the same: rows that came in a shape that cannot be used. Without the permissions the rules do not run at all
        "applications": False, "service_principals": False, "graph_permissions": False,
        "azure_role_assignments": snap.azure_role_assignments is None,
        "directory_roles": snap.directory_role_assignments is None,
        "app_federated_credentials": snap.app_federated_credentials is None,
        "mi_federated_credentials": snap.mi_federated_credentials is None,
        # one API that refused is enough: its permissions lead to tenant-wide data on their own
        "resource_permissions": resource is None or any(v is None for v in resource.values()),
    }
    return [k for k, v in missing.items() if v or k in snap.partial_reads]


def _one_line(text: str) -> str:
    """Tenant text in a comment line: nothing in it may end the line or reorder what the reader sees."""
    return CONTROL.sub("?", text)


def _step_evidence(ctx: r.RuleContext, s: Step) -> dict[str, Any]:
    out: dict[str, Any] = {
        "kind": s.kind, "how": s.how, "identity_id": s.identity_id,
        "identity_name": ctx.inv.by_id[s.identity_id].display_name, "text": s.text, "proven": s.proven,
        "proofs": [{"source": p.source, "read_at": r._iso(ctx.snap.read_time(p.source)), "item": p.item,
                    **({"recheck": p.recheck.evidence()} if p.recheck else {})} for p in s.proofs],
    }
    if s.to_id:
        out["to_id"] = s.to_id
        out["to_name"] = ctx.inv.by_id[s.to_id].display_name
    if s.assumption:
        out["assumption"] = s.assumption
    if s.fix and is_safe_live(s.fix):  # the same check as remediation_cli: evidence is no side channel
        out["fix"] = r._hold(s.fix)  # held as in remediation_cli: copying it from a screen removes nothing
    if s.consequence:
        out["consequence"] = s.consequence
    return out


def _cut(chain: Chain) -> Step:
    """Break it where one identity reaches the next: the smallest change that removes the path."""
    return next(s for s in chain.steps if s.kind == "control")


def _road_evidence(ctx: r.RuleContext, chain: Chain) -> dict[str, Any]:
    return {
        "door": chain.door.how,
        "goal": chain.steps[-1].how,
        "proven": chain.proven,
        "identities": chain.identities,
        "hops": sum(s.kind == "control" for s in chain.steps),
        "cut_step": chain.steps.index(_cut(chain)) + 1,  # counted from 1, as the steps are numbered in the text
        "other_doors": list(chain.other_doors),
        "steps": [_step_evidence(ctx, s) for s in chain.steps],
    }


def _how_to_cut(chain: Chain) -> list[str]:
    cut = _cut(chain)
    return [
        f"# What this changes: {_one_line(cut.consequence or '')}.",
        # held, like every command that takes something away: pasting the block must not stop a pipeline
        r._hold(cut.fix) if cut.fix else
        "# No command: an id in this step is not in the shape Microsoft gives it. Remove the link by hand.",
    ]


def _finding(ctx: r.RuleContext, rule_id: str, chain: Chain, goals: tuple[str, ...]) -> SecurityFinding:
    entry = ctx.inv.by_id[chain.door.identity_id]
    goal = chain.steps[-1]
    names = [ctx.inv.by_id[i].display_name for i in chain.identities]
    distinct = len(dict.fromkeys(chain.identities))  # a path may pass through the same identity twice
    door, target = _DOOR_TITLE[chain.door.how], _GOAL_TITLE[goal.how]
    severity = Severity.HIGH if goal.how == TENANT_DATA else Severity.CRITICAL
    if chain.proven:
        trust = "Every step below is read from the tenant; the door is proven to exist, not to have been used."
    else:
        unproven = [i for i, s in enumerate(chain.steps, 1) if not s.proven]
        trust = (f"This chain is possible, not proven: step{'s' if len(unproven) > 1 else ''} "
                 f"{', '.join(map(str, unproven))} rest{'' if len(unproven) > 1 else 's'} on what the tenant data does "
                 "not show (see each step). The other steps are read from the tenant.")
        severity = _LOWER.get(severity, severity)
    cut = _cut(chain)
    others, every_other, cut_short = other_roads(ctx, chain, goals)
    n_others = len(every_other)
    cut_key = _link_key(cut.how, cut)
    n_open = sum(key != cut_key for _, key in every_other)
    # the same change can close a road to another goal: only the others need one of their own
    to_cut: dict[tuple[str, str], Chain] = {}
    for o in others:
        if (key := _link_key(o.steps[1].how, o.steps[1])) != cut_key:
            to_cut.setdefault(key, o)
    also = ""
    if n_others:
        ends = " and ".join(_GOAL_TITLE[g] for g in goals if any(g == to for to, _ in every_other))
        also = (f" It is not the only one: {n_others} other road{'s' if n_others > 1 else ''} from the same identity "
                f"lead{'' if n_others > 1 else 's'} to {ends}"
                + (f"; the evidence describes {len(others)} of them" if n_others > len(others) else "")
                + (", through the same link." if not n_open else ", and removing the link of this one leaves "
                   + (f"{n_open} of them" if n_open < n_others else "them" if n_others > 1 else "it") + " open."))
    if cut_short:
        also += " There may be more roads: this scan did not search all of them."
    numbered = "\n".join(f"{i}. {s.text}" + (f" (assumes {s.assumption})" if s.assumption else "")
                         for i, s in enumerate(chain.steps, 1))
    return ctx.finding(
        entry, rule_id,
        category=FindingCategory.ATTACK_CHAIN,
        severity=severity,
        title=f"{'Attack chain' if chain.proven else 'Possible attack chain'}: {_DOOR_SHORT[chain.door.how]} to "
              f"{target} ({distinct} identities)",
        description=(
            f"Starting from {door}, an attacker reaches {target} through {' -> '.join(repr(n) for n in names)}. "
            f"No single identity on this path shows it: the chain only exists because their permissions connect. {trust}{also}"
        ),
        attack_path_context=numbered,
        remediation_cli="\n".join([
            *(["# First remove the trust that opens this chain, with the command of NHI-SEC-006 on the same identity: its issuer is not GitHub."]
              if chain.door.how == "foreign_issuer" else []),
            # tenant names only ever appear in comment lines, and nothing in them can start a new line
            f"# Break the chain at step {chain.steps.index(cut) + 1}: {_one_line(cut.fix_text or '')}.",
            "# Other links can join the same identities: scan again after the change.",
            *_how_to_cut(chain),
            *(line for o in to_cut.values() for line in (
                f"# Another road, to {_GOAL_TITLE[o.steps[-1].how]}, stays open: {_one_line(_cut(o).fix_text or '')}.",
                *_how_to_cut(o))),
            *([f"# {n_others - len(others)} more roads are not listed here."] if n_others > len(others) else []),
        ]),
        evidence={
            **_road_evidence(ctx, chain),
            "max_hops": max(1, ctx.cfg.chain_max_hops),
            "not_read": not_read(ctx),
            "other_roads": [_road_evidence(ctx, o) for o in others],
            "other_roads_count": n_others,  # all of them; the list holds MAX_OTHER_ROADS at most
            "other_roads_partial": cut_short,  # the search was cut short: there may be more
        },
    )


@r.rule(
    "NHI-CHAIN-001", FindingCategory.ATTACK_CHAIN, requires="graph_permissions",
    title="Attack chain to tenant or Azure takeover",
    action="Remove the link where one identity reaches the next, then scan again",
    owasp=("NHI5:2025",),
)
def chain_to_takeover(ctx: r.RuleContext) -> list[SecurityFinding]:
    out = []
    for _, c in sorted(find_chains(ctx).items()):
        found = [c[g] for g in TAKEOVERS if g in c]
        if found:  # a proven chain first, then the tenant before Azure
            out.append(_finding(ctx, "NHI-CHAIN-001", min(found, key=lambda ch: not ch.proven), TAKEOVERS))
    return out


@r.rule(
    "NHI-CHAIN-002", FindingCategory.ATTACK_CHAIN, requires="graph_permissions",
    title="Attack chain to tenant-wide data",
    action="Remove the link where one identity reaches the next, then scan again",
    owasp=("NHI5:2025",),
)
def chain_to_data(ctx: r.RuleContext) -> list[SecurityFinding]:
    return [_finding(ctx, "NHI-CHAIN-002", c[TENANT_DATA], (TENANT_DATA,)) for _, c in sorted(find_chains(ctx).items()) if TENANT_DATA in c]
