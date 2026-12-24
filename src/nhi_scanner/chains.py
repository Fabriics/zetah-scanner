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

A role on a management group is followed into the subscriptions whose own list of assignments shows it: the hierarchy
itself is not read. The blueprint of Entra Agent ID, whose credentials act for the agents created from it, is not
followed yet: those chains are missed, never invented. Deny assignments and resource locks are not read either: they
can stop a step that a role allows, and the step is not marked as not proven for that. Those gaps hold for every scan;
reads that were missing in this scan are named in each finding.

Facts come from fields Microsoft sets: an app cannot make itself a managed identity, and a scope only covers a
resource at a path boundary. The one exception is that an identity is an AI agent: when Microsoft does not say so
(Entra Agent ID), it is inferred from names and tags its owners choose, and a door that rests on it is not proven.
Tenant text never reaches a command line: commands are built only from ids in a form this file accepts.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

from .commands import CONTROL, is_safe_live
from .models import EntityType, FindingCategory, NHIEntity, SecurityFinding, Severity
from .snapshot import (
    EXCHANGE_ONLINE_APP_ID, SHAREPOINT_ONLINE_APP_ID, SRC_APPLICATIONS, SRC_AZURE_RBAC, SRC_DIRECTORY_ROLES,
    SRC_FEDERATED_APPS, SRC_FEDERATED_MI, SRC_GRAPH_PERMISSIONS, SRC_RESOURCE_PERMISSIONS, SRC_SERVICE_PRINCIPALS,
    credential_metadata, on_management_group,
)
from . import rules as r

# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

# Doors, most realistic first: the order decides which door a chain is told from when an identity has several.
AGENT_INPUT = "agent_input"  # anyone who can send a mail or share a document the agent reads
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

# What an AI agent reads that a stranger can write: mail, files, sites, chats. Reading them is what makes it steerable.
UNTRUSTED_INPUT_PERMISSIONS = frozenset(r.AGENT_BROAD_READ_PERMISSIONS)
# Channels a steered agent can send something out with, without anyone holding its token.
EGRESS_PERMISSIONS = frozenset({"Mail.Send", "Chat.ReadWrite.All", "ChannelMessage.Send"})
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

# Ids go into commands only in these forms (never starting with "-", which az would read as an option). They are narrower
# than what Microsoft allows, such as parentheses in a name: anything else leaves the step without a command.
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


def _covers(ctx: r.RuleContext, ra: dict[str, Any]) -> Optional[list[str]]:
    """The scopes below which this assignment holds, in the form ``_scope_key`` gives. A role on a management group
    holds in the subscriptions that listed it; None when the snapshot does not say which. Worked out once for each list
    of subscriptions: a group can hold thousands of them, and every role on it has the same ones."""
    if not on_management_group(ra["scope"]):
        return [_scope_key(ra["scope"])]
    listed = ra.get("listed_by")
    if not isinstance(listed, list) or not listed or not all(isinstance(s, str) for s in listed):
        return None
    known, key = ctx.cache.setdefault("azure_covers", {}), tuple(listed)
    if key not in known:
        known[key] = _subscription_scopes(key)
    return known[key]


def _subscription_scopes(ids: tuple[str, ...]) -> Optional[list[str]]:
    return sorted({_scope_key(f"/subscriptions/{s}") for s in ids}) if _ids_ok(*ids) else None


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


def _perm_proofs(assignments: list[dict[str, str]]) -> tuple[Proof, ...]:
    return tuple(Proof(SRC_GRAPH_PERMISSIONS, f"application permission {p['permission']} (assignment {p['assignment_id']})")
                 for p in assignments)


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
                _perm_proofs(reads) + (Proof(SRC_SERVICE_PRINCIPALS, "classified as an AI agent: " + ", ".join(signals)),),
                proven=by_microsoft, assumption=assumption,
            ))

    federated: list[tuple[str, dict[str, Any]]] = []
    if app and ctx.snap.app_federated_credentials is not None:
        federated += [(SRC_FEDERATED_APPS, f) for f in ctx.snap.app_federated_credentials.get(app["id"], [])]
    if ctx.snap.mi_federated_credentials is not None:
        federated += [(SRC_FEDERATED_MI, f) for f in ctx.snap.mi_federated_credentials.get(e.entity_id, [])]
    loose = []
    for src, f in federated:
        if not str(f.get("issuer") or "").startswith(r.GITHUB_ISSUER):
            continue
        risk = r.github_subject_risk(f.get("subject"))
        if risk and risk[0] is Severity.HIGH:
            loose.append((src, f, risk[1]))
    loose.sort(key=lambda t: not t[1].get("subject"))  # a subject Graph returns proves the door; prefer it
    if loose:
        src, f, why = loose[0]
        flexible = not f.get("subject")
        out.append(Step(
            "door", GITHUB_ACTIONS, e.entity_id,
            f"GitHub Actions can sign in as '{e.display_name}': {why}",
            tuple(Proof(s, f"federated credential {x.get('name') or x.get('id')}: subject "
                           f"{x.get('subject') or '(flexible, not returned by Graph)'}") for s, x, _ in loose),
            proven=not flexible,
            assumption=("the attacker can run a workflow the credential trusts: write access to the repository, or "
                        "pull requests from forks given write tokens"
                        + ("; and the matching expression, not returned by Graph v1.0, admits such a workflow"
                           if flexible else "")),
        ))

    if e.raw_metadata.get("is_external_app") and not e.raw_metadata.get("is_microsoft_first_party"):
        out.append(Step(
            "door", THIRD_PARTY, e.entity_id,
            f"'{e.display_name}' is published by another organization: its credentials live in the vendor's tenant",
            (Proof(SRC_SERVICE_PRINCIPALS, f"appOwnerOrganizationId {e.raw_metadata.get('appOwnerOrganizationId')}"),),
            assumption="the vendor, or its app, is breached",
        ))

    secrets = []
    for obj, src in ((app, SRC_APPLICATIONS), (sp, SRC_SERVICE_PRINCIPALS)):
        if obj:
            secrets += [(src, c) for c in r._active(credential_metadata(obj), ctx.now) if c["kind"] == "client_secret"]
    if secrets:
        out.append(Step(
            "door", CLIENT_SECRET, e.entity_id,
            f"'{e.display_name}' signs in with {len(secrets)} client secret(s): whoever holds one acts as it",
            tuple(Proof(src, f"client secret {c['key_id']}, valid until {r._iso(c['end']) or 'no end date'}")
                  for src, c in secrets),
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
                owner_proof = Proof(SRC_APPLICATIONS, f"owner of application {obj.get('appId')}")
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
                owner_proof = Proof(SRC_SERVICE_PRINCIPALS, f"owner of service principal {target.entity_id}")
                fix = (f"az rest --method DELETE --url '{r.GRAPH_API}/servicePrincipals/{target.entity_id}/owners/{x_id}/$ref'"
                       if _ids_ok(target.entity_id, x_id) else None)
            step = Step(
                "control", OWNS, x_id,
                f"'{x.display_name}' owns '{target.display_name}' and holds {OWNED_BY_PERMISSION}: it can add a "
                f"credential to it and sign in as it",
                _perm_proofs(owned_by) + (owner_proof,),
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
                holder = (x_id, ra)  # one for all its scopes: a management group can hold thousands
                for scope in _covers(ctx, ra) or ():
                    facts.control_at[scope].append(holder)


def _azure_step(ctx: r.RuleContext, facts: _Facts, x_id: str, ra: dict[str, Any], y_id: str) -> Step:
    x, y = facts.nodes[x_id], facts.nodes[y_id]
    resource = facts.managed[y_id]
    user_assigned = y.raw_metadata.get("managed_identity_kind") == "user_assigned"
    route = ("add a federated credential to it, or attach it to a resource it creates, and get its tokens"
             if user_assigned else "run its own code on that resource and get its tokens")
    uaa = ra["roleName"] == "User Access Administrator"
    proofs = [Proof(SRC_AZURE_RBAC, f"{ra['roleName']} on {ra['scope']} (assignment {ra['id']})"),
              Proof(SRC_SERVICE_PRINCIPALS, f"managed identity of {resource}")]
    where, loses = "", f"on {ra['scope']}"
    if on_management_group(ra["scope"]):
        n = len(_covers(ctx, ra) or ())
        proofs.append(Proof(SRC_AZURE_RBAC, f"subscription {resource.split('/')[2]} is under this management group: its "
                                            "own list of role assignments shows the role"))
        where = ", from a management group above it"
        loses += (f", so in every subscription under that management group ({n} subscription{'s' if n != 1 else ''} "
                  "in this scan) where no other assignment gives it the same role")
    elif not _scope_key(ra["scope"]):
        loses += " (the root), so in every subscription of the tenant where no other assignment gives it the same role"
    return Step(
        "control", AZURE_CONTROL, x_id,
        f"'{x.display_name}' holds {ra['roleName']} over the resource of the managed identity '{y.display_name}'{where}: "
        f"it can {'grant itself Contributor, then ' if uaa else ''}{route}",
        tuple(proofs),
        to_id=y_id, proven=not (uaa and _condition_unknown(ra)),
        assumption=_condition_unknown(ra) if uaa else None,
        fix=f"az role assignment delete --ids {ra['id']}" if _ARM_ID.fullmatch(str(ra["id"])) else None,
        fix_text=f"remove {ra['roleName']} of '{x.display_name}' on {ra['scope']}",
        consequence=(f"'{x.display_name}' loses {ra['roleName']} {loses}: if it deploys or manages resources "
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
                _perm_proofs(tier0) + tuple(Proof(SRC_DIRECTORY_ROLES, f"{d['role']} (assignment {d['assignment_id']})")
                                            for d in roles),
            )
        if azure:
            azure.sort(key=lambda a: _condition_unknown(a) is not None)  # an assignment read without a condition first
            why = _condition_unknown(azure[0], goal=True)
            facts.goals[y_id][AZURE_TAKEOVER] = Step(
                "goal", AZURE_TAKEOVER, y_id,
                f"'{y.display_name}' controls who can access Azure ({azure[0]['roleName']} on {azure[0]['scope']})",
                tuple(Proof(SRC_AZURE_RBAC, f"{a['roleName']} on {a['scope']} (assignment {a['id']})") for a in azure),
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
                _perm_proofs(reads) + tuple(Proof(SRC_RESOURCE_PERMISSIONS,
                                                  f"application permission {p['permission']} on {p['api_app_id']} "
                                                  f"(assignment {p['assignment_id']})") for p in resource),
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
             proven_only: bool = False) -> tuple[dict[str, int], dict[str, Step], dict[str, bool], dict[str, int]]:
    """reaches(X, goal, n): fewest links from each identity to the goal, the first of them, whether the whole way from
    there is proven, and how many roles on a management group it needs. Level by level, so that among equally short ways a
    proven one is kept, then the one that needs fewest such roles, then one whose first link, the one to cut, is not one:
    such a role must not change the way a chain is told, and accepted, when the same chain stands without it. With
    proven_only, unproven goals and links are left out: a longer proven way is not hidden by a shorter possible one."""
    level = [y for y in sorted(facts.goals) if family in facts.goals[y]
             and (facts.goals[y][family].proven or not proven_only)]
    dist = {y: 0 for y in level}
    sure = {y: facts.goals[y][family].proven for y in level}
    wide = {y: 0 for y in level}
    nxt: dict[str, Step] = {}
    n = 0
    while level and n < max_hops:
        best: dict[str, tuple[tuple[bool, int, bool, str, str, str], Any]] = {}
        for y in level:
            # candidates not reached yet; a step is built only for the one that is kept
            for st in facts.owns_in.get(y, ()):
                x = st.identity_id
                if x in dist or (proven_only and not st.proven):
                    continue
                key = (not (st.proven and sure[y]), wide[y], False, OWNS, st.fix or st.text, y)
                if x not in best or key < best[x][0]:
                    best[x] = (key, st)
            for x, ra in _azure_in(facts, y):
                if x in dist or (proven_only and not _azure_proven(ra)):
                    continue
                group = on_management_group(ra["scope"])
                key = (not (_azure_proven(ra) and sure[y]), wide[y] + group, group, AZURE_CONTROL, str(ra["id"]), y)
                if x not in best or key < best[x][0]:
                    best[x] = (key, ra)
        n += 1
        for x in sorted(best):
            (unsure, groups, _, how, _, y), ref = best[x]
            dist[x], sure[x], wide[x] = n, not unsure, groups
            nxt[x] = ref if how == OWNS else _azure_step(ctx, facts, x, ref, y)
        level = sorted(best)
    return dist, nxt, sure, wide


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

    Only tuples: the step, with its text, is built for the one link a chain keeps. One assignment for each target, the
    one a chain would keep: with nested management groups the same target comes back from each of them.
    """
    roles: dict[str, Any] = {}
    for ra in sorted(ctx.azure_roles.get(x, []), key=lambda a: (on_management_group(a["scope"]), str(a["id"]))):
        if ra["roleName"] in AZURE_CONTROL_ROLES:
            for scope in _covers(ctx, ra) or ():
                for y_id in facts.under.get(scope, ()):
                    roles.setdefault(y_id, ra)
    roles.pop(x, None)
    out: list[tuple[str, str, Any]] = [(y_id, AZURE_CONTROL, ra) for y_id, ra in roles.items()]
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
                ref.proofs + _perm_proofs(egress), ref.to_id, False,
                "the agent's tools can call Microsoft Graph with its token"
                + (f"; {ref.assumption}" if ref.assumption else ""),
                ref.fix, ref.fix_text, ref.consequence)


def _walk(facts: _Facts, family: str, door: Step, path: list[Step], here: str, dist: dict[str, int],
          nxt: dict[str, Step]) -> Chain:
    while dist[here] > 0:
        path.append(nxt[here])
        here = nxt[here].to_id  # type: ignore[assignment]
    return Chain(door, tuple([door, *path, facts.goals[here][family]]), ())


def find_chains(ctx: r.RuleContext) -> dict[str, dict[str, Chain]]:
    """Entry identity -> goal -> its shortest chain, told from a door that makes it proven if one does, else from
    the most realistic door. Cached on the context."""
    cached = ctx.cache.get("chains")
    if cached is not None:
        return cached
    facts = build_facts(ctx)
    max_hops = max(1, ctx.cfg.chain_max_hops)
    steered: dict[str, list[tuple[str, str, Any]]] = {}
    out: dict[str, dict[str, Chain]] = {}
    for family in GOALS:
        dist, nxt, sure, wide = _reaches(ctx, facts, family, max_hops)
        p_dist, p_nxt, _, _ = _reaches(ctx, facts, family, max_hops, proven_only=True)
        for x, doors in facts.doors.items():
            found: list[Chain] = []
            for door in doors:
                # A door that opens straight onto a goal is one identity, already the finding of its own rule. A
                # steered agent is never its own goal here: nobody holds its token, so it always needs a link.
                if door.how == AGENT_INPUT:
                    if x not in steered:
                        steered[x] = _steered_links(ctx, facts, x)
                    firsts = []
                    for y, how, ref in steered[x]:
                        if dist.get(y, max_hops) <= max_hops - 1:
                            group = how == AZURE_CONTROL and on_management_group(ref["scope"])
                            firsts.append((dist[y], not sure[y], wide[y] + group, group, y, how,
                                           str(ref["id"]) if how == AZURE_CONTROL else ref.fix or "", ref))
                    if not firsts:
                        continue
                    _, _, _, _, y, how, _, ref = min(firsts, key=lambda t: t[:7])
                    path = [_steered_step(ctx, facts, x, y, how, ref)]
                    found.append(_walk(facts, family, door, path, y, dist, nxt))
                    continue
                # a proven way if there is one, even longer; otherwise the shortest
                for d, n in ((p_dist, p_nxt), (dist, nxt)):
                    if 1 <= d.get(x, 0) <= max_hops:
                        found.append(_walk(facts, family, door, [], x, d, n))
                        break
            if found:
                best = min(range(len(found)), key=lambda k: (not found[k].proven, k))  # proven first, then door order
                c = found[best]
                out.setdefault(x, {})[family] = Chain(c.door, c.steps,
                                                      tuple(f.door.how for k, f in enumerate(found) if k != best))
    ctx.cache["chains"] = out
    return out


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #

_DOOR_TITLE = {
    AGENT_INPUT: "a mail or document this AI agent reads",
    GITHUB_ACTIONS: "a GitHub Actions workflow",
    THIRD_PARTY: "a breach at this app's vendor",
    CLIENT_SECRET: "a leaked client secret",
}
_DOOR_SHORT = {AGENT_INPUT: "AI agent input", GITHUB_ACTIONS: "GitHub Actions", THIRD_PARTY: "vendor breach",
               CLIENT_SECRET: "leaked secret"}
_GOAL_TITLE = {
    TENANT_TAKEOVER: "tenant takeover",
    AZURE_TAKEOVER: "Azure subscription takeover",
    TENANT_DATA: "tenant-wide data",
}
_LOWER = {Severity.CRITICAL: Severity.HIGH, Severity.HIGH: Severity.MEDIUM}


def not_read(ctx: r.RuleContext) -> list[str]:
    """Reads that were missing or partial: chains through them cannot be seen, so "no other chain" is not proven."""
    if "chains_not_read" in ctx.cache:  # asked for once for each chain
        return list(ctx.cache["chains_not_read"])
    snap = ctx.snap
    resource = snap.resource_app_role_assignments
    missing = {
        "agent_identities": False,  # never None: an unreadable list leaves agents out and is a partial read
        "owner_lists": False,  # the same: owners beyond the ones Graph returns with the object
        # a role on a management group whose subscriptions are not known is a link that cannot be placed
        "azure_role_assignments": snap.azure_role_assignments is None or any(
            ra["roleName"] in AZURE_CONTROL_ROLES and _covers(ctx, ra) is None for ra in snap.azure_role_assignments),
        "directory_roles": snap.directory_role_assignments is None,
        "app_federated_credentials": snap.app_federated_credentials is None,
        "mi_federated_credentials": snap.mi_federated_credentials is None,
        # one API that refused is enough: its permissions lead to tenant-wide data on their own
        "resource_permissions": resource is None or any(v is None for v in resource.values()),
    }
    ctx.cache["chains_not_read"] = [k for k, v in missing.items() if v or k in snap.partial_reads]
    return list(ctx.cache["chains_not_read"])


def _one_line(text: str) -> str:
    """Tenant text in a comment line: nothing in it may end the line or reorder what the reader sees."""
    return CONTROL.sub("?", text)


def _step_evidence(ctx: r.RuleContext, s: Step) -> dict[str, Any]:
    out: dict[str, Any] = {
        "kind": s.kind, "how": s.how, "identity_id": s.identity_id,
        "identity_name": ctx.inv.by_id[s.identity_id].display_name, "text": s.text, "proven": s.proven,
        "proofs": [{"source": p.source, "read_at": r._iso(ctx.snap.read_time(p.source)), "item": p.item} for p in s.proofs],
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


def _finding(ctx: r.RuleContext, rule_id: str, chain: Chain) -> SecurityFinding:
    entry = ctx.inv.by_id[chain.door.identity_id]
    goal = chain.steps[-1]
    links = [s for s in chain.steps if s.kind == "control"]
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
    # Break it where one identity reaches the next: the smallest change that removes the path.
    cut = links[0]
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
            f"No single identity on this path shows it: the chain only exists because their permissions connect. {trust}"
        ),
        attack_path_context=numbered,
        remediation_cli="\n".join([
            # tenant names only ever appear in comment lines, and nothing in them can start a new line
            f"# Break the chain at step {chain.steps.index(cut) + 1}: {_one_line(cut.fix_text or '')}.",
            f"# What this changes: {_one_line(cut.consequence or '')}.",
            "# Other links can join the same identities: scan again after the change.",
            # held, like every command that takes something away: pasting the block must not stop a pipeline
            r._hold(cut.fix) if cut.fix else
            "# No command: an id in this step is missing, or not in a form this report puts in a command. Remove the link "
            "by hand: the evidence of the step holds what was read.",
        ]),
        evidence={
            "door": chain.door.how,
            "goal": goal.how,
            "proven": chain.proven,
            "identities": chain.identities,
            "hops": len(links),
            "max_hops": max(1, ctx.cfg.chain_max_hops),
            "cut_step": chain.steps.index(cut) + 1,  # counted from 1, as the steps are numbered in the text
            "not_read": not_read(ctx),
            "other_doors": list(chain.other_doors),
            "steps": [_step_evidence(ctx, s) for s in chain.steps],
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
        found = [c[g] for g in (TENANT_TAKEOVER, AZURE_TAKEOVER) if g in c]
        if found:  # a proven chain first, then the tenant before Azure
            out.append(_finding(ctx, "NHI-CHAIN-001", min(found, key=lambda ch: not ch.proven)))
    return out


@r.rule(
    "NHI-CHAIN-002", FindingCategory.ATTACK_CHAIN, requires="graph_permissions",
    title="Attack chain to tenant-wide data",
    action="Remove the link where one identity reaches the next, then scan again",
    owasp=("NHI5:2025",),
)
def chain_to_data(ctx: r.RuleContext) -> list[SecurityFinding]:
    return [_finding(ctx, "NHI-CHAIN-002", c[TENANT_DATA]) for _, c in sorted(find_chains(ctx).items()) if TENANT_DATA in c]
