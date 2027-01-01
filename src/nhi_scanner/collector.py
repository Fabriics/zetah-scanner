"""Live collection from Microsoft Graph and Azure Resource Manager.

Required permissions for the scanning identity (application permissions):
  Microsoft Graph: Application.Read.All, Directory.Read.All (also covers the
                   delegated permission grants), RoleManagement.Read.Directory,
                   AuditLog.Read.All
  Azure:           Reader at the root / management-group scope (optional)

Authentication uses ``DefaultAzureCredential``: environment variables
(AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET), workload identity,
managed identity or an ``az login`` session.
"""

from __future__ import annotations

import json
import logging
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Iterator, Optional, TypeVar

import requests
from requests.compat import urlsplit  # the read-only test bans urllib imports: only requests talks to the network

from . import intake, signins
from .inventory import MICROSOFT_TENANTS
from .models import MAX_LISTED
from .record import ADMIN_CONSENT, AUDIT_ACTIVITIES, consenters_by_app, consenting_user
from .snapshot import (
    AGENT_ID_UNREADABLE,
    FIRST_DATE,
    OTHER_TENANTS,
    RESOURCE_APIS,
    SIGN_INS_NAMELESS,
    SRC_AGENT_IDENTITIES,
    SRC_APPLICATIONS,
    SRC_ASSIGNMENTS,
    SRC_AUDIT_LOG,
    SRC_AZURE_RBAC,
    SRC_CONSENTING_USERS,
    SRC_CREDENTIAL_REPORT,
    SRC_DELEGATED_GRANTS,
    SRC_AI_ACCOUNTS,
    SRC_DIRECTORY_ROLES,
    SRC_FEDERATED_APPS,
    SRC_FEDERATED_MI,
    SRC_GRAPH_PERMISSIONS,
    SRC_RESOURCE_PERMISSIONS,
    SRC_SERVICE_PRINCIPALS,
    SRC_SIGN_IN_LOG,
    SRC_SIGNIN_ACTIVITY,
    SRC_SPONSORS,
    TenantSnapshot,
    iso_utc,
    parse_graph_datetime,
)

GRAPH = "https://graph.microsoft.com"
ARM = "https://management.azure.com"
MS_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"

_OWNER_EXPAND = "owners($select=id,userPrincipalName,displayName,accountEnabled)"
_APP_SELECT = (
    "id,appId,displayName,createdDateTime,signInAudience,tags,publisherDomain,"
    "passwordCredentials,keyCredentials,servicePrincipalLockConfiguration,description,notes"
)
_SP_SELECT = (
    "id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId,"
    "tags,verifiedPublisher,alternativeNames,preferredSingleSignOnMode,appRoleAssignmentRequired,passwordCredentials,keyCredentials,"
    "description,notes"
)
# The 0.1 reads, without owner account status, description and notes. Used only if Graph refuses the full ones.
_OWNER_EXPAND_BASIC = "owners($select=id,userPrincipalName,displayName)"
# the fallback asks only for what every Graph cloud returns, so the lock is left out too (its links become possible)
_APP_SELECT_BASIC = _APP_SELECT.removesuffix(",description,notes").replace(",servicePrincipalLockConfiguration", "")
_SP_SELECT_BASIC = _SP_SELECT.removesuffix(",description,notes").replace(",appRoleAssignmentRequired", "")


# Entra Agent ID: agent identities are service principals listed through their own type-cast
# endpoint; the plain /servicePrincipals list is not documented to include them.
AGENT_IDENTITIES = "/v1.0/servicePrincipals/microsoft.graph.agentIdentity"
MANAGED_IDENTITY_API = "2024-11-30"
COGNITIVE_SERVICES_API = "2024-10-01"
AI_KINDS = {"OpenAI", "AIServices"}
# $expand on a directory object returns at most this many related objects, with no link to the rest:
# https://learn.microsoft.com/en-us/graph/known-issues
EXPAND_LIMIT = 20
# Graph accepts at most this many values in one "in" filter: https://learn.microsoft.com/en-us/graph/known-issues
FILTER_LIMIT = 15
_SPONSOR_SELECT = "id,userPrincipalName,displayName,accountEnabled"

# Scale (T-14). Graph's $batch would group reads into one request, but it is a POST, and this scanner sends only GET.
# A large tenant is read instead with the biggest page Graph allows, with relationships expanded inside the list
# where Graph documents it, and with the few per-object reads left done a handful at a time.
PAGE_SIZE = "999"
PARALLEL_READS = 8
GIVE_UP = 2 * PARALLEL_READS

MAX_ERRORS = 6
# Throttled requests are retried for up to ten minutes of waiting each, never sooner than MIN_THROTTLED_WAIT; the
# count only bounds a server that keeps answering 429 with almost no wait.
MAX_THROTTLED = 1000
MIN_THROTTLED_WAIT = 0.05
MAX_THROTTLED_WAIT = 600.0
MAX_RETRY_AFTER = 120.0
# Reads a report can do without may lose this long, in all, to errors and throttling: then the rest is "not read"
OPTIONAL_READS_WAIT = 720.0

_T = TypeVar("_T")
_R = TypeVar("_R")


MAX_PAGES = 50_000  # 5 million objects at Graph's smallest page: past it, a server is paging forever
_OBJECT_ID = re.compile(r"^[0-9A-Za-z-]{1,64}\Z")
_MI_RESOURCE = re.compile(r"^/subscriptions/[0-9A-Za-z-]{1,64}/resourceGroups/[^/?#%\\]{1,90}/providers/"
                          r"Microsoft\.ManagedIdentity/userAssignedIdentities/[^/?#%\\]{1,128}$", re.IGNORECASE)


def _seg(value: Any) -> str:
    """An object id from a response, checked before it becomes part of a URL path: no '/', '?', '#' or '..'."""
    if isinstance(value, str) and _OBJECT_ID.match(value):
        return value
    raise CollectionError(f"refusing an object id that is not a plain identifier: {str(value)[:80]!r}")


def _mi_path(value: Any) -> str:
    if isinstance(value, str) and _MI_RESOURCE.match(value) and "/../" not in value + "/":
        return value
    raise CollectionError(f"refusing a managed identity resource id of unexpected shape: {str(value)[:120]!r}")


def _retry_after(headers: Any, default: float) -> float:
    """Seconds to wait, from Retry-After when it is a sane number of seconds; never forever, never negative."""
    try:
        value = float(headers.get("Retry-After", default))
    except (TypeError, ValueError):  # an HTTP date or garbage: wait the default
        return float(default)
    return min(value, MAX_RETRY_AFTER) if value >= 0 else float(default)  # NaN fails the comparison too


def _parallel(fn: Callable[[_T], _R], items: list[_T]) -> list[_R]:
    """``fn`` over ``items``, in order, a few at a time. The first failure stops the reads not yet started."""
    pool = ThreadPoolExecutor(max_workers=PARALLEL_READS)
    try:
        return list(pool.map(fn, items))
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


class CollectionError(RuntimeError):
    pass


class _NotAsked(CollectionError):
    """A read left out because the ones before it went badly."""


def _why(errors: list[CollectionError], permission: str) -> str:
    """The reason to show for several failed reads: the permission only for those refused for it, and how many were left
    out without asking."""
    skipped = [e for e in errors if isinstance(e, _NotAsked)]
    asked = [e for e in errors if not isinstance(e, _NotAsked)] or errors
    refused = [e for e in asked if " -> 401" in str(e) or " -> 403" in str(e)]
    left_out = f" {len(skipped)} read(s) {skipped[0]}." if skipped else ""
    if not refused:
        return f".{left_out} [{asked[0]}]"
    some = "" if len(refused) == len(asked) else f"{len(refused)} of {len(asked)} reads refused: "
    return f" ({some}needs {permission}).{left_out} [{refused[0]}]"


class _Patience:
    """The time a group of reads may lose, in all, to errors and throttling. Reads done side by side lose it together,
    so each of theirs counts for a share; but no single one may lose it all by itself, as the last one left would."""

    def __init__(self, seconds: float):
        self.left = self._seconds = seconds
        self._owner = threading.get_ident()
        self._own: dict[int, float] = {}  # thread -> what its current read lost
        self._lock = threading.Lock()

    def start(self) -> None:
        """This thread begins another read."""
        self._own[threading.get_ident()] = 0.0

    def lose(self, seconds: float) -> bool:
        """Take ``seconds`` away. False when there are not as many: then nothing is left, for any read."""
        me = threading.get_ident()
        with self._lock:
            self._own[me] = self._own.get(me, 0.0) + seconds
            share = seconds if me == self._owner else seconds / PARALLEL_READS
            enough = share < self.left and self._own[me] < self._seconds
            self.left = self.left - share if enough else 0.0
            return enough


_HALF_CHARACTER = re.compile("[\ud800-\udfff]")
_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


def _whole_text(body: Any) -> Any:
    """``body`` with half emoji replaced: a name cut in the middle of one is valid JSON, but cannot be written as UTF-8,
    and would stop the whole scan. Not "?": in an address it would end the host."""
    text = json.dumps(body, ensure_ascii=False)
    try:
        text.encode("utf-8")
        return body
    except UnicodeEncodeError:
        return json.loads(_HALF_CHARACTER.sub("\ufffd", text))


def _each(fn: Callable[[_T], _R], items: list[_T], patience: Optional[_Patience] = None) -> list[_R | CollectionError]:
    """``fn`` over ``items`` like ``_parallel``, but a failed read costs only its own item. When GIVE_UP reads in a row
    fail, the API is refusing or down: the rest are not asked. An object deleted since it was
    listed (404) says nothing about the others."""
    lock = threading.Lock()
    streak = 0

    def one(item: _T) -> _R | CollectionError:
        nonlocal streak
        if streak >= GIVE_UP:
            return _NotAsked(f"not asked after {GIVE_UP} failures in a row")
        if patience:
            patience.start()
        try:
            found = fn(item)
        except CollectionError as exc:
            if " -> 404" not in str(exc):
                with lock:
                    streak += 1
            return exc
        with lock:
            streak = 0 if streak < GIVE_UP else streak
        return found

    return _parallel(one, items)


class NoSubscription(CollectionError):
    """Azure answered, and listed no subscription: a tenant without Azure and an account without access to it get the
    same empty list, so it is never taken for "no roles"."""

    def __init__(self) -> None:
        super().__init__("Azure listed no subscription of this tenant for this account. It needs Reader on them, unless the tenant "
                         "has no Azure")


class _Http:
    """Thin authenticated client with paging and back-off on 429/5xx and network errors."""

    def __init__(self, credential: Any, scope: str, base: str, tenant_id: Optional[str] = None):
        self._credential = credential
        self._scope = scope
        self._tenant_id = tenant_id
        self._base = base
        self._token: Optional[Any] = None
        self._token_lock = threading.Lock()
        self._patience: Optional[_Patience] = None
        self._local = threading.local()  # one connection pool per thread: a requests.Session is not thread-safe

    @property
    def _session(self) -> requests.Session:
        if not hasattr(self._local, "session"):
            self._local.session = requests.Session()
        return self._local.session

    @_session.setter
    def _session(self, session: requests.Session) -> None:
        self._local.session = session

    def _auth_header(self) -> dict[str, str]:
        with self._token_lock:
            if self._token is None or self._token.expires_on - 120 < time.time():
                kwargs = {"tenant_id": self._tenant_id} if self._tenant_id else {}
                self._token = self._credential.get_token(self._scope, **kwargs)
            return {"Authorization": f"Bearer {self._token.token}"}

    def _resolve(self, url: str) -> str:
        """Absolute URL on this API's host. Paging links and ids come from responses: never send the token elsewhere."""
        if url.startswith("/") and not url.startswith("//"):
            url = self._base + url
        target, base = urlsplit(url), urlsplit(self._base)
        if (target.scheme, target.hostname, target.port) != (base.scheme, base.hostname, base.port) or target.username or target.password:
            raise CollectionError(f"refusing to send the token to host {target.hostname or url!r}: only {base.hostname} is allowed")
        if any(seg in (".", "..") for seg in target.path.split("/")) or "%2e" in target.path.lower():
            raise CollectionError(f"refusing a path with dot segments: {target.path[:120]!r}")
        return url

    @contextmanager
    def optional(self) -> Iterator[_Patience]:
        """The reads inside give up, all together, once they lost OPTIONAL_READS_WAIT."""
        self._patience = _Patience(OPTIONAL_READS_WAIT)
        try:
            yield self._patience
        finally:
            self._patience = None

    def get(self, url: str, params: Optional[dict[str, str]] = None) -> dict[str, Any]:
        url = self._resolve(url)
        shown = url.partition("?")[0]  # errors end up in the report, and a query can hold ids of people
        patience = self._patience
        failure = ""

        def pause(seconds: float) -> None:
            if patience and not patience.lose(seconds):
                raise CollectionError(f"GET {shown} given up after too long lost to errors and throttling: {failure}")
            time.sleep(seconds)

        if patience and patience.left <= 0:
            raise _NotAsked(f"not asked after {OPTIONAL_READS_WAIT / 60:.0f} minutes lost to errors and throttling")
        errors = throttled = 0
        waited = 0.0
        # Throttling is Graph asking to wait, not a failure: a large tenant read a few requests at a time meets it
        # often, so it has its own, larger budget. Errors and outages keep the short one.
        while errors < MAX_ERRORS and throttled < MAX_THROTTLED and waited < MAX_THROTTLED_WAIT:
            started = time.monotonic()
            try:
                # redirects are not followed: data comes only from the API host, and the token stays there
                resp = self._session.get(url, params=params, headers=self._auth_header(), timeout=60,
                                         allow_redirects=False)
            except requests.RequestException as exc:  # reset, timeout, DNS: usually transient
                failure = re.sub(r"\?\S*", "", str(exc))
                if patience:
                    patience.lose(time.monotonic() - started)  # a timeout is time lost too
                pause(2**errors)
                errors += 1
                continue
            if patience and (resp.status_code == 429 or resp.status_code >= 500):
                patience.lose(time.monotonic() - started)  # a gateway can take a minute to fail
            if resp.status_code == 429:
                failure = "HTTP 429 (throttled)"
                # a little jitter, so that parallel reads told to wait the same time do not all come back at once
                delay = max(_retry_after(resp.headers, 2 ** min(throttled, 5)), MIN_THROTTLED_WAIT)
                delay *= 1 + random.random() / 4
                pause(delay)
                waited += delay
                throttled += 1
                continue
            if resp.status_code in (500, 502, 503, 504):
                failure = f"HTTP {resp.status_code}"
                pause(_retry_after(resp.headers, 2**errors))
                errors += 1
                continue
            if resp.status_code >= 300:
                raise CollectionError(f"GET {shown} -> {resp.status_code}: {_GUID.sub('<id>', resp.text[:5000])[:300]}")
            try:
                body = resp.json()
            except ValueError as exc:  # an HTML page from a proxy, a truncated body
                raise CollectionError(f"GET {shown} -> {resp.status_code}: the response is not JSON") from exc
            if not isinstance(body, dict):
                raise CollectionError(f"GET {shown} -> {resp.status_code}: the response is not a JSON object")
            return _whole_text(body)
        raise CollectionError(f"GET {shown} kept failing after retries: {failure}")

    def paged(self, url: str, params: Optional[dict[str, str]] = None) -> Iterator[dict[str, Any]]:
        page = self.get(url, params)
        yield from self._pages(page)

    def paged_large(self, url: str, params: Optional[dict[str, str]] = None) -> Iterator[dict[str, Any]]:
        """Like ``paged``, with pages of 999 objects instead of Graph's default 100; without $top if it is refused."""
        try:
            page = self.get(url, {**(params or {}), "$top": PAGE_SIZE})
        except CollectionError as exc:
            if " -> 400" not in str(exc):
                raise
            page = self.get(url, params)
        yield from self._pages(page)

    def _pages(self, page: dict[str, Any], before_next: Optional[Callable[[], None]] = None) -> Iterator[dict[str, Any]]:
        seen: set[str] = set()
        while True:
            rows = page.get("value")  # an answer without it is not an empty list
            if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
                raise CollectionError("a page of results is not a list of objects")
            yield from rows
            nxt = page.get("@odata.nextLink") or page.get("nextLink")
            if not nxt:
                return
            if not isinstance(nxt, str) or nxt in seen or len(seen) >= MAX_PAGES:
                raise CollectionError("paging does not end: a next link repeats or the pages never stop")
            seen.add(nxt)
            if before_next:
                before_next()
            page = self.get(nxt)

    def paged_slowly(self, url: str, params: dict[str, str], before_next: Callable[[], None]) -> Iterator[dict[str, Any]]:
        """Like ``paged``, for a listing with a limit of its own: ``before_next`` waits, or stops the reading."""
        yield from self._pages(self.get(url, params), before_next)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _merge_agent_identities(
    graph: _Http, sps: list[dict[str, Any]], warnings: list[str], partial: set[str], read_at: dict[str, datetime],
    owner_expand: str = _OWNER_EXPAND,
) -> None:
    """Add Entra Agent ID identities to ``sps`` (or enrich the ones already there), with their sponsors.

    Sponsors are the accountable humans of an agent identity. Each agent gets a ``sponsors`` list; when
    they cannot be read the key is left out, and the agent is then not reported as orphaned.
    """
    try:
        agents = list(graph.paged_large(AGENT_IDENTITIES, {"$expand": owner_expand}))
        read_at[SRC_AGENT_IDENTITIES] = _now()
    except CollectionError as exc:
        partial.add("agent_identities")
        warnings.append(
            f"{AGENT_ID_UNREADABLE} (needs AgentIdentity.Read.All); agents created with "
            f"Agent ID may be missing from this scan. [{exc}]"
        )
        return
    index = {sp["id"]: i for i, sp in enumerate(sps) if isinstance(sp.get("id"), str)}

    def sponsors(agent: dict[str, Any]) -> list[dict[str, Any]]:
        path = f"/v1.0/servicePrincipals/{_seg(agent.get('id'))}/microsoft.graph.agentIdentity/sponsors"
        return list(graph.paged(path, {"$select": _SPONSOR_SELECT}))

    sponsors_readable = True
    try:
        # the first agent alone tells whether sponsors can be read at all, before thousands of refused reads
        if agents:
            agents[0]["sponsors"] = sponsors(agents[0])
        for agent, found in zip(agents[1:], _parallel(sponsors, agents[1:]), strict=True):
            agent["sponsors"] = found
    except CollectionError as exc:
        sponsors_readable = False
        for agent in agents:  # half-read sponsors would make some agents look orphaned and others not
            agent.pop("sponsors", None)
        denied = any(code in str(exc) for code in (" -> 401", " -> 403"))
        warnings.append(
            "Sponsors of Entra Agent ID identities not readable"
            + (" (Microsoft currently documents AgentIdentity.ReadWrite.All for this read)" if denied else "")
            + f"; those agents are not reported as orphaned. [{exc}]"
        )
    for agent in agents:
        agent.setdefault("@odata.type", "#microsoft.graph.agentIdentity")
        if isinstance(agent.get("id"), str) and agent["id"] in index:
            sps[index[agent["id"]]].update(agent)
        else:
            sps.append(agent)
    if agents and sponsors_readable:
        read_at[SRC_SPONSORS] = _now()


def _complete_owners(
    graph: _Http, apps: list[dict[str, Any]], sps: list[dict[str, Any]], warnings: list[str], partial: set[str],
    owner_expand: str,
) -> None:
    """Read every owner of the objects whose expanded list is full: the ones after it are dropped without a sign."""
    select = owner_expand.removeprefix("owners($select=").removesuffix(")")
    full = [(kind, o) for kind, objs in (("applications", apps), ("servicePrincipals", sps)) for o in objs
            if len(o.get("owners") or []) >= EXPAND_LIMIT]

    def owners(item: tuple[str, dict[str, Any]]) -> list[dict[str, Any]] | CollectionError:
        try:
            path = f"/v1.0/{item[0]}/{_seg(item[1].get('id'))}/owners"
            try:
                return list(graph.paged(path, {"$select": select}))
            except CollectionError as exc:
                if " -> 400" not in str(exc):
                    raise
                return list(graph.paged(path))  # Graph documents $select here only for advanced queries
        except CollectionError as exc:
            return exc  # one refused read must not cost the lists read for the others

    failed = []
    for (_, obj), found in zip(full, _parallel(owners, full), strict=True):
        if isinstance(found, CollectionError):
            failed.append(found)
        else:
            obj["owners"] = found
    if failed:
        partial.add("owner_lists")
        warnings.append(f"Owners beyond the first {EXPAND_LIMIT} not read for {len(failed)} identities. [{failed[0]}]")


def _list_subscriptions(arm: _Http, tenant_id: str, warnings: list[str]) -> list[dict[str, Any]]:
    """The subscriptions of the scanned tenant the scanner's account can access. Azure Lighthouse adds to the list
    those other tenants delegated to it: they say nothing about this one."""
    listed = list(arm.paged("/subscriptions", {"api-version": "2022-12-01"}))
    known = re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", tenant_id)  # it can be a domain name
    own = [s for s in listed if not known or str(s.get("tenantId") or tenant_id).lower() == tenant_id.lower()]
    if len(own) < len(listed):
        warnings.append(f"{len(listed) - len(own)} {OTHER_TENANTS}")
    if not own:
        raise NoSubscription
    return own


def _may_be_user_assigned(sp: dict[str, Any]) -> bool:
    """A managed identity Entra does not mark as system-assigned: only a user-assigned one holds federated credentials."""
    return sp.get("servicePrincipalType") == "ManagedIdentity" and "isExplicit=False" not in (sp.get("alternativeNames") or [])


def _hidden_subscriptions(sps: list[dict[str, Any]], subs: list[dict[str, Any]]) -> dict[str, bool]:
    """Subscriptions Azure did not list, known because a managed identity of the tenant lives there: subscription id
    -> whether one of them is user-assigned. Azure lists only what the scanner's account can access, and says nothing
    about the rest."""
    seen = {str(sub.get("subscriptionId")).lower() for sub in subs}
    hidden: dict[str, bool] = {}
    for sp in sps:
        if sp.get("servicePrincipalType") != "ManagedIdentity":
            continue
        names = [n for n in sp.get("alternativeNames") or [] if isinstance(n, str)]
        for n in names:
            m = re.match(r"/subscriptions/([^/]+)/", n, re.IGNORECASE)
            if m and m.group(1).lower() not in seen:
                hidden[m.group(1).lower()] = hidden.get(m.group(1).lower(), False) or "isExplicit=True" in names
    return hidden


# The kinds of sign-in of the same report -> models.SignInKind
_SIGN_IN_KINDS = {"delegatedClientSignInActivity": "client_for_users", "applicationAuthenticationClientSignInActivity": "client_app_only",
                  "delegatedResourceSignInActivity": "api_for_users", "applicationAuthenticationResourceSignInActivity": "api_app_only"}


def _date_in(row: dict[str, Any], key: str) -> list[Optional[datetime]]:
    """The date of one activity: none when it is missing or the empty date, None when it cannot be read."""
    activity = row.get(key)
    if activity is not None and not isinstance(activity, dict):
        return [None]
    raw = (activity or {}).get("lastSignInDateTime")
    at = parse_graph_datetime(raw)
    return [] if raw in (None, "") or at and at < FIRST_DATE else [at]


def _sign_in_kinds(rows: Iterable[dict[str, Any]]) -> dict[str, dict[str, datetime]]:
    """appId -> the last sign-in of each kind. An app with a date that cannot be read is left out: what is left of its kinds
    would look like all of them."""
    kinds: dict[str, dict[str, datetime]] = {}
    unreadable = set()
    for row in rows:
        app_id = row.get("appId")
        if not isinstance(app_id, str) or not app_id:
            continue
        known = kinds.setdefault(app_id, {})
        for key, kind in _SIGN_IN_KINDS.items():
            for at in _date_in(row, key):
                if at is None:
                    unreadable.add(app_id)
                else:
                    known[kind] = max(at, known.get(kind, at))
    return {app_id: k for app_id, k in kinds.items() if app_id not in unreadable}


def _sign_ins(rows: Iterable[dict[str, Any]], warnings: list[str]) -> tuple[dict[str, Optional[datetime]], set[str], int]:
    """appId -> last sign-in, the appIds listed without a date that can be read, and the rows without an appId.
    Microsoft does not document what a row without a date means, so it is not taken for "never used"."""
    signin: dict[str, Optional[datetime]] = {}
    unreadable: set[str] = set()
    nameless = 0
    for row in rows:
        app_id = row.get("appId")
        if not isinstance(app_id, str) or not app_id.strip():
            nameless += 1
            continue
        by_kind = [d for k in _SIGN_IN_KINDS for d in _date_in(row, k)]
        dates = _date_in(row, "lastSignInActivity") or by_kind
        # the latest of all: a kind with a later date is a use too, and must not leave the app looking dormant. Not one still
        # to come: it would take the place of a good date
        read = [d for d in (*dates, *(k for k in by_kind if k and k <= _now()), signin.get(app_id)) if d]
        if not dates or None in dates:
            unreadable.add(app_id)
        signin[app_id] = max(read, default=None)
    for app_id in unreadable:  # with two rows for one app, the unreadable one may be the later
        signin[app_id] = None
    if nameless:
        warnings.append(f"{SIGN_INS_NAMELESS}: {nameless} left out, so an identity that looks never used may have signed in.")
    return signin, unreadable, nameless


def collect(
    tenant_id: Optional[str] = None,
    include_azure_rbac: bool = True,
    progress: Callable[[str], None] = lambda _msg: None,
    sign_in_log_hours: int = 0,
) -> TenantSnapshot:
    try:
        from azure.identity import DefaultAzureCredential
    except ImportError as exc:  # pragma: no cover
        raise CollectionError("azure-identity is required for live scans: pip install -r requirements.txt") from exc

    logging.getLogger("azure.identity").setLevel(logging.CRITICAL)  # failures surface as exceptions the CLI explains
    credential = DefaultAzureCredential(
        process_timeout=60,  # the 10s default can expire on a first token, silently losing Azure RBAC
        **({"additionally_allowed_tenants": ["*"]} if tenant_id else {}),
    )
    graph = _Http(credential, f"{GRAPH}/.default", GRAPH, tenant_id)
    warnings: list[str] = []
    partial_reads: set[str] = set()
    check = intake.Intake(warnings, partial_reads)
    read_at: dict[str, datetime] = {}
    started_at = _now()

    progress("Tenant")
    try:
        listed = graph.get("/v1.0/organization", {"$select": "id,displayName"}).get("value")
        org = listed[0] if isinstance(listed, list) and listed else None
        if not isinstance(org, dict) or not isinstance(org.get("id"), str) or not org["id"].strip():
            raise CollectionError("GET /v1.0/organization: the answer does not say which tenant this is")
        if not isinstance(org.get("displayName"), (str, type(None))):
            org = {"id": org["id"]}
    except CollectionError as exc:
        if not tenant_id:
            raise CollectionError(f"Cannot read the tenant; pass --tenant-id to continue without it. [{exc}]") from exc
        org = {"id": tenant_id}
        warnings.append(f"Tenant details not read; the tenant ID is used as its name. [{exc}]")

    # Every check starts from these two lists, so without them there is nothing to report
    owner_expand = _OWNER_EXPAND
    try:
        try:
            apps, sps = _read_directory(graph, progress, read_at, _APP_SELECT, _SP_SELECT, _OWNER_EXPAND)
        except CollectionError as exc:
            if " -> 400" not in str(exc):
                raise
            # A Graph that refuses the fuller select must not cost the whole scan: fall back to the 0.1 reads
            owner_expand = _OWNER_EXPAND_BASIC
            warnings.append(
                "Owner account status, descriptions and notes not read (Graph refused the fuller query); "
                f"identity records leave them empty. [{exc}]"
            )
            apps, sps = _read_directory(graph, progress, read_at, _APP_SELECT_BASIC, _SP_SELECT_BASIC, owner_expand)
    except CollectionError as exc:
        raise CollectionError(
            f"Cannot read app registrations and service principals (needs Application.Read.All). [{exc}]"
        ) from exc
    apps = check.rows(intake.APPLICATIONS, apps) or []

    progress("Entra Agent ID identities")
    _merge_agent_identities(graph, sps, warnings, partial_reads, read_at, owner_expand)
    sps = check.rows(intake.SERVICE_PRINCIPALS, sps) or []  # agents included
    _complete_owners(graph, apps, sps, warnings, partial_reads, owner_expand)

    progress("Microsoft Graph application permissions")
    msgraph = next((sp for sp in sps if sp.get("appId") == MS_GRAPH_APP_ID), None)
    graph_roles: dict[str, str] = {}
    graph_assignments: Optional[list[dict[str, Any]]] = None
    if msgraph:
        try:
            full = graph.get(f"/v1.0/servicePrincipals/{_seg(msgraph.get('id'))}", {"$select": "appRoles"})
            offered = _offered(full)
            graph_assignments = [
                a for a in graph.paged_large(f"/v1.0/servicePrincipals/{_seg(msgraph.get('id'))}/appRoleAssignedTo")
                if a.get("principalType") not in _PEOPLE
            ]
            graph_roles = _role_names(check.lists(intake.GRAPH_OFFERED, {None: _that_matter(offered, graph_assignments)})[None])
            read_at[SRC_GRAPH_PERMISSIONS] = _now()
        except CollectionError as exc:
            graph_assignments = None
            warnings.append(
                f"Microsoft Graph application permissions not read (needs Application.Read.All); "
                f"permission rules skipped. [{exc}]"
            )
    else:
        warnings.append("Microsoft Graph service principal not found; permission rules skipped.")

    progress("Exchange Online and SharePoint Online application permissions")
    resource_assignments: dict[str, Optional[list[dict[str, Any]]]] = {}
    resource_roles: dict[str, dict[str, str]] = {}
    resource_offered: dict[str, Optional[list[Any]]] = {}
    for app_id, name in RESOURCE_APIS.items():
        resource = next((sp for sp in sps if sp.get("appId") == app_id), None)
        if resource is None:
            resource_assignments[app_id] = []  # not in the tenant: nothing can be granted on it
            continue
        try:
            full = graph.get(f"/v1.0/servicePrincipals/{_seg(resource.get('id'))}", {"$select": "appRoles"})
            offered = _offered(full)
            resource_assignments[app_id] = [
                a for a in graph.paged_large(f"/v1.0/servicePrincipals/{_seg(resource.get('id'))}/appRoleAssignedTo")
                if a.get("principalType") not in _PEOPLE
            ]
            resource_offered[app_id] = _that_matter(offered, resource_assignments[app_id])
        except CollectionError as exc:
            resource_assignments[app_id] = None
            warnings.append(f"{name} application permissions not read (needs Application.Read.All). [{exc}]")
    resource_roles.update({k: _role_names(v) for k, v in check.lists(intake.RESOURCE_OFFERED, resource_offered).items()})
    if any(v is not None for v in resource_assignments.values()):
        read_at[SRC_RESOURCE_PERMISSIONS] = _now()

    progress("Federated credentials of app registrations")
    app_fic: Optional[dict[str, list[dict[str, Any]]]] = {}
    try:
        app_fic = _read_app_federation(graph, apps)
        read_at[SRC_FEDERATED_APPS] = _now()
    except CollectionError as exc:
        app_fic = None
        warnings.append(f"Federated credentials of app registrations not read (needs Application.Read.All); "
                        f"the federation rule skips them. [{exc}]")

    progress("Delegated permission grants")
    delegated: Optional[list[dict[str, Any]]] = None
    try:
        delegated = check.rows(intake.GRANTS, list(graph.paged_large("/v1.0/oauth2PermissionGrants")))
        read_at[SRC_DELEGATED_GRANTS] = _now()
    except CollectionError as exc:
        warnings.append(
            "Delegated permission grants not read (needs Directory.Read.All or DelegatedPermissionGrant.Read.All); "
            f"consent rules skipped. [{exc}]"
        )

    progress("Directory roles")
    role_defs: dict[str, dict[str, Any]] = {}
    role_assignments: Optional[list[dict[str, Any]]] = None
    user_roles: Optional[dict[str, list[dict[str, Any]]]] = None
    try:
        role_defs = {
            d["id"]: {"displayName": d.get("displayName"), "templateId": d.get("templateId")}
            for d in check.rows(intake.ROLE_DEFINITIONS, list(graph.paged(
                "/v1.0/roleManagement/directory/roleDefinitions", {"$select": "id,displayName,templateId"}))) or []
        }
        sp_ids = {sp["id"] for sp in sps}
        assignments = check.rows(intake.DIRECTORY_ROLES,
                                 list(graph.paged_large("/v1.0/roleManagement/directory/roleAssignments"))) or []
        role_assignments = [a for a in assignments if a.get("principalId") in sp_ids]
        # a user who consents to an app lends it their own rights: keep the roles of those users too
        consenters = {user for g in delegated or [] if (user := consenting_user(g))}
        user_roles = {}
        for a in assignments:
            if a.get("principalId") in consenters:
                user_roles.setdefault(a["principalId"], []).append(a)
        read_at[SRC_DIRECTORY_ROLES] = _now()
    except CollectionError as exc:
        warnings.append(
            f"Entra directory roles not read (needs RoleManagement.Read.Directory); role rule skipped. [{exc}]"
        )

    progress("Users who consented to an app")
    # every one who holds a role, and as many of each app as its record lists
    by_app = consenters_by_app(delegated, user_roles or {})
    uids = sorted({u for users in by_app.values() for u in users[:MAX_LISTED]} | set(user_roles or {}))
    consenting_users = _read_users(graph, uids, warnings)
    if consenting_users:
        read_at[SRC_CONSENTING_USERS] = _now()

    progress("Users, groups and apps assigned to each app")
    app_assignments = _read_assignments(graph, sps, warnings)
    if app_assignments is not None:
        read_at[SRC_ASSIGNMENTS] = _now()

    progress("Service principal sign-in activity")
    signin: Optional[dict[str, Optional[datetime]]]
    signin_unreadable: set[str] = set()
    signin_kinds: Optional[dict[str, dict[str, datetime]]] = None
    signin_nameless = 0
    try:
        rows = list(graph.paged_large("/beta/reports/servicePrincipalSignInActivities"))
        signin, signin_unreadable, signin_nameless = _sign_ins(rows, warnings)
        signin_kinds = _sign_in_kinds(rows)
        read_at[SRC_SIGNIN_ACTIVITY] = _now()
    except CollectionError as exc:
        signin = None
        warnings.append(
            "Sign-in activity unavailable (needs AuditLog.Read.All and Entra ID P1); "
            f"dormancy rules skipped. [{exc}]"
        )
    else:
        # Tenants without Entra ID P1 can answer 200 with no rows: that proves nothing, not "never used"
        if not signin:
            signin = None
            warnings.append(
                "Sign-in activity report is empty (it needs Entra ID P1 and recorded activity); dormancy rules skipped."
            )

    progress("Who created each identity, and who consented to it")
    audit_events, audit_lost = _read_audit_log(graph, {o["id"] for o in (*apps, *sps)}, warnings)
    if audit_events is not None:
        read_at[SRC_AUDIT_LOG] = _now()

    credential_report, sign_in_log = _read_credential_use(graph, sps, started_at, sign_in_log_hours, warnings, progress)
    for source, read in ((SRC_CREDENTIAL_REPORT, credential_report), (SRC_SIGN_IN_LOG, sign_in_log)):
        if read is not None:
            read_at[source] = _now()

    azure: Optional[list[dict[str, Any]]] = None
    mi_fic: Optional[dict[str, list[dict[str, Any]]]] = None
    ai_accounts: Optional[list[dict[str, Any]]] = None
    if include_azure_rbac:
        progress("Azure RBAC role assignments")
        arm = _Http(credential, f"{ARM}/.default", ARM, tenant_id)
        # One listing for the three reads below: read again, it could answer differently and make one of them look whole.
        subs: list[dict[str, Any]] = []
        unlisted: Optional[Exception] = None
        try:
            subs = _list_subscriptions(arm, org["id"], warnings)
        except Exception as exc:  # noqa: BLE001 — Azure is optional; never fail the Entra scan
            unlisted = exc
            warnings.append(f"Azure RBAC not scanned: {exc}. Azure AI accounts are not read either.")
        hidden = _hidden_subscriptions(sps, subs) if subs or isinstance(unlisted, NoSubscription) else {}
        refused: set[str] = set()
        if subs:
            try:
                azure = _collect_azure_rbac(arm, subs, warnings, partial_reads, refused)
                read_at[SRC_AZURE_RBAC] = _now()
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"Azure RBAC not scanned: {exc}")
        if hidden:
            partial_reads.add("azure_role_assignments")
            if any(hidden.values()):
                partial_reads.add("mi_federated_credentials")
            warnings.append(
                f"Azure RBAC not read for {len(hidden)} subscription(s) this scan cannot see, where managed identities of "
                f"the tenant live (needs Reader, unless they were deleted): {', '.join(sorted(hidden)[:5])}{', ...' if len(hidden) > 5 else ''}"
            )
        progress("Federated credentials of user-assigned managed identities")
        try:
            if subs:
                mi_fic = _collect_mi_federation(arm, subs, warnings, partial_reads)
            elif isinstance(unlisted, NoSubscription) and not any(_may_be_user_assigned(sp) for sp in sps):
                mi_fic = {}  # Entra shows no identity that could hold one: "none" is the answer
            else:
                raise unlisted or NoSubscription()
            read_at[SRC_FEDERATED_MI] = _now()
        except Exception as exc:  # noqa: BLE001 — same as Azure RBAC: optional
            warnings.append(f"Federated credentials of managed identities not read: {exc}")
        progress("Azure OpenAI and AI Services accounts")
        if subs:
            try:
                ai_accounts = _collect_ai_accounts(arm, subs, warnings)
                read_at[SRC_AI_ACCOUNTS] = _now()
                # a subscription that refused its roles may still list the few accounts the scanner can see
                said = {s for s in refused if any(w.startswith(f"AI accounts not read for subscription {s}.") for w in warnings)}
                if hidden or refused - said:
                    warnings.append("AI accounts not read for every subscription: some are refused or not visible to this scan")
            except Exception as exc:  # noqa: BLE001 — optional
                warnings.append(f"Azure OpenAI and AI Services accounts not read: {exc}")

    return TenantSnapshot(
        tenant_id=org["id"],
        tenant_name=org.get("displayName") or org["id"],
        collected_at=_now(),
        applications=apps,
        service_principals=sps,
        graph_app_role_assignments=graph_assignments,
        graph_app_roles=graph_roles,
        resource_app_role_assignments=resource_assignments,
        resource_app_roles=resource_roles,
        directory_role_assignments=role_assignments,
        directory_role_definitions=role_defs,
        signin_activity=signin,
        signin_unreadable=signin_unreadable,
        signin_nameless=signin_nameless,
        signin_kinds=signin_kinds,
        started_at=started_at,
        credential_report=credential_report,
        sign_in_log=sign_in_log,
        audit_events=audit_events,
        audit_lost=audit_lost,
        azure_role_assignments=azure,
        partial_reads=partial_reads,
        warnings=warnings,
        read_at=read_at,
        owner_status_read=owner_expand == _OWNER_EXPAND,
        delegated_permission_grants=delegated,
        app_federated_credentials=app_fic,
        mi_federated_credentials=mi_fic,
        ai_accounts=ai_accounts,
        consenting_user_roles=user_roles,
        consenting_users=consenting_users,
        app_assignments=app_assignments,
    )


_PEOPLE = ("User", "Group")  # who else can hold a permission of an API. Any other type, or none, may be an identity: it is kept


def _offered(api: dict[str, Any]) -> list[Any]:
    """The application permissions an API offers."""
    roles = api.get("appRoles")
    if not isinstance(roles, list):
        raise CollectionError("the permissions of the API are not a list")
    return roles


def _that_matter(offered: list[Any], assignments: Optional[list[dict[str, Any]]]) -> list[Any]:
    """Without those that have an id, no name and nobody who holds them: nothing is lost with them."""
    held = [a.get("appRoleId") for a in assignments or []]
    used = {h for h in held if isinstance(h, str)}
    return [r for r in offered if not isinstance(r, dict) or r.get("value") or not isinstance(r.get("id"), str) or r["id"] in used]


def _role_names(offered: Optional[list[dict[str, Any]]]) -> dict[str, str]:
    """appRoleId -> permission. One without a name is told by its id."""
    return {r["id"]: r["value"] for r in offered or []}


def _read_directory(
    graph: _Http, progress: Callable[[str], None], read_at: dict[str, datetime],
    app_select: str, sp_select: str, owner_expand: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    progress("App registrations")
    apps = list(graph.paged_large("/v1.0/applications", {"$select": app_select, "$expand": owner_expand}))
    read_at[SRC_APPLICATIONS] = _now()

    progress("Service principals")
    sps = list(graph.paged_large("/v1.0/servicePrincipals", {"$select": sp_select, "$expand": owner_expand}))
    read_at[SRC_SERVICE_PRINCIPALS] = _now()
    return apps, sps


def _read_users(graph: _Http, uids: list[str], warnings: list[str]) -> dict[str, dict[str, Any]]:
    """Names and account status of the users with these ids, FILTER_LIMIT at a time. A user Graph does not return no
    longer exists: only the id is left, in the grant."""
    select = "id,userPrincipalName,displayName,accountEnabled"
    ids = [u for u in uids if isinstance(u, str) and _OBJECT_ID.match(u)]  # they go inside a filter, between quotes

    def some(chunk: list[str]) -> list[dict[str, Any]]:
        quoted = ",".join(f"'{u}'" for u in chunk)
        return list(graph.paged("/v1.0/users", {"$filter": f"id in ({quoted})", "$select": select}))

    chunks = [ids[i:i + FILTER_LIMIT] for i in range(0, len(ids), FILTER_LIMIT)]
    with graph.optional() as patience:
        answers = _each(some, chunks, patience)
    failed = [(c, a) for c, a in zip(chunks, answers, strict=True) if isinstance(a, CollectionError)]
    if failed:
        why = _why([a for _, a in failed], "Directory.Read.All")
        for uid in (u for c, _ in failed for u in c):  # Graph can repeat the filter in its answer
            why = why.replace(uid, "<user>")
        warnings.append(f"Names of {sum(len(c) for c, _ in failed)} users who consented to an app not read" + why)
    asked = set(ids)
    return {u["id"]: u for a in answers if not isinstance(a, CollectionError) for u in a
            if isinstance(u.get("id"), str) and u["id"] in asked}


def _read_assignments(graph: _Http, sps: list[dict[str, Any]], warnings: list[str]) -> Optional[dict[str, list[dict[str, Any]]]]:
    """Who is assigned to each service principal: one listing with the relationship expanded, then one read for each
    service principal whose expanded list is full (Graph drops the rest without a sign), missing, or there twice.
    Microsoft's own apps are left out, unless someone added credentials to them, and so are managed identities. A
    service principal that could not be read is not in the result."""
    keep = ("principalId", "principalType", "principalDisplayName", "createdDateTime")
    wanted = [sp["id"] for sp in sps if sp.get("servicePrincipalType") != "ManagedIdentity"
              and (sp.get("appOwnerOrganizationId") not in MICROSOFT_TENANTS or sp.get("passwordCredentials") or sp.get("keyCredentials"))]
    if not wanted:
        return {}
    ids = set(wanted)
    out: dict[str, list[dict[str, Any]]] = {}
    seen: set[str] = set()

    def trimmed(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{k: r.get(k) for k in keep} for r in rows]

    def expanded() -> None:
        for row in graph.paged_large("/v1.0/servicePrincipals", {"$select": "id", "$expand": "appRoleAssignedTo"}):
            sp_id, rows = row.get("id"), row.get("appRoleAssignedTo")
            if not isinstance(sp_id, str) or sp_id not in ids:
                continue
            if sp_id in seen:  # two answers for one app: neither is taken
                out.pop(sp_id, None)
            elif (isinstance(rows, list) and len(rows) < EXPAND_LIMIT and all(isinstance(r, dict) for r in rows)
                    and not row.get("appRoleAssignedTo@odata.nextLink")):
                out[sp_id] = trimmed(rows)
            seen.add(sp_id)

    def one(sp_id: str) -> list[dict[str, Any]]:
        return trimmed(list(graph.paged_large(f"/v1.0/servicePrincipals/{_seg(sp_id)}/appRoleAssignedTo")))

    with graph.optional() as patience:
        try:
            expanded()
        except CollectionError:
            pass  # an optimisation: what it returned so far is whole, the rest is read one by one
        left = [i for i in wanted if i not in out]
        answers = _each(one, left, patience)
    failed = []
    for sp_id, found in zip(left, answers, strict=True):
        if isinstance(found, CollectionError):
            failed.append(found)
        else:
            out[sp_id] = found
    if failed:
        warnings.append(f"Users, groups and apps assigned not read for {len(failed)} app(s)"
                        + _why(failed, "Application.Read.All"))
    return out or None


def _unplaced(event: dict[str, Any], activity: str, kind: str) -> bool:
    """Whether an event the log returned for ``activity`` may be about one of our identities, and does not say so. One that failed
    made nothing. Of a timeout, or of a result Microsoft has not documented yet, nobody knows."""
    result, name, targets = event.get("result"), event.get("activityDisplayName"), event.get("targetResources")
    if result == "failure" or isinstance(name, str) and name.strip() and name.strip().casefold() != activity.casefold():
        return False  # it says that it is something else: the filter did not hold
    return result != "success" or name != activity or not any(
        isinstance(t, dict) and t.get("type") == kind and isinstance(t.get("id"), str) and t["id"].strip()
        for t in (targets if isinstance(targets, list) else []))


def _read_audit_log(graph: _Http, ids: set[str], warnings: list[str]) -> tuple[Optional[list[dict[str, Any]]], int]:
    """The successful events of the Entra audit log that say who created one of the objects with these ids, or consented to
    it, and how many events cannot be placed. All or nothing: with one activity missing, "nobody consented" could not be told
    from "not read". Addresses and everything else the log knows about people are dropped here."""
    def of(value: Any, *keys: str) -> dict[str, Any]:
        return {k: value.get(k) for k in keys} if isinstance(value, dict) else {}

    def listed(value: dict[str, Any], key: str) -> list[Any]:
        return value[key] if isinstance(value.get(key), list) else []

    found = []
    lost = 0
    try:
        with graph.optional():
            for activity, (_, kind) in AUDIT_ACTIVITIES.items():
                for e in graph.paged_large("/v1.0/auditLogs/directoryAudits", {"$filter": f"activityDisplayName eq '{activity}'"}):
                    lost += _unplaced(e, activity, kind)
                    targets = [{**of(t, "id", "type"),
                                "modifiedProperties": [of(m, "displayName", "newValue") for m in listed(t, "modifiedProperties")
                                                       if isinstance(m, dict) and m.get("displayName") == ADMIN_CONSENT]}
                               for t in listed(e, "targetResources")
                               if isinstance(t, dict) and t.get("type") == kind and isinstance(t.get("id"), str) and t["id"] in ids]
                    if targets and e.get("result") == "success" and e.get("activityDisplayName") == activity:
                        who = e.get("initiatedBy") if isinstance(e.get("initiatedBy"), dict) else {}
                        found.append({**of(e, "id", "activityDisplayName", "activityDateTime"), "targetResources": targets,
                                      "initiatedBy": {"user": of(who.get("user"), "id", "userPrincipalName", "displayName"),
                                                      "app": of(who.get("app"), "servicePrincipalId", "displayName", "servicePrincipalName", "appId")}})
    except CollectionError as exc:
        warnings.append("Who created each identity and who consented to it not read" + _why([exc], "AuditLog.Read.All"))
        return None, 0
    if lost:
        warnings.append(f"Who created each identity and who consented to it not read from {lost} event(s) of the audit log: they do not say, in a "
                        "form that can be used, what happened, whether it succeeded or to what.")
    return found, lost


def _read_credential_use(
    graph: _Http, sps: list[dict[str, Any]], started_at: datetime, log_hours: int, warnings: list[str], progress: Callable[[str], None],
) -> tuple[Optional[dict[str, dict[str, tuple[str, datetime]]]], Optional[signins.SignInLog]]:
    """The last use of each credential and, when ``log_hours`` is not 0, the sign-ins of applications in the hours before the
    scan began: the credentials were read after that, so one that is not among them was not there."""
    needs = "AuditLog.Read.All and Entra ID P1"
    progress("Last use of each credential")
    report = None
    try:
        with graph.optional():
            sp_of_app = {str(sp.get("appId")).lower(): str(sp["id"]).lower() for sp in sps}
            report, unusable = signins.credential_report(graph.paged_large(signins.CREDENTIAL_REPORT), _now(), sp_of_app)
        if unusable:
            warnings.append(f"{unusable} row(s) of the credential report not used: without a credential, an application or a date that can be read")
        if not report:
            report = None  # as for the sign-in report: without P1 it can be empty, which proves nothing
            warnings.append("The credential report is empty (it needs Entra ID P1 and recorded sign-ins): the last use of each credential is not known")
    except CollectionError as exc:
        report = None
        warnings.append("Last use of each credential not read" + _why([exc], needs))

    if not log_hours:
        return report, None
    progress(f"Sign-ins of applications, last {log_hours} hours")
    with graph.optional():
        log, failed = signins.read_sign_in_log(graph.paged_slowly, started_at, log_hours, CollectionError)
    if log is None:
        warnings.append("Sign-in log of applications not read" + _why([failed], needs))
    elif failed:
        warnings.append(f"Sign-in log of applications read only from {iso_utc(log.since)} to {iso_utc(log.until)}, not from "
                        f"{iso_utc(log.asked_since)}" + _why([failed], needs))
    if log and log.unplaced:
        warnings.append(f"{log.unplaced} sign-in(s) of the log name no service principal and are not in any record")
    if log and log.empty:
        log = None
        warnings.append("The sign-in log has no successful sign-in of an application (it needs Entra ID P1): that proves nothing")
    return report, log


def _read_app_federation(graph: _Http, apps: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Federated credentials of every app registration: one listing with the relationship expanded, then one read per
    app only for the apps that listing did not cover. On 30,000 apps that is 31 requests instead of 30,000."""
    out: dict[str, list[dict[str, Any]]] = {}
    ids = {app["id"] for app in apps}
    try:
        for row in graph.paged_large("/v1.0/applications",
                                     {"$select": "id", "$expand": "federatedIdentityCredentials"}):
            fics = row.get("federatedIdentityCredentials")
            if isinstance(row.get("id"), str) and row["id"] in ids and isinstance(fics, list):
                out[row["id"]] = fics
    except CollectionError:
        out = {}  # the expanded listing is an optimisation: the reads one by one below give the same answer
    missing = [app["id"] for app in apps if app["id"] not in out]
    def one(app_id: str) -> list[dict[str, Any]]:
        return list(graph.paged(f"/v1.0/applications/{_seg(app_id)}/federatedIdentityCredentials"))

    found = _parallel(one, missing)
    out.update(zip(missing, found, strict=True))
    return {app["id"]: out[app["id"]] for app in apps}


def _part(row: dict[str, Any], key: str) -> dict[str, Any]:
    return row[key] if isinstance(row.get(key), dict) else {}


_NO_ANSWER: list[Any] = []  # in place of a setting whose container is not there: no setting is a list, so intake.py says it was not read


def _collect_mi_federation(
    arm: _Http, subs: list[dict[str, Any]], warnings: list[str], partial: set[str],
) -> dict[str, list[dict[str, Any]]]:
    """Federated credentials of every user-assigned managed identity, keyed by its service principal id."""
    out: dict[str, list[dict[str, Any]]] = {}
    unreadable = 0
    found: dict[Any, Optional[list[Any]]] = {}
    for n, sub in enumerate(subs):
        try:
            sub_id = _seg(sub.get("subscriptionId"))
            identities = found[n] = list(arm.paged(
                f"/subscriptions/{sub_id}/providers/Microsoft.ManagedIdentity/userAssignedIdentities",
                {"api-version": MANAGED_IDENTITY_API}))
            for mi in identities:
                principal = _part(mi, "properties").get("principalId")
                if not isinstance(principal, str) or not principal.strip() or not isinstance(mi.get("id"), str) or not mi["id"].strip():
                    continue  # told below
                out[principal] = [
                    {"id": f.get("id") or f.get("name"), "name": f.get("name"), "identity_id": mi.get("id"),
                     "issuer": _part(f, "properties").get("issuer"),
                     "subject": _part(f, "properties").get("subject"),
                     "audiences": _part(f, "properties").get("audiences") or []}
                    for f in arm.paged(f"{_mi_path(mi.get('id'))}/federatedIdentityCredentials",
                                       {"api-version": MANAGED_IDENTITY_API})
                ]
        except CollectionError as exc:
            unreadable += 1
            partial.add("mi_federated_credentials")
            warnings.append(f"Managed identity federated credentials not read for subscription {sub['subscriptionId']}. [{exc}]")
    if unreadable == len(subs):
        raise CollectionError("no subscription could be read")
    intake.Intake(warnings, partial).lists(intake.MANAGED_IDENTITIES, {
        n: [{"id": mi.get("id"), "principalId": _part(mi, "properties").get("principalId")} for mi in rows or []] for n, rows in found.items()})
    return out


def _collect_ai_accounts(arm: _Http, subs: list[dict[str, Any]], warnings: list[str]) -> list[dict[str, Any]]:
    """Azure OpenAI and AI Services accounts, with how they accept authentication. Keys themselves are never read."""
    out: list[dict[str, Any]] = []
    unreadable = 0
    for sub in subs:
        try:
            sub_id = _seg(sub.get("subscriptionId"))
            accounts = list(arm.paged(f"/subscriptions/{sub_id}/providers/Microsoft.CognitiveServices/accounts",
                                      {"api-version": COGNITIVE_SERVICES_API}))
        except CollectionError as exc:
            unreadable += 1
            warnings.append(f"AI accounts not read for subscription {sub['subscriptionId']}. [{exc}]")
            continue
        for a in accounts:
            if isinstance(a.get("kind"), str) and a["kind"].strip() and a["kind"] not in AI_KINDS:
                continue  # one without a kind stays: the check of the table leaves it out and says so
            props, networks = _part(a, "properties"), _part(a, "properties").get("networkAcls")
            settings = {
                # Azure leaves it out, or null, where nobody turned the keys off
                "disable_local_auth": False if props.get("disableLocalAuth") is None else props["disableLocalAuth"],
                "public_network_access": props.get("publicNetworkAccess"),
                "network_default_action": None if networks is None else networks.get("defaultAction") if isinstance(networks, dict)
                else _NO_ANSWER,
            } if isinstance(a.get("properties"), dict) else dict.fromkeys(
                ("disable_local_auth", "public_network_access", "network_default_action"), _NO_ANSWER)
            out.append({
                "id": a.get("id"), "name": a.get("name") or str(a.get("id")).rsplit("/", 1)[-1], "kind": a.get("kind"),
                "location": a.get("location"), "endpoint": props.get("endpoint"), "sku": _part(a, "sku").get("name"),
                **settings,
            })
    if unreadable == len(subs):
        raise CollectionError("no subscription could be read")
    return out


def _collect_azure_rbac(
    arm: _Http, subs: list[dict[str, Any]], warnings: list[str], partial: set[str], refused: set[str],
) -> list[dict[str, Any]]:
    """Role assignments of every readable subscription; one unreadable subscription only costs a warning and
    its id in ``refused``."""
    out: dict[str, dict[str, Any]] = {}
    unreadable = 0
    definitions: dict[Any, Optional[list[Any]]] = {}
    for n, sub in enumerate(subs):
        base = f"/subscriptions/{_seg(sub.get('subscriptionId'))}/providers/Microsoft.Authorization"
        try:
            definitions[n] = [{"name": d.get("name"), "roleName": _part(d, "properties").get("roleName")}
                              for d in arm.paged(f"{base}/roleDefinitions", {"api-version": "2022-04-01"})]
            role_names = {d["name"]: d["roleName"] for d in definitions[n] or [] if not intake.AZURE_DEFINITIONS.shape.missing(d)}
            assignments = list(arm.paged(f"{base}/roleAssignments", {"api-version": "2022-04-01"}))
        except CollectionError as exc:
            unreadable += 1
            partial.add("azure_role_assignments")
            refused.add(str(sub.get("subscriptionId")))
            warnings.append(f"Azure RBAC not read for subscription {sub['subscriptionId']}. [{exc}]")
            continue
        for ra in assignments:
            props = _part(ra, "properties")
            # without a type it may be of a service principal: the check of the table says so if it cannot be used
            if props.get("principalType") in (*_PEOPLE, "ForeignGroup", "Device"):
                continue
            definition = props.get("roleDefinitionId")
            def_guid = definition.rsplit("/", 1)[-1] if isinstance(definition, str) else None
            # assignments inherited from management groups show up in every subscription
            out[str(ra.get("id") or f"row {len(out)}")] = {
                "id": ra.get("id"),
                "principalId": props.get("principalId"),
                "roleName": role_names.get(def_guid, def_guid),
                "scope": props.get("scope"),
                # None when the assignment has no condition; a condition can narrow which roles it may grant
                "condition": props.get("condition"),
            }
    if unreadable == len(subs):
        raise CollectionError("no subscription could be read")
    # an assignment of a role without a name has only its id: whether it is Owner cannot be told
    intake.Intake(warnings, partial).lists(intake.AZURE_DEFINITIONS, definitions)
    return list(out.values())
