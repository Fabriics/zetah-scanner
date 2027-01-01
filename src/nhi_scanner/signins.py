"""Which credential each application signed in with, and from which networks.

Two reads of Microsoft Graph, both in beta because v1.0 returns neither, both with AuditLog.Read.All and Entra ID P1 or P2:

- the credential report gives the last sign-in of each secret and certificate;
- the sign-in log gives every successful sign-in of the applications, with the id of the credential, the address and the
  network. It is long, so it is read only when asked for, newest first, and added up while it is read.

A secret itself is never in either. Every value is checked for its shape here: nothing else of the log is kept.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Optional

from .snapshot import FIRST_DATE, iso_utc, parse_graph_datetime

SIGN_IN_LOG = "/beta/auditLogs/signIns"
CREDENTIAL_REPORT = "/beta/reports/appCredentialSignInActivities"
SIGN_IN_SELECT = ("id,createdDateTime,servicePrincipalId,servicePrincipalCredentialKeyId,federatedCredentialId,"
                  "clientCredentialType,ipAddress,autonomousSystemNumber,location,status,signInEventTypes")
MAX_LOG_HOURS = 30 * 24  # Entra keeps no more
# The log is read in slices, and only whole ones count. A slice that fits in one page doubles the next, one that takes long
# halves it: a quiet month takes minutes, and a tenant with thousands of sign-ins a minute still gets its latest ones
FIRST_SLICE, LONGEST_SLICE = timedelta(minutes=5), timedelta(hours=6)
LONG_SLICE_PAGES = 20
# Graph allows 5 requests to the logs every 10 seconds: asking slower costs less than being refused
LOG_PACE = 2.0
# Then the scan goes on with what it has: at that pace, about 450,000 sign-ins
MAX_LOG_SECONDS = 900.0
# Addresses kept for each credential in each network, the latest first
MAX_ADDRESSES = 5
# Networks kept for each credential: past it they are only counted
MAX_NETWORKS = 1000

NO_ID = "00000000-0000-0000-0000-000000000000"
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_COUNTRY = re.compile(r"[A-Z]{2}")
SECRET, CERTIFICATE, FEDERATED, UNKNOWN = "client_secret", "certificate", "federated", "unknown"
_KIND = {"clientsecret": SECRET, "certificate": CERTIFICATE, "clientassertion": CERTIFICATE, "secret": SECRET,
         "federatedidentitycredential": FEDERATED}


@dataclass
class NetworkUse:
    """What one credential did from one network, a pair of autonomous system number and country."""

    first: datetime
    last: datetime
    count: int = 0
    addresses: dict[str, datetime] = field(default_factory=dict)
    address_count: int = 0
    without_address: int = 0  # sign-ins whose address is missing, hidden in part or not one
    _seen: set[str] = field(default_factory=set, repr=False)

    def add(self, at: datetime, address: Optional[str]) -> None:
        self.count += 1
        self.first, self.last = min(self.first, at), max(self.last, at)
        if not address:
            self.without_address += 1
            return
        if address not in self._seen:
            self._seen.add(address)
            self.address_count += 1
        self.addresses[address] = max(at, self.addresses.get(address, at))
        if len(self.addresses) > 4 * MAX_ADDRESSES:
            self.addresses = self.latest()

    def join(self, other: "NetworkUse") -> None:
        self.count += other.count
        self.without_address += other.without_address
        self.first, self.last = min(self.first, other.first), max(self.last, other.last)
        self._seen |= other._seen
        self.address_count = len(self._seen)
        for address, at in other.addresses.items():
            self.addresses[address] = max(at, self.addresses.get(address, at))
        self.addresses = self.latest()

    def latest(self) -> dict[str, datetime]:
        return dict(sorted(self.addresses.items(), key=lambda kv: (kv[1], kv[0]), reverse=True)[:MAX_ADDRESSES])


@dataclass
class CredentialLog:
    """What one credential of one service principal did in the hours that were read."""

    kind: str
    first: datetime
    last: datetime
    count: int = 0
    networks: dict[tuple[Optional[int], Optional[str]], NetworkUse] = field(default_factory=dict)
    networks_left_out: int = 0  # sign-ins from networks past MAX_NETWORKS


@dataclass
class SignInLog:
    """The successful sign-ins of applications between ``since`` and ``until``."""

    since: datetime
    until: datetime
    asked_since: datetime
    # service principal id -> credential id -> its use
    uses: dict[str, dict[str, CredentialLog]] = field(default_factory=lambda: defaultdict(dict))
    # service principal id -> sign-ins without the id of a credential
    without_id: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    # sign-ins that name no service principal
    unplaced: int = 0
    # why it stopped before the time that was asked for
    cut: Optional[str] = None

    @property
    def empty(self) -> bool:
        return not (self.uses or self.without_id or self.unplaced)


def _guid(value: Any) -> Optional[str]:
    """An id as Entra writes it, or None: the empty one stands for no id."""
    text = value.strip().lower() if isinstance(value, str) and len(value) <= 64 else ""
    return text if _GUID.fullmatch(text) and text != NO_ID else None


def _address(value: Any) -> Optional[str]:
    """An address, or None when it is missing, hidden in part or the empty one."""
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    address = mapped or address
    return None if address.is_unspecified else str(address)


def _network(event: dict[str, Any]) -> tuple[Optional[int], Optional[str]]:
    number = event.get("autonomousSystemNumber")
    number = number if isinstance(number, int) and not isinstance(number, bool) and 0 < number < 2**32 else None
    location = event.get("location")
    country = location.get("countryOrRegion") if isinstance(location, dict) else None
    return number, country if isinstance(country, str) and _COUNTRY.fullmatch(country) else None


def _succeeded(event: dict[str, Any]) -> bool:
    status = event.get("status")
    code = status.get("errorCode") if isinstance(status, dict) else None
    return isinstance(code, int) and not isinstance(code, bool) and code == 0


def _by_an_application(event: dict[str, Any]) -> bool:
    kinds = event.get("signInEventTypes")
    return kinds is None or isinstance(kinds, list) and "servicePrincipal" in kinds


def _credential(event: dict[str, Any]) -> tuple[Optional[str], str]:
    """(id, kind) of what the application signed in with."""
    federated = _guid(event.get("federatedCredentialId"))
    if federated:
        return federated, FEDERATED
    said = event.get("clientCredentialType")
    kind = _KIND.get(said.lower(), UNKNOWN) if isinstance(said, str) else UNKNOWN
    return _guid(event.get("servicePrincipalCredentialKeyId")), kind


def add_sign_in(log: SignInLog, event: dict[str, Any], at: datetime) -> None:
    sp_id = _guid(event.get("servicePrincipalId"))
    if not sp_id:
        log.unplaced += 1
        return
    credential, kind = _credential(event)
    if not credential:
        log.without_id[sp_id] += 1
        return
    use = log.uses[sp_id].setdefault(credential, CredentialLog(kind=kind, first=at, last=at))
    use.kind = kind if use.kind == UNKNOWN else use.kind
    use.count += 1
    use.first, use.last = min(use.first, at), max(use.last, at)
    key = _network(event)
    if key not in use.networks:
        if len(use.networks) >= MAX_NETWORKS:
            use.networks_left_out += 1
            return
        use.networks[key] = NetworkUse(first=at, last=at)
    use.networks[key].add(at, _address(event.get("ipAddress")))


def _merge(log: SignInLog, part: SignInLog) -> None:
    """Add an earlier slice, read whole, to what later ones gave."""
    log.unplaced += part.unplaced
    for sp_id, n in part.without_id.items():
        log.without_id[sp_id] += n
    for sp_id, credentials in part.uses.items():
        for key, new in credentials.items():
            use = log.uses[sp_id].setdefault(key, new)
            if use is new:
                continue
            use.kind = new.kind if use.kind == UNKNOWN else use.kind
            use.count += new.count
            use.first, use.last = min(use.first, new.first), max(use.last, new.last)
            use.networks_left_out += new.networks_left_out
            for where, n in new.networks.items():
                known = use.networks.get(where)
                if known:
                    known.join(n)
                elif len(use.networks) < MAX_NETWORKS:
                    use.networks[where] = n
                else:
                    use.networks_left_out += n.count


def read_sign_in_log(pages: Callable[[str, dict[str, str], Callable[[], None]], Iterable[dict[str, Any]]], until: datetime, hours: int,
                     stopped_by: type[Exception]) -> tuple[Optional[SignInLog], Optional[Exception]]:
    """The log of the last ``hours``. ``pages(url, params, before_next)`` gives the rows of a listing and calls
    ``before_next`` between two pages. A slice that fails, or that comes after MAX_LOG_SECONDS, ends the reading: what is
    returned is whole from ``since`` to ``until``. (None, why) when not even the last minutes could be read."""
    until = until.replace(microsecond=0)
    asked = until - timedelta(hours=min(max(hours, 1), MAX_LOG_HOURS))
    started = last_call = time.monotonic()
    first = True
    log: Optional[SignInLog] = None
    calls = 0

    def pace() -> None:
        nonlocal last_call, first, calls
        if time.monotonic() - started > MAX_LOG_SECONDS:
            raise stopped_by(f"it takes longer than {MAX_LOG_SECONDS / 60:.0f} minutes")
        if not first:
            time.sleep(max(0.0, LOG_PACE - (time.monotonic() - last_call)))
        first, last_call, calls = False, time.monotonic(), calls + 1

    select: dict[str, str] = {"$select": SIGN_IN_SELECT, "$top": "1000"}

    def read(start: datetime, end: datetime) -> SignInLog:
        # both ends are included, because Graph filters this date only by "ge" and "le": the other slice has its own
        where = (f"createdDateTime ge {iso_utc(start)} and createdDateTime le {iso_utc(end)} and status/errorCode eq 0 "
                 "and signInEventTypes/any(t: t eq 'servicePrincipal')")
        part, seen = SignInLog(since=start, until=end, asked_since=start), set()
        pace()
        for event in pages(SIGN_IN_LOG, {"$filter": where, **select}, pace):
            at = parse_graph_datetime(event.get("createdDateTime"))
            if at is None:
                raise stopped_by("a sign-in has no date that can be read")
            if not (start <= at < end and _succeeded(event) and _by_an_application(event)):
                continue
            key = event.get("id")  # Entra can list one sign-in twice
            if isinstance(key, str):
                if key in seen:
                    continue
                seen.add(key)
            add_sign_in(part, event, at)
        return part

    end, size = until, FIRST_SLICE
    while end > asked:
        start = max(asked, end - size)
        before = calls
        try:
            try:
                part = read(start, end)
            except stopped_by as exc:
                if " -> 400" not in str(exc) or not select:
                    raise
                select.clear()  # both are only advised: without them the answer is the same, and longer
                before = calls
                part = read(start, end)
        except stopped_by as exc:
            if log is None:
                return None, exc
            log.cut = str(exc)
            return log, exc
        if log is None:
            log = SignInLog(since=start, until=until, asked_since=asked)
        _merge(log, part)
        log.since = end = start
        if calls - before == 1:
            size = min(size * 2, LONGEST_SLICE)
        elif calls - before > LONG_SLICE_PAGES:
            size = max(timedelta(seconds=size.total_seconds() // 2), timedelta(minutes=1))  # whole seconds, as the filter has them
    return log, None


def credential_report(rows: Iterable[dict[str, Any]], now: datetime, sp_of_app: dict[str, str]) -> tuple[dict[str, dict[str, tuple[str, datetime]]], int]:
    """Service principal id -> credential id -> (kind, last sign-in), and the rows that cannot be used. A date still to come,
    or older than Entra, says nothing. ``sp_of_app``: appId -> service principal id, for a row that gives only the first."""
    out: dict[str, dict[str, tuple[str, datetime]]] = defaultdict(dict)
    unusable = 0
    for row in rows:
        activity = row.get("signInActivity")
        # one that cannot be read is not "no use": it goes on without a date that can be right, and is counted
        raw = None if activity is None else activity.get("lastSignInDateTime") if isinstance(activity, dict) else "not a date"
        if raw in (None, ""):
            continue  # Entra lists the credential and reports no use of it
        at = parse_graph_datetime(raw)
        sp_id = _guid(row.get("servicePrincipalObjectId")) or sp_of_app.get(_guid(row.get("appId")) or "")
        federated = _guid(row.get("federatedCredentialId"))
        key = federated or _guid(row.get("keyId"))
        if not at or not FIRST_DATE <= at <= now + timedelta(days=1) or not sp_id or not key:
            unusable += 1
            continue
        said = row.get("keyType")
        kind = FEDERATED if federated else _KIND.get(said.lower(), UNKNOWN) if isinstance(said, str) else UNKNOWN
        known = out[sp_id].get(key)
        out[sp_id][key] = (kind if not known or known[0] == UNKNOWN else known[0], max(at, known[1]) if known else at)
    return dict(out), unusable
