"""Data contract of a scan.

Every scan — real or ``--demo`` — is materialised as a ``ZetahScanPayload`` and
validated here before it is written to disk.
"""

from __future__ import annotations

import hashlib
import uuid
from collections import Counter
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Literal, Optional

from pydantic import (
    UUID4,
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    StringConstraints,
    model_validator,
)

from . import __version__, owasp
from .snapshot import iso_utc


def _to_utc(value: datetime) -> datetime:
    try:
        return value.astimezone(timezone.utc)
    except OverflowError as exc:  # year 1 or 9999 pushed over the edge by its offset
        raise ValueError("the date is outside the calendar once converted to UTC") from exc


# ISO 8601, always UTC, always serialised with a trailing "Z".
UTCDateTime = Annotated[
    AwareDatetime,
    AfterValidator(_to_utc),
    PlainSerializer(iso_utc, return_type=str, when_used="json"),
]
NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
RuleId = Annotated[str, StringConstraints(pattern=r"^NHI-[A-Z]+-\d{3}$")]
# OWASP entries a finding is an instance of (see owasp.py): known codes only, no repeats, canonical order.
OwaspId = Literal[tuple(owasp.ENTRIES)]  # type: ignore[valid-type]  # the enum in the JSON Schema
OwaspIds = Annotated[list[OwaspId], Field(max_length=owasp.MAX_PER_FINDING), AfterValidator(owasp.check)]


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class EntityType(str, Enum):
    SERVICE_PRINCIPAL = "service_principal"
    APP_REGISTRATION = "app_registration"
    MANAGED_IDENTITY = "managed_identity"
    AI_AGENT = "ai_agent"
    # static keys that act as an identity for whoever holds them, e.g. the keys of an Azure OpenAI account
    API_KEY = "api_key"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}


class FindingCategory(str, Enum):
    SECRET_HYGIENE = "secret_hygiene"
    DORMANT_NHI = "dormant_nhi"
    EXCESSIVE_GRAPH_PERMISSIONS = "excessive_graph_permissions"
    AZURE_RBAC_PRIVILEGE = "azure_rbac_privilege"
    AI_AGENT_GOVERNANCE = "ai_agent_governance"
    # a path across identities, from a door an attacker can open to takeover or tenant-wide data
    ATTACK_CHAIN = "attack_chain"


class SeverityCounts(_Contract):
    critical: int = Field(0, ge=0)
    high: int = Field(0, ge=0)
    medium: int = Field(0, ge=0)
    low: int = Field(0, ge=0)


class EntityTypeCounts(_Contract):
    service_principal: int = Field(0, ge=0)
    app_registration: int = Field(0, ge=0)
    managed_identity: int = Field(0, ge=0)
    ai_agent: int = Field(0, ge=0)
    api_key: int = Field(0, ge=0)


class SummaryCounts(_Contract):
    by_severity: SeverityCounts
    by_entity_type: EntityTypeCounts
    total_entities: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    orphaned_identities: int = Field(ge=0)

    @classmethod
    def from_inventory(cls, entities: list[NHIEntity], findings: list[SecurityFinding]) -> SummaryCounts:
        sev = Counter(f.severity.value.lower() for f in findings)
        types = Counter(e.entity_type.value for e in entities)
        return cls(
            by_severity=SeverityCounts(**sev),
            by_entity_type=EntityTypeCounts(**types),
            total_entities=len(entities),
            total_findings=len(findings),
            orphaned_identities=sum(e.is_orphaned for e in entities),
        )


class ScanMetadata(_Contract):
    # Payloads written before the field existed (scanner 0.1.x) are version 1.
    contract_version: Literal[1, 2] = 1
    scan_id: UUID4 = Field(default_factory=uuid.uuid4)
    tenant_id: NonEmptyStr
    scan_timestamp: UTCDateTime = Field(default_factory=lambda: datetime.now(timezone.utc))
    scanner_version: NonEmptyStr = __version__
    hygiene_score: int = Field(ge=0, le=100)
    summary_counts: SummaryCounts
    # Rules that actually ran in this scan. Zetah only auto-resolves open findings
    # whose rule was evaluated, so a scan that could not read sign-in logs or Azure
    # RBAC never "resolves" dormancy/RBAC issues by omission.
    rules_evaluated: list[RuleId] = Field(default_factory=list)
    collection_warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Identity record (contract version 2)
#
# The record is the fact, the finding is the judgment: it describes every
# identity, clean ones included. Each section says where its data comes from,
# when it was read and whether it could be read at all, because "not read" is
# not "empty".
# --------------------------------------------------------------------------- #

CONTRACT_VERSION = 2
# People and groups listed by name in one section. An app can have a whole company assigned: the counts stay complete.
MAX_LISTED = 100
MAX_AUDIT_EVENTS = 20


class SectionStatus(str, Enum):
    READ = "read"
    # could not be read, or was not collected in this scan: unknown, not empty
    NOT_READ = "not_read"
    # the section does not exist for this kind of identity
    NOT_APPLICABLE = "not_applicable"


class _Section(_Contract):
    status: SectionStatus
    # the API reads the data comes from, e.g. "GET /v1.0/servicePrincipals"
    sources: list[NonEmptyStr] = Field(default_factory=list)
    read_at: Optional[UTCDateTime] = None
    # coverage limits worth knowing even when status is "read"
    note: Optional[str] = None

    @model_validator(mode="after")
    def _status_is_consistent(self) -> _Section:
        if self.status is SectionStatus.READ and not (self.sources and self.read_at):
            raise ValueError("a section that was read must state its sources and read_at")
        if self.status is not SectionStatus.READ:
            for name in type(self).model_fields:
                if name in _Section.model_fields:
                    continue
                value = getattr(self, name)
                if value not in (None, [], ""):
                    raise ValueError(f"section is {self.status.value} but '{name}' holds data")
        return self


class ProfileSection(_Section):
    description: Optional[str] = None
    notes: Optional[str] = None
    sign_in_audience: Optional[str] = None
    publisher_domain: Optional[str] = None


class AccountableObjectType(str, Enum):
    USER = "user"
    SERVICE_PRINCIPAL = "service_principal"
    OTHER = "other"


class Accountable(_Contract):
    object_id: NonEmptyStr
    object_type: AccountableObjectType
    user_principal_name: Optional[str] = None
    display_name: Optional[str] = None
    # None when the account status could not be read
    account_enabled: Optional[bool] = None
    # where the owner is set: on the service principal or on its app registration
    held_on: Optional[Annotated[str, StringConstraints(pattern=r"^(application|service_principal)$")]] = None


class OwnersSection(_Section):
    items: list[Accountable] = Field(default_factory=list)


class SponsorsSection(_Section):
    items: list[Accountable] = Field(default_factory=list)


class CredentialKind(str, Enum):
    CLIENT_SECRET = "client_secret"
    CERTIFICATE = "certificate"
    API_KEY = "api_key"


class Credential(_Contract):
    """Credential metadata only: secret values are never read."""

    key_id: Optional[str] = None
    kind: CredentialKind
    display_name: Optional[str] = None
    start: Optional[UTCDateTime] = None
    end: Optional[UTCDateTime] = None
    held_on: Annotated[str, StringConstraints(pattern=r"^(application|service_principal|resource)$")]


class CredentialsSection(_Section):
    items: list[Credential] = Field(default_factory=list)


class FederatedCredential(_Contract):
    """Trust in an external identity provider (workload identity federation): no secret exists, but whoever can
    obtain a token from ``issuer`` with this ``subject`` signs in as the identity."""

    id: Optional[str] = None
    name: Optional[str] = None
    issuer: NonEmptyStr
    # None for a flexible credential, whose matching expression Microsoft Graph v1.0 does not return, and for a subject that could not
    # be read: the scan then has a warning
    subject: Optional[str] = None
    audiences: list[str] = Field(default_factory=list)
    held_on: Annotated[str, StringConstraints(pattern=r"^(application|managed_identity)$")]


class FederatedCredentialsSection(_Section):
    items: list[FederatedCredential] = Field(default_factory=list)


class GraphPermission(_Contract):
    permission: NonEmptyStr
    assignment_id: NonEmptyStr


class GraphPermissionsSection(_Section):
    items: list[GraphPermission] = Field(default_factory=list)


class DelegatedPermission(_Contract):
    """A delegated permission (scope) consented to this client app: it acts as the signed-in user, within
    that user's own access."""

    resource: NonEmptyStr  # display name of the API, e.g. "Microsoft Graph"
    resource_id: NonEmptyStr  # object ID of the API's service principal
    scope: NonEmptyStr  # e.g. "Mail.Read", "offline_access"
    # an administrator consented for every user of the tenant (consentType "AllPrincipals")
    all_users: bool
    # users who consented for themselves (consentType "Principal")
    user_count: int = Field(ge=0)

    @model_validator(mode="after")
    def _someone_consented(self) -> DelegatedPermission:
        if not self.all_users and self.user_count == 0:
            raise ValueError("a delegated permission is consented for all users or for at least one user")
        return self


class Person(_Contract):
    """A user on whose behalf the app holds a consent of its own. Usually they gave it themselves, but an administrator
    can create it for them. Without a name, only the id was read: see the section's note."""

    object_id: NonEmptyStr
    user_principal_name: Optional[str] = None
    display_name: Optional[str] = None
    account_enabled: Optional[bool] = None


class DelegatedPermissionsSection(_Section):
    items: list[DelegatedPermission] = Field(default_factory=list)
    # users with a consent of their own (consentType "Principal"), at most MAX_LISTED of the ``user_consent_count`` counted. None in payloads
    # written before 0.4. Who consented for every user is not in the grant: only the audit log says it.
    user_consents: list[Person] = Field(default_factory=list, max_length=MAX_LISTED)
    user_consent_count: Optional[int] = Field(None, ge=0)

    @model_validator(mode="after")
    def _count_covers_the_list(self) -> DelegatedPermissionsSection:
        if len(self.user_consents) > (self.user_consent_count or 0):
            raise ValueError("more consenting users are listed than counted")
        return self


class PrincipalType(str, Enum):
    USER = "user"
    GROUP = "group"
    SERVICE_PRINCIPAL = "service_principal"
    OTHER = "other"


class AssignedPrincipal(_Contract):
    object_id: NonEmptyStr
    object_type: PrincipalType
    display_name: Optional[str] = None
    # the oldest of its assignments to this app
    assigned_at: Optional[UTCDateTime] = None


class AssignmentsSection(_Section):
    """Who was given this app: users, groups (members not expanded) and other applications that may call it."""

    # at most MAX_LISTED, groups first (one can stand for the whole company) but with some of every type. When ``total`` is higher the list is cut, and
    # a principal that leaves it from one scan to the next may still be assigned.
    items: list[AssignedPrincipal] = Field(default_factory=list, max_length=MAX_LISTED)
    total: Optional[int] = Field(None, ge=0)
    users: Optional[int] = Field(None, ge=0)
    groups: Optional[int] = Field(None, ge=0)
    service_principals: Optional[int] = Field(None, ge=0)
    # False: anyone in the tenant can sign in to the app, assigned or not, so the list is not who can use it.
    # None: not read.
    assignment_required: Optional[bool] = None

    @model_validator(mode="after")
    def _counts_cover_the_list(self) -> AssignmentsSection:
        listed = Counter(p.object_type for p in self.items)
        counted = {PrincipalType.USER: self.users, PrincipalType.GROUP: self.groups,
                   PrincipalType.SERVICE_PRINCIPAL: self.service_principals}
        if len(self.items) > (self.total or 0) or any(listed[t] > (n or 0) for t, n in counted.items()) \
                or sum(n or 0 for n in counted.values()) > (self.total or 0):
            raise ValueError("the counts of who is assigned do not cover the list")
        return self


class DirectoryRole(_Contract):
    role: NonEmptyStr
    role_template_id: Optional[str] = None
    directory_scope: NonEmptyStr = "/"
    assignment_id: NonEmptyStr


class DirectoryRolesSection(_Section):
    items: list[DirectoryRole] = Field(default_factory=list)


class AzureRole(_Contract):
    role: NonEmptyStr
    scope: NonEmptyStr
    assignment_id: NonEmptyStr


class AzureRolesSection(_Section):
    items: list[AzureRole] = Field(default_factory=list)


class SignInKind(str, Enum):
    """How an app takes part in a sign-in: as the client that asks for access, or as the API that is called."""

    CLIENT_FOR_USERS = "client_for_users"
    CLIENT_APP_ONLY = "client_app_only"
    API_FOR_USERS = "api_for_users"
    API_APP_ONLY = "api_app_only"


class SignInUse(_Contract):
    kind: SignInKind
    last: UTCDateTime


class ActivitySection(_Section):
    # None with status "read" means no sign-in was recorded
    last_sign_in: Optional[UTCDateTime] = None
    # The last sign-in of each kind Entra reports, in the order of SignInKind. Empty: none reported. None: not known, as in
    # payloads written before 0.4 or when one of the dates cannot be used.
    uses: Optional[list[SignInUse]] = Field(None, max_length=len(SignInKind))


class NetworkUse(_Contract):
    """The sign-ins of one credential from one network: an autonomous system number and a country, None when Entra gives none."""

    asn: Optional[int] = Field(None, ge=1, lt=2**32)
    country: Optional[Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")]] = None
    sign_ins: int = Field(ge=1)
    first: UTCDateTime
    last: UTCDateTime
    # the latest ones; ``address_count`` counts them all, and is 0 when Entra hid them
    addresses: list[Annotated[str, StringConstraints(pattern=r"^[0-9a-f:.]{2,45}$")]] = Field(default_factory=list, max_length=5)
    address_count: int = Field(0, ge=0)
    # the sign-ins of these whose address Entra hid, in whole or in part: with one, the addresses are not all of them. None: not counted
    sign_ins_without_address: Optional[int] = Field(None, ge=0)


class CredentialUse(_Contract):
    """One credential an application signed in with. The credential itself is never read, only its id."""

    key_id: NonEmptyStr
    kind: Annotated[str, StringConstraints(pattern=r"^(client_secret|certificate|federated|unknown)$")]
    last: UTCDateTime
    # False: the application does not have it now. It was removed, or it was added and removed between two scans. None: this scan
    # cannot tell.
    listed: Optional[bool] = None
    # In the hours of the log that were read. None: the log was not read. 0: only the report knows this credential.
    sign_ins: Optional[int] = Field(None, ge=0)
    first_in_log: Optional[UTCDateTime] = None
    last_in_log: Optional[UTCDateTime] = None
    # at most MAX_LISTED, the latest first, of the ``network_count`` seen
    networks: list[NetworkUse] = Field(default_factory=list, max_length=MAX_LISTED)
    network_count: Optional[int] = Field(None, ge=0)


class CredentialUseSection(_Section):
    # The credentials with a use, at most MAX_LISTED of ``total``: first those the application does not have, then the latest used
    items: list[CredentialUse] = Field(default_factory=list, max_length=MAX_LISTED)
    total: Optional[int] = Field(None, ge=0)
    # The sign-in log was read whole between these two. None: it was not read.
    log_since: Optional[UTCDateTime] = None
    log_until: Optional[UTCDateTime] = None
    # sign-ins of the log that do not name the credential
    sign_ins_without_credential: Optional[int] = Field(None, ge=0)


class AuditAction(str, Enum):
    CREATED = "created"
    CONSENTED = "consented"


class Actor(_Contract):
    """Who did something, as the audit log names them. The log does not always give an id."""

    object_type: PrincipalType
    object_id: Optional[NonEmptyStr] = None
    user_principal_name: Optional[str] = None
    display_name: Optional[str] = None


class AuditEvent(_Contract):
    event_id: NonEmptyStr
    action: AuditAction
    at: UTCDateTime
    # None: the log does not say who
    by: Optional[Actor] = None
    # For a consent: given as an administrator, or by a user for themselves. None when the log does not say.
    as_admin: Optional[bool] = None


class AuditTrailSection(_Section):
    """Who created the identity and who consented to it, from the Entra audit log. The log forgets after 7 or 30 days, so an
    event that leaves this list still happened: whoever stores the scans should keep it."""

    # creations first, then consents given as an administrator, then the others; the latest first
    items: list[AuditEvent] = Field(default_factory=list, max_length=MAX_AUDIT_EVENTS)
    # all the events found, listed or not: when it is higher than the list, the list was cut
    total: Optional[int] = Field(None, ge=0)

    @model_validator(mode="after")
    def _total_covers_the_list(self) -> AuditTrailSection:
        if len(self.items) > (self.total or 0):
            raise ValueError("the count of the events does not cover the list")
        return self


class IdentityRecord(_Contract):
    profile: ProfileSection
    owners: OwnersSection
    sponsors: SponsorsSection
    credentials: CredentialsSection
    federated_credentials: FederatedCredentialsSection
    graph_permissions: GraphPermissionsSection
    delegated_permissions: DelegatedPermissionsSection
    directory_roles: DirectoryRolesSection
    azure_roles: AzureRolesSection
    activity: ActivitySection
    # Added in 0.4: absent from payloads written before, which is "not read", never "nobody"
    assignments: Optional[AssignmentsSection] = None
    audit_trail: Optional[AuditTrailSection] = None
    credential_use: Optional[CredentialUseSection] = None


class NHIEntity(_Contract):
    entity_id: NonEmptyStr
    app_id: Optional[str] = None
    display_name: NonEmptyStr
    entity_type: EntityType
    created_datetime: Optional[UTCDateTime] = None
    last_sign_in: Optional[UTCDateTime] = None
    is_enabled: bool = True
    owners: list[str] = Field(default_factory=list)
    # Derived from ``owners``; always recomputed, never trusted from input.
    # Managed identities (bound to an Azure resource), Microsoft first-party service
    # principals and apps published by other organizations have no tenant owners by
    # design, so they never count.
    # Entra Agent ID identities whose sponsors could not be read are unknown, not orphaned.
    is_orphaned: bool = False
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
    # Contract version 2: the full record of the identity. Absent in version 1 payloads.
    record: Optional[IdentityRecord] = None

    @model_validator(mode="after")
    def _derive_orphaned(self) -> NHIEntity:
        ownerless_by_design = (
            self.raw_metadata.get("servicePrincipalType") == "ManagedIdentity"
            or self.raw_metadata.get("is_microsoft_first_party") is True
            or self.raw_metadata.get("is_external_app") is True
            or self.raw_metadata.get("sponsors_unknown") is True
            or self.raw_metadata.get("owners_unknown") is True  # not read is not "nobody"
            or self.raw_metadata.get("is_azure_resource") is True  # Azure resources have no owner field
        )
        orphaned = not self.owners and not ownerless_by_design
        if self.is_orphaned != orphaned:
            # bypass validate_assignment to avoid re-entering this validator
            object.__setattr__(self, "is_orphaned", orphaned)
        return self


def compute_finding_id(tenant_id: str, entity_id: str, rule_id: str) -> str:
    """Deterministic across scans: same tenant + entity + rule => same finding."""
    return hashlib.sha256(f"{tenant_id}{entity_id}{rule_id}".encode()).hexdigest()


class SecurityFinding(_Contract):
    finding_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    rule_id: RuleId
    category: FindingCategory
    severity: Severity
    entity_id: NonEmptyStr
    entity_name: NonEmptyStr
    title: NonEmptyStr
    description: NonEmptyStr
    attack_path_context: NonEmptyStr
    remediation_cli: NonEmptyStr
    evidence: dict[str, Any] = Field(default_factory=dict)
    # Contract version 2: set from the rule that emitted the finding, never by the finding itself.
    owasp: OwaspIds = Field(default_factory=list)

    @classmethod
    def create(cls, *, tenant_id: str, entity: NHIEntity, rule_id: str, **fields: Any) -> SecurityFinding:
        return cls(
            finding_id=compute_finding_id(tenant_id, entity.entity_id, rule_id),
            rule_id=rule_id,
            entity_id=entity.entity_id,
            entity_name=entity.display_name,
            **fields,
        )


class ZetahScanPayload(_Contract):
    metadata: ScanMetadata
    entities: list[NHIEntity]
    findings: list[SecurityFinding]

    @model_validator(mode="after")
    def _check_integrity(self) -> ZetahScanPayload:
        entity_ids = [e.entity_id for e in self.entities]
        dupes = [k for k, n in Counter(entity_ids).items() if n > 1]
        if dupes:
            raise ValueError(f"duplicate entity_id(s): {dupes}")

        with_record = sum(e.record is not None for e in self.entities)
        if self.metadata.contract_version >= 2 and with_record != len(self.entities):
            raise ValueError("contract version 2 requires a record on every entity")
        if self.metadata.contract_version == 1 and with_record:
            raise ValueError("contract version 1 payloads carry no identity record")
        if self.metadata.contract_version == 1 and any(f.owasp for f in self.findings):
            raise ValueError("contract version 1 payloads carry no OWASP mapping")

        known = set(entity_ids)
        tenant = self.metadata.tenant_id
        seen: set[str] = set()
        for f in self.findings:
            if f.entity_id not in known:
                raise ValueError(f"finding {f.rule_id} references unknown entity {f.entity_id}")
            if f.finding_id != compute_finding_id(tenant, f.entity_id, f.rule_id):
                raise ValueError(f"finding_id mismatch for {f.rule_id} on {f.entity_id}")
            if f.finding_id in seen:
                raise ValueError(f"duplicate finding {f.rule_id} on {f.entity_id}")
            seen.add(f.finding_id)
            if self.metadata.rules_evaluated and f.rule_id not in self.metadata.rules_evaluated:
                raise ValueError(f"finding {f.rule_id} emitted by a rule not listed in rules_evaluated")

        expected = SummaryCounts.from_inventory(self.entities, self.findings)
        if self.metadata.summary_counts != expected:
            raise ValueError("metadata.summary_counts does not match entities/findings")
        return self
