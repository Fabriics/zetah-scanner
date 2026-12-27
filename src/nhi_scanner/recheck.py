"""The read anyone can repeat to check a proof: one GET, the permission it needs, and what to look for in the answer.

A proof says what the scan read. Whoever has to believe it (an auditor, the team that owns the application) should not have
to trust the scanner: these calls go to Microsoft, with the reader's own sign-in. They hold no token and no secret, and
nothing here runs them. An id that is not in the shape Microsoft gives it leaves the proof without a call: tenant text
never becomes part of an address.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

GRAPH_API = "https://graph.microsoft.com/v1.0"
ARM = "https://management.azure.com"
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")  # assignment ids are base64url: they may begin with "-" or "_"
# case matters for nothing here; no "." segment, which would climb to another resource
_SUB = r"/subscriptions/[0-9a-fA-F-]{36}"
_GROUP = r"/resourceGroups/(?u:[\w().-]{1,90})"  # the one name that can hold letters such as "à"
_ROLE_ASSIGNMENT = re.compile(
    rf"(?:{_SUB}(?:{_GROUP}(?:/providers/[A-Za-z0-9.]{{1,100}}(?:/[\w().-]{{1,260}}){{2,12}})?)?"
    r"|/providers/Microsoft\.Management/managementGroups/[\w().-]{1,90})?"
    r"/providers/Microsoft\.Authorization/roleAssignments/[0-9a-fA-F-]{36}", re.ASCII | re.IGNORECASE)
_IDENTITY = re.compile(
    rf"{_SUB}{_GROUP}/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[\w-]{{3,128}}",
    re.ASCII | re.IGNORECASE)

READ_APPS = "Application.Read.All"
READ_ROLES = "RoleManagement.Read.Directory"
READ_AZURE_ROLES = "Azure Reader (Microsoft.Authorization/roleAssignments/read)"
READ_AZURE_IDENTITIES = "Azure Reader (Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read)"
PERMISSIONS = frozenset({READ_APPS, READ_ROLES, READ_AZURE_ROLES, READ_AZURE_IDENTITIES})
# every form of what to look for that this module writes: the report repeats no other text from a file
EXPECT = re.compile(rf"(?:appRoleId is|principalId is|an owner whose id is|the credential whose id is) {_ID.pattern}")


@dataclass(frozen=True)
class Recheck:
    url: str
    permission: str  # the least that is needed to read it
    expect: Optional[str] = None  # what in the answer proves the item, when the item does not already name it

    def evidence(self) -> dict[str, str]:
        out = {"method": "GET", "url": self.url, "permission": self.permission}
        if self.expect:
            out["expect"] = self.expect
        return out


def _ok(*ids: Any) -> bool:
    return all(isinstance(i, str) and _ID.fullmatch(i) for i in ids)


def _plain(resource_id: Any, shape: re.Pattern[str]) -> bool:
    return (isinstance(resource_id, str) and shape.fullmatch(resource_id) is not None
            and not {".", ".."} & set(resource_id.split("/")))


def _address(resource_id: str) -> str:
    """The id as part of an address: a letter such as "à" becomes the percent-encoded bytes it is made of."""
    return "".join(c if c.isascii() else "".join(f"%{b:02X}" for b in c.encode()) for c in resource_id)


def app_permission(sp_id: Any, assignment_id: Any, role_id: Any) -> Optional[Recheck]:
    if not _ok(sp_id, assignment_id, role_id):
        return None
    return Recheck(f"{GRAPH_API}/servicePrincipals/{sp_id}/appRoleAssignments/{assignment_id}", READ_APPS, f"appRoleId is {role_id}")


def owners(collection: str, object_id: Any, owner_id: Any) -> Optional[Recheck]:
    if not _ok(object_id, owner_id):
        return None
    # no $select: Microsoft documents it on these two lists only as an advanced query
    return Recheck(f"{GRAPH_API}/{collection}/{object_id}/owners", READ_APPS, f"an owner whose id is {owner_id}")


def object_fields(collection: str, object_id: Any, fields: str, expect: Optional[str] = None) -> Optional[Recheck]:
    if not _ok(object_id):
        return None
    return Recheck(f"{GRAPH_API}/{collection}/{object_id}?$select={fields}", READ_APPS, expect)


def app_federated(app_object_id: Any, credential_id: Any) -> Optional[Recheck]:
    if not _ok(app_object_id, credential_id):
        return None
    # the list, not the credential alone: for that one Microsoft asks a permission that can also write
    return Recheck(f"{GRAPH_API}/applications/{app_object_id}/federatedIdentityCredentials", READ_APPS, f"the credential whose id is {credential_id}")


def identity_federated(identity_resource_id: Any, name: Any) -> Optional[Recheck]:
    if not _plain(identity_resource_id, _IDENTITY) or not _ok(name):
        return None
    return Recheck(f"{ARM}{_address(identity_resource_id)}/federatedIdentityCredentials/{name}?api-version=2024-11-30", READ_AZURE_IDENTITIES)


def directory_role(assignment_id: Any, principal_id: Any) -> Optional[Recheck]:
    if not _ok(assignment_id, principal_id):
        return None
    return Recheck(f"{GRAPH_API}/roleManagement/directory/roleAssignments/{assignment_id}?$expand=roleDefinition", READ_ROLES,
                   f"principalId is {principal_id}")


def azure_role(assignment_id: Any, principal_id: Any) -> Optional[Recheck]:
    if not _plain(assignment_id, _ROLE_ASSIGNMENT) or not _ok(principal_id):
        return None
    return Recheck(f"{ARM}{_address(assignment_id)}?api-version=2022-04-01", READ_AZURE_ROLES, f"principalId is {principal_id}")
