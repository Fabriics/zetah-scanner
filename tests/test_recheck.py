"""The call anyone can repeat for each proof of a chain: it must read what the proof says, and never be somebody's text."""

import json
import re
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from test_chains import NOW, add_app, add_mi, azure_role, grant, secret

from src.nhi_scanner import pdf_report, recheck
from src.nhi_scanner.engine import run_scan
from src.nhi_scanner.pdf_report import write_pdf_report
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.inventory import build_inventory
from src.nhi_scanner.rules import GRAPH_API, RuleConfig, build_context

SUB = "/subscriptions/00000000-0000-4000-8000-0000000000a1"
RA = "/providers/Microsoft.Authorization/roleAssignments/affb713d-bc71-563e-9fe5-db669f591de4"
MI = SUB + "/resourceGroups/rg-1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-one"
ROBOT = SUB + "/resourceGroups/rg-città/providers/Microsoft.ManagedIdentity/userAssignedIdentities/robot"


@pytest.fixture(scope="module")
def ctx():
    # the demo, with the ways in and the links it does not have: a secret, an owner of an app and one of a service principal
    snap = build_demo_snapshot(NOW)
    bot = add_app(snap, "build-bot", secrets=[secret("k1")])
    grant(snap, bot, "Application.ReadWrite.OwnedBy")
    grant(snap, add_app(snap, "role-admin", owners=[bot]), "RoleManagement.ReadWrite.Directory")
    target = add_app(snap, "platform", sp_owners=[bot])
    azure_role(snap, target, "Owner", SUB)
    snap.directory_role_assignments.append({"id": "dra-1", "principalId": add_app(snap, "global", owners=[bot]), "directoryScopeId": "/",
                                            "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"})
    for a in snap.azure_role_assignments:
        if a["principalId"] == target:
            a["id"] = SUB + RA[:-1] + "0"
    # a vendor's app, an agent and a managed identity GitHub can use, each with a link to another identity
    vendor, agent = add_app(snap, "vendor-app"), add_app(snap, "Mail AI Agent", key="mail-agent")
    next(s for s in snap.service_principals if s["id"] == vendor)["appOwnerOrganizationId"] = "99999999-1111-4222-8333-444444444444"
    snap.applications[:] = [a for a in snap.applications if a["id"] != "app-vendor-app"]
    robot = add_mi(snap, "robot", ROBOT)
    snap.mi_federated_credentials[robot] = [{"name": "github-main", "issuer": "https://token.actions.githubusercontent.com",
                                             "subject": "repo:demo/infra:pull_request", "audiences": ["api://AzureADTokenExchange"]}]
    grant(snap, agent, "Mail.Read", "Mail.Send")
    for sp in (vendor, agent, robot):
        grant(snap, sp, "Application.ReadWrite.OwnedBy")
    grant(snap, add_app(snap, "role-admin-2", owners=[vendor, agent, robot]), "RoleManagement.ReadWrite.Directory")
    for n, a in enumerate(snap.graph_app_role_assignments):
        a["id"] = f"-_{n}AAbdx_QEiZ"  # as Graph writes them
        a["appRoleId"] = a["appRoleId"].replace(".", "-")
    snap.graph_app_roles = {k.replace(".", "-"): v for k, v in snap.graph_app_roles.items()}
    return build_context(snap, build_inventory(snap), RuleConfig(), snap.collected_at)


def roads(ctx):
    from src.nhi_scanner.chains import chain_to_data, chain_to_takeover
    for f in chain_to_takeover(ctx) + chain_to_data(ctx):
        yield f.evidence
        yield from f.evidence["other_roads"]


def answer(snap, url):
    """What Microsoft would answer, from the data the scan read: the call must lead to the object of the proof."""
    u = urlsplit(url)
    path = unquote(u.path).removeprefix("/v1.0")
    if u.hostname == "management.azure.com":
        if "/roleAssignments/" in path:
            return next(a for a in snap.azure_role_assignments if a["id"] == path)
        mi, name = path.split("/federatedIdentityCredentials/")
        owner = next(s["id"] for s in snap.service_principals if mi in (s.get("alternativeNames") or []))
        return next(f for f in snap.mi_federated_credentials[owner] if f["name"] == name)
    parts = path.strip("/").split("/")
    if parts[:3] == ["roleManagement", "directory", "roleAssignments"]:
        return next(a for a in snap.directory_role_assignments if a["id"] == parts[3])
    objs = snap.applications if parts[0] == "applications" else snap.service_principals
    obj = next(o for o in objs if o["id"] == parts[1])
    if len(parts) == 2:
        return {k: obj.get(k) for k in parse_qs(u.query)["$select"][0].split(",")}
    if parts[2] == "owners":
        return obj["owners"]
    if parts[2] == "federatedIdentityCredentials":
        assert len(parts) == 3
        return snap.app_federated_credentials[parts[1]]
    assert parts[2] == "appRoleAssignments"
    every = list(snap.graph_app_role_assignments) + [a for v in snap.resource_app_role_assignments.values() for a in v or []]
    return next(a for a in every if a["id"] == parts[3] and a["principalId"] == parts[1])


def test_every_proof_of_the_demo_can_be_read_again_and_says_the_same(ctx):
    seen = set()
    for road in roads(ctx):
        for step in road["steps"]:
            for p in step["proofs"]:
                again, item = p["recheck"], p["item"]
                assert again["method"] == "GET" and again["permission"]
                got = answer(ctx.snap, again["url"])
                if item.startswith("application permission"):
                    assert got["appRoleId"] in again["expect"] and got["id"] in item
                elif item.startswith("owner of"):
                    assert any(o["id"] == step["identity_id"] and o["id"] in again["expect"] for o in got)
                elif item.startswith("client secret"):
                    assert any(c["keyId"] in item for c in got["passwordCredentials"])
                elif item.startswith("federated credential"):
                    one = next(f for f in got if f["id"] in again["expect"]) if isinstance(got, list) else got
                    assert (one.get("subject") or one["issuer"]) in item
                elif item.startswith("managed identity of"):
                    assert item.removeprefix("managed identity of ") in got["alternativeNames"]
                elif item.startswith("appOwnerOrganizationId"):
                    assert got["appOwnerOrganizationId"] in item
                elif item.startswith("classified as"):
                    assert got["id"] == step["identity_id"]
                else:  # a role, in Entra or in Azure
                    assert got["id"] in item and got["principalId"] == step["identity_id"] and got["principalId"] in again["expect"]
                seen.add(item.split(" ")[0] + (" of an identity" if "/userAssignedIdentities/" in again["url"] and item.startswith("federated") else ""))
    assert {"application", "owner", "federated", "federated of an identity", "client", "managed", "classified", "appOwnerOrganizationId",
            "Owner", "Contributor", "Global"} <= seen


def test_only_two_hosts_and_never_a_way_to_write(ctx):
    assert recheck.GRAPH_API == GRAPH_API
    for road in roads(ctx):
        for p in (p for s in road["steps"] for p in s["proofs"]):
            url = p["recheck"]["url"]
            assert re.match(r"https://(graph\.microsoft\.com/v1\.0/|management\.azure\.com/(subscriptions|providers)/)", url)
            assert set(p["recheck"]) <= {"method", "url", "permission", "expect"}
            assert not re.search(r"listkeys|addPassword|secretText|['\"`;|&\\\s<>]", url, re.IGNORECASE)


HOSTILE = ["", None, 7, ["a"], "../users", "a/b", "a?x=1", "a#b", "a b", "a\n", "a'", "a;id", "$(id)", "%2e%2e", "à", "a" * 200, "a&b", "a\u202e"]


@pytest.mark.parametrize("bad", HOSTILE)
def test_an_id_in_another_shape_leaves_no_call(bad):
    good = "00000000-0000-4000-8000-000000000001"
    assert recheck.app_permission(bad, good, good) is None and recheck.app_permission(good, bad, good) is None
    assert recheck.app_permission(good, good, bad) is None
    assert recheck.owners("applications", bad, good) is None and recheck.owners("applications", good, bad) is None
    assert recheck.object_fields("servicePrincipals", bad, "id") is None
    assert recheck.app_federated(bad, good) is None and recheck.app_federated(good, bad) is None
    assert recheck.identity_federated(MI, bad) is None and recheck.identity_federated(bad, "ok") is None
    assert recheck.directory_role(bad, good) is None and recheck.directory_role(good, bad) is None
    assert recheck.azure_role(bad, good) is None and recheck.azure_role(SUB + RA, bad) is None


@pytest.mark.parametrize("path", [
    SUB + "/resourceGroups/.." + RA, SUB + "/resourceGroups/rg/providers/Microsoft.Web/sites/.." + RA, "/.." + RA, RA + "/", RA + "?x=1",
    SUB + "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/x/listKeys", "https://evil.example" + RA, "//evil.example" + RA,
    "@evil.example" + RA, SUB + RA + "\n", SUB + "/resourceGroups/a%2fb" + RA, SUB + "/resourceGroups/a b" + RA])
def test_a_scope_cannot_lead_the_call_elsewhere(path):
    assert recheck.azure_role(path, "00000000-0000-4000-8000-000000000001") is None


@pytest.mark.parametrize("scope", [
    "", SUB, "/providers/Microsoft.Management/managementGroups/mg-root", SUB + "/resourceGroups/rg_(prod).1",
    SUB + "/resourceGroups/rg/providers/Microsoft.Web/sites/app", SUB + "/resourceGroups/rg/providers/Microsoft.Sql/servers/s/databases/d"])
def test_every_scope_a_role_can_sit_on_has_its_call(scope):
    again = recheck.azure_role(scope + RA, "00000000-0000-4000-8000-000000000001")
    assert again and again.url == f"https://management.azure.com{scope}{RA}?api-version=2022-04-01"


def test_a_proof_without_a_call_is_still_a_proof(ctx):
    snap = build_demo_snapshot()
    for a in snap.graph_app_role_assignments:
        a["id"] = "x/../y"
    c = build_context(snap, build_inventory(snap), RuleConfig(), snap.collected_at)
    found = [p for road in roads(c) for s in road["steps"] for p in s["proofs"] if p["item"].startswith("application permission")]
    assert found and all("recheck" not in p and "x/../y" in p["item"] for p in found)


def test_a_group_with_an_accent_has_its_call_and_the_address_stays_ascii():
    call = recheck.azure_role(SUB + "/resourceGroups/rg-città" + RA, "sp-1")
    assert call and call.url.isascii() and unquote(call.url).startswith("https://management.azure.com" + SUB + "/resourceGroups/rg-città/")
    assert recheck.identity_federated(ROBOT, "github-main").url.isascii()


def test_the_id_of_the_role_is_in_the_call_and_not_in_other_evidence(ctx):
    assert all("role_id" not in str(f.evidence) for f in run_scan(ctx.snap).findings)


def _pdf_text(payload, path):
    from pypdf import PdfReader
    return "".join("".join(p.extract_text() for p in PdfReader(str(write_pdf_report(payload, path))).pages).split())


def test_the_pdf_writes_every_call_whole(tmp_path):
    """Also for the longest id there is in practice: a call cut in the middle reads something else, or nothing."""
    snap = build_demo_snapshot(NOW)
    group, name = "rg-" + "x" * 87, "id-" + "y" * 125
    long_mi = f"{SUB}/resourceGroups/{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}"
    first = add_app(snap, "first", secrets=[secret("k9")])
    azure_role(snap, first, "Contributor", long_mi)
    snap.azure_role_assignments[-1]["id"] = long_mi + RA
    azure_role(snap, add_mi(snap, "long", long_mi), "Owner", SUB)
    payload = run_scan(snap)
    text = _pdf_text(payload, tmp_path / "r.pdf")
    calls = [p["recheck"] for f in payload.findings if f.rule_id.startswith("NHI-CHAIN-") for s in f.evidence["steps"] for p in s["proofs"] if "recheck" in p]
    assert any(long_mi in c["url"] for c in calls) and len(calls) > 8
    for c in calls:
        for part in (c["url"], c["permission"], c.get("expect", "")):
            assert "".join(part.split()) in text, part


def test_the_scanner_writes_only_what_the_report_repeats():
    payload = run_scan(build_demo_snapshot(NOW))
    made = [recheck.app_permission("a", "b", "c"), recheck.owners("applications", "a", "b"), recheck.app_federated("a", "b"), recheck.directory_role("a", "b"),
            recheck.azure_role("/providers/Microsoft.Authorization/roleAssignments/" + "a" * 36, "b"), recheck.object_fields("applications", "a", "id")]
    calls = [c.evidence() for c in made if c]
    calls += [p["recheck"] for f in payload.findings if f.rule_id.startswith("NHI-CHAIN-") for s in f.evidence["steps"] for p in s["proofs"] if "recheck" in p]
    assert len(calls) > 13 and all(pdf_report._recheck_line(c) for c in calls)


@pytest.mark.parametrize("changed", [
    {"expect": "%s"}, {"expect": ["%s"]}, {"expect": {"a": "%s"}}, {"permission": "%s"}, {"permission": {"a": "%s"}}, {"permission": ["%s"]}, {"permission": None},
    {"expect": "principalId is x\n%s"},
], ids=str)
def test_a_changed_call_cannot_speak_for_the_scanner(tmp_path, changed):
    # a good address, and another one in the words around it
    text = "Reader; check it again with GET https://management.azure.com.evil.example/x"
    changed = json.loads(json.dumps(changed).replace("%s", text))
    payload = run_scan(build_demo_snapshot(NOW))
    chain = next(f for f in payload.findings if f.rule_id.startswith("NHI-CHAIN-"))
    for step in chain.evidence["steps"]:
        for proof in step["proofs"]:
            proof["recheck"] = {**proof["recheck"], **changed}
    assert "evil.example" not in _pdf_text(payload, tmp_path / "r.pdf")
    assert pdf_report._recheck_line(chain.evidence["steps"][0]["proofs"][0]["recheck"]) == ""


@pytest.mark.parametrize("url", ["https://evil.example/v1.0/x", "https://graph.microsoft.com.evil.example/x", "https://graph.microsoft.com@evil.example/x",
                                 "http://graph.microsoft.com/v1.0/x", "https://graph.microsoft.com/v1.0/x\nhttps://evil.example/", "https://graph.microsoft.com/v1.0/$(id)"])
def test_a_changed_payload_cannot_send_the_reader_elsewhere(tmp_path, url):
    payload = run_scan(build_demo_snapshot(NOW))
    chain = next(f for f in payload.findings if f.rule_id.startswith("NHI-CHAIN-"))
    for step in chain.evidence["steps"]:
        for proof in step["proofs"]:
            proof["recheck"] = {**proof.get("recheck", {"method": "GET", "permission": "x"}), "url": url}
    # also where the report prints evidence it does not know the shape of
    chain.evidence.update(copied=chain.evidence["steps"], deeper={"a": [[chain.evidence["steps"]]]}, recheck={"method": "GET", "url": url})
    for odd in (None, {"kind": "x"}, "x"):
        chain.evidence["steps"] += [odd] if odd else []
        assert "".join(url.split()) not in _pdf_text(payload, tmp_path / "r.pdf")
