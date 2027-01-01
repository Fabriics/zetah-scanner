"""Attacks on the check of what Microsoft answered (intake.py): a text of the tenant that stops the scan, and a problem that
disappears without a word because of a value that could not be read."""

import copy
from datetime import datetime, timezone

import pytest
from test_collector import APP_SP, GRAPH_SP, ROUTES, _backend, _identity_routes, _sub_routes

from src.nhi_scanner import collector
from src.nhi_scanner.demo import build_demo_snapshot
from src.nhi_scanner.engine import run_scan

NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
BLANKS = [" ", "\t", "\u00a0", "\u3000"]
AZURE = _sub_routes("sub-a") | _identity_routes("sub-a")
ROLES = "/subscriptions/sub-a/providers/Microsoft.Authorization"


# whoever registers an app, or publishes one that the tenant uses, chooses its name: one name must not cost the whole scan
@pytest.mark.parametrize("blank", BLANKS)
@pytest.mark.parametrize("table", ["applications", "service_principals"])
def test_an_app_with_a_blank_name_does_not_stop_the_scan(table, blank):
    demo = build_demo_snapshot(NOW)
    row = getattr(demo, table)[0]
    row["displayName"] = blank
    assert row["id"] in {e.entity_id for e in run_scan(demo, now=NOW).entities}


@pytest.mark.parametrize("table, field", [
    ("app_federated_credentials", "issuer"), ("mi_federated_credentials", "issuer"), ("directory_role_assignments", "directoryScopeId")])
def test_another_blank_text_does_not_stop_the_scan(table, field):
    demo = build_demo_snapshot(NOW)
    rows = getattr(demo, table)
    (rows if isinstance(rows, list) else next(r for r in rows.values() if r))[0][field] = " "
    assert run_scan(demo, now=NOW).entities


def _scan(monkeypatch, changed=None):
    _backend(monkeypatch, routes={**ROUTES, **AZURE, **(changed or {})})
    p = run_scan(collector.collect())
    return {(f.rule_id, f.entity_id) for f in p.findings}, p.metadata.collection_warnings


def _damaged(url, path, bad):
    out = copy.deepcopy({**ROUTES, **AZURE}[url])
    at = out
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = bad
    return {url: out}


# the name of a permission or of a role is what the rules judge: without it the problem is gone, and the scan has to say so
@pytest.mark.parametrize("bad", [None, 7, [1]])
@pytest.mark.parametrize("rule, url, path", [
    ("NHI-PERM-001", f"/v1.0/servicePrincipals/{GRAPH_SP}", ("appRoles", 0, "value")),
    ("NHI-PERM-001", f"/v1.0/servicePrincipals/{GRAPH_SP}", ("appRoles", 0, "id")),
    ("NHI-PERM-001", f"/v1.0/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo", ("value", 0, "principalType")),
    ("NHI-RBAC-001", f"{ROLES}/roleDefinitions", ("value", 0, "name")),
    ("NHI-RBAC-001", f"{ROLES}/roleDefinitions", ("value", 0, "properties")),
    ("NHI-RBAC-001", f"{ROLES}/roleDefinitions", ("value", 0, "properties", "roleName")),
    ("NHI-RBAC-001", f"{ROLES}/roleAssignments", ("value", 0, "properties", "principalType")),
])
def test_a_problem_that_a_damaged_answer_hides_is_told(monkeypatch, rule, url, path, bad):
    found, warned = _scan(monkeypatch)
    assert (rule, APP_SP) in found
    now_found, now_warned = _scan(monkeypatch, _damaged(url, path, bad))
    assert (rule, APP_SP) in now_found or set(now_warned) - set(warned), f"{rule} is gone and no warning says why"
