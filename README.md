# zetah-scanner

[![tests](https://github.com/Fabriics/zetah-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/Fabriics/zetah-scanner/actions/workflows/tests.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
![Python 3.13 | 3.14](https://img.shields.io/badge/python-3.13%20%7C%203.14-blue.svg)
![Read-only](https://img.shields.io/badge/tenant%20access-read--only-brightgreen.svg)

**A free, read-only Entra Agent ID readiness check for Microsoft Entra ID.** Find the AI agents and other
non-human identities already living in your tenant, see who is accountable for each, and know which
ones to bring under governance first.

Microsoft Entra Agent ID gives agents a proper identity and a sponsor. The agents built before it are
still there: app registrations from pilots, reused managed identities, client secrets valid for years,
tenant-wide Microsoft Graph permissions, often nobody accountable. `zetah-scanner` reads your tenant,
inventories every non-human identity (Agent ID agents included) and reports the combinations that turn
one compromised agent or app into a tenant-wide incident.

- **Read-only.** It only issues `GET` requests to Microsoft Graph and Azure Resource Manager, and a test
  fails the build if any other kind of request appears in the code. Suggested commands are printed,
  never run.
- **Local.** Results stay on your machine. There is no telemetry and nothing is sent anywhere.
- **Explainable.** Every finding comes with evidence, the attack path it opens, and suggested commands.
  Review them before running them: they change a live tenant, and steps that could break a running workload
  are commented out on purpose.

![Report cover](examples/demo-report-cover.png)

## Try it in one minute (no tenant needed)

```bash
git clone https://github.com/Fabriics/zetah-scanner && cd zetah-scanner
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m src.nhi_scanner.cli --demo --pdf report.pdf
```

On Windows, use `.venv\Scripts\pip` and `.venv\Scripts\python`.

`--demo` scans a synthetic tenant (28 identities, 6 AI agents, 43 findings) through exactly the same
code path as a live scan. The output is in [`examples/`](examples/): a PDF report and the JSON payload.

## Entra Agent ID readiness

The report opens with where your AI agents stand:

- how many AI agents exist, how many already are **Entra Agent ID** identities and how many still run as
  ordinary app registrations, service principals or managed identities;
- who is accountable for each: an owner or, for Agent ID agents, a **sponsor**;
- the agents outside Agent ID to **bring under governance first**, riskiest first.

![Agent ID readiness page](examples/agent-id-readiness.png)

Agent identities are read from `GET /servicePrincipals/microsoft.graph.agentIdentity` and recognised by
their type (`#microsoft.graph.agentIdentity`, `servicePrincipalType: ServiceIdentity`); agent identity
blueprint principals are recognised too. Agents that are not Agent ID objects are classified as AI agents
from tags and naming patterns, and the matched signals are kept in each entity's
`raw_metadata.agent_classification_signals`.

Sponsors count as owners for the "orphaned AI agent" check. Microsoft currently documents a ReadWrite
permission for reading sponsors; when the scanner cannot read them it says so and reports those agents
as "unknown", not orphaned. Agent ID APIs are new: this support follows the Microsoft Learn documentation
of November 2026. Please open an issue if the API behaves differently in your tenant.

## Scan your tenant

```bash
az login   # or any credential DefaultAzureCredential understands: env vars, workload identity, managed identity
.venv/bin/python -m src.nhi_scanner.cli --tenant-id <TENANT_GUID> --pdf report.pdf --json scan.json
```

With `az login` the access token carries your own rights, even though the scanner only reads. To have
Microsoft enforce read-only as well, run it with a dedicated app registration that holds only the read
permissions below.

Microsoft Graph **read** permissions for the scanning identity (application or delegated):

| Permission | Used for |
|---|---|
| `Application.Read.All` | app registrations, service principals, their credentials (secrets, certificates and federated credentials), owners, descriptions and notes, the users, groups and apps assigned to each app, and the application permissions granted on Microsoft Graph, Exchange Online and SharePoint Online |
| `Directory.Read.All` | directory objects, the delegated permissions consented to each app (`oauth2PermissionGrants`), and the name and account status of the users with a consent of their own |
| `RoleManagement.Read.Directory` | Entra roles held by service principals, and by users who consented to an app |
| `AuditLog.Read.All` | from the Entra audit log, who created each identity and who consented to it; and, with Entra ID P1, the last sign-in of each service principal (dormancy rules; they are skipped when the report is unavailable or empty), the last use of each credential and, with `--sign-in-log`, the sign-ins of each application |
| `AgentIdentity.Read.All` | Entra Agent ID agent identities |

Plus Azure `Reader` at root or management-group scope for the Azure RBAC rules, for the federated credentials
of user-assigned managed identities, and for Azure OpenAI and AI Services accounts. Account keys are never
listed: listing them is an action, and the scanner only reads. App registrations and
service principals are required. Anything else the identity cannot read is reported as a warning and the
affected rules are skipped, never guessed.

| Flag | Purpose |
|---|---|
| `--demo` | scan the synthetic tenant `demo-tenant-0000` |
| `--demo-size N` | with `--demo`, a synthetic tenant of about N identities |
| `--pdf PATH` | write the PDF report |
| `--json PATH` | write the validated JSON payload. It holds names and sign-in names of people in your tenant: owners, sponsors, users assigned to an app or with a consent of their own and, from the audit log, who created an identity or consented to it |
| `--from-json PATH` | load a saved JSON payload instead of scanning, for example to write its PDF again |
| `--skip-azure-rbac` | Entra only |
| `--sign-in-log HOURS` | also read, from the Entra sign-in log of the last HOURS (up to 720), which credential each application signed in with and from which networks. Off by default: Microsoft allows few requests to that log, and reading it can take up to 15 minutes |
| `--dormant-days N` | dormancy threshold (default 90) |
| `--fail-on SEVERITY` | exit code 2 if a finding at or above SEVERITY exists (CI gating) |

## What it checks

| Rule | Detects | OWASP |
|---|---|---|
| NHI-SEC-001 | expired secrets or certificates still attached | NHI1 |
| NHI-SEC-002 | client secrets valid for more than 365 days | NHI7 |
| NHI-SEC-003 | multiple active client secrets on one app | NHI2 |
| NHI-SEC-004 | credentials added on the service principal object (critical on Microsoft first-party apps, except hybrid Exchange, SharePoint or Skype certificates, which are flagged for review) | NHI3 |
| NHI-SEC-005 | all credentials expire within 30 days, no replacement in place | — |
| NHI-SEC-007 | Azure OpenAI or AI Services account that still accepts static API keys (high when reachable from the internet), with the non-human identities whose roles can list those keys | NHI4, NHI7, ASI03 |
| NHI-SEC-006 | GitHub Actions federated credential bound too loosely: any pull request, a whole repository, a non-main branch, tags, an environment whose protection is not visible, a flexible credential, or a subject that could not be read; also an issuer that starts exactly like GitHub's but is another address, high even on `main`; raised one level on privileged identities | NHI6 |
| NHI-DORM-001 | no sign-in for N days, but valid credentials | NHI1 |
| NHI-DORM-002 | never signed in, but valid credentials | NHI1 |
| NHI-PERM-001 | Graph permissions that allow tenant takeover | NHI5 |
| NHI-PERM-002 | tenant-wide data access (mail, files, chats...) | NHI5 |
| NHI-PERM-003 | privileged Entra directory roles | NHI5 |
| NHI-PERM-004 | third-party app (published by another organization, credentials in its tenant) with application permissions valid across the tenant on Microsoft Graph, Exchange Online or SharePoint Online: critical with tenant-takeover permissions, high with mail, files or sites, medium otherwise | NHI3, NHI5 |
| NHI-PERM-005 | third-party app with delegated permissions consented for every user, on Microsoft Graph, Exchange Online, SharePoint Online or Azure: the vendor can hold the tokens of whoever signed in, and a breach there then reaches their data. High with mail, files, sites, chats or the power to change the tenant, medium with only calendars, contacts or who attended a meeting; one level lower, when it is only data, if the app requires an assignment and at most 100 users hold one, with no group, or if it is a known mail client that runs on the user's device | NHI3, NHI5 |
| NHI-RBAC-001 | Owner / User Access Administrator / RBAC Administrator in Azure | NHI5 |
| NHI-RBAC-002 | Contributor at subscription or management-group scope | NHI5 |
| NHI-AGENT-001 | AI agent with no owner and no sponsor | NHI1 |
| NHI-AGENT-002 | AI agent with tenant-wide permissions to act (send, write, change) | NHI5, ASI03 |
| NHI-AGENT-003 | AI agent whose Microsoft Graph application permissions let it read data and send it out, by mail or with a permission that allows tenant takeover: an exfiltration path. Other ways out are not counted yet: see Limitations | NHI5, ASI02 |
| NHI-AGENT-004 | AI agent authenticating with static client secrets | NHI2, ASI03 |
| NHI-AGENT-005 | multi-tenant AI agent app | NHI9, ASI04 |
| NHI-AGENT-006 | AI client whose delegated consents let it read users' mail, files, chats, notes or meetings and send them out: by mail, in Teams, to a group conversation, with Exchange Web Services or ActiveSync, or, for mail, with a mailbox rule that forwards. Sharing a file, inviting someone to an event and `Chat.ReadWrite.All`, which Microsoft says cannot send, are not counted as sending | NHI5, ASI01, ASI02 |
| NHI-AGENT-008 | AI client with delegated permissions that open mail, files or chats, change calendars or contacts, or carry the user's administrative rights, on Microsoft Graph, Exchange Online, SharePoint Online or Azure Resource Manager: it can keep acting for users while they are offline, also when `offline_access` is not in the consent | NHI7, ASI03 |
| NHI-CHAIN-001 | attack chain across identities, from a door (a mail an AI agent reads, a GitHub Actions workflow, an issuer that imitates GitHub's, a vendor breach, a leaked secret) to tenant or Azure subscription takeover | NHI5 |
| NHI-CHAIN-002 | the same, to data across the whole tenant | NHI5 |

The OWASP column names the entries of the [OWASP Top 10 Non-Human Identities Risks 2025](https://owasp.org/www-project-non-human-identities-top-10/2025/) (NHI1-NHI10) and of the
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (ASI01-ASI10) that each finding
is an instance of. Every finding carries them in the `owasp` field of the JSON payload, and the PDF shows them.
NHI-SEC-005 names none: an outage caused by expiring credentials is not one of the listed risks.

NHI-AGENT-006 and NHI-AGENT-008 go up one level when a user who consented holds a privileged Entra role across the
tenant: for that user, the agent acts with administrator rights.

An attack chain joins identities that no single rule sees together: a pull request that signs in as a pipeline, the
pipeline's Contributor role over the resource of a managed identity that runs code, the managed identity that owns
the subscription. The links are ownership of an app or service principal together with
`Application.ReadWrite.OwnedBy`, and Owner, Contributor or User Access Administrator over the resource of a managed
identity. Each step cites the read that proves it; the door is proven to exist, not to have been used. A step that
rests on something the scan does not read (an agent's tools, the app instance lock, a condition on a role
assignment, or an agent known only by its name) is marked as not proven, and the chain is reported as possible, one
severity lower. Only chains across at least two identities are reported, up to three links by default
(`RuleConfig.chain_max_hops`). The finding names the first link, what removing it takes away, and holds the command
(commented out). It then lists the other roads that start from the same identity: the ones through another link, which
stay open once that link is gone, and the ones that reach another goal, such as Azure behind a tenant takeover. There is
one for each link to remove and goal, up to ten in full with their commands. `other_roads_count` says how many there are,
and `other_roads_partial` is true when the search stopped before the end and there may be more. Two chains that share the
first link and the goal are told once, and in rare cases removing the link of another road closes the first one too.
An identity that already controls Azure by a role of its own needs no chain to reach it from a stolen credential. If it is
an AI agent too, its other roads to Azure are told from what the agent reads, as possible, and become proven once that
role is gone. If it is not, they are listed only when that role is among the links to remove.
Scan again after the change. Role Based Access
Control Administrator as a link, roles at management-group scope and narrower Azure roles (Website Contributor,
Virtual Machine Contributor) are not followed yet, and neither is the link from an Entra Agent ID blueprint to the
agents its credentials act for: those chains are missed, never invented. When a read the chains rest on is missing
or partial (Azure not scanned, a subscription refused or not visible to the scanner, Exchange permissions or Agent
ID identities not read), the scan says which one in its collection warnings, because "no chain found" then does not
mean "no chain". Azure lists only the subscriptions your account can access. When it lists none, the Azure rules are
reported as skipped, never as passed; when it lists some, a missing one is noticed only if a managed identity of the
tenant lives there, so give the scanner Reader on all of them. The rules are in
`src/nhi_scanner/chains.py`, written as facts plus rules so that a new kind of door or link does not change the
search.

In the PDF the chain is drawn step by step, with the read behind each step and the link to break.

![An attack chain in the report](examples/attack-chain.png)

Findings are scored into a 0-100 hygiene score; the PDF explains the scoring and the limitations. Attack chains are
not scored again: they join findings the score already counts.

## Identity record

Besides app registrations, service principals, managed identities and AI agents, the inventory has one more kind of
non-human identity: `api_key`, the static keys of an Azure OpenAI or AI Services account. Whoever holds them calls
the models, with no identity behind the call.

Findings are the judgment; the identity record is the fact. Every identity in the JSON payload carries a
`record`, clean identities included, with everything the scan read about it:

| Section | Content |
|---|---|
| `profile` | description, notes, sign-in audience, publisher domain |
| `owners`, `sponsors` | each accountable object, whether it is a user or a service principal, whether its account is enabled, and where it is set |
| `credentials` | every secret and certificate: key ID, type, name, validity dates, and whether it sits on the app registration or on the service principal (metadata only: secret values are never read) |
| `federated_credentials` | every trust in an external identity provider (GitHub Actions, Kubernetes, other clouds): issuer, subject, audiences, and whether it sits on the app registration or on a user-assigned managed identity |
| `graph_permissions` | application permissions on Microsoft Graph |
| `delegated_permissions` | delegated permissions (scopes) consented to the app, per API: for all users by an administrator, or for how many single users, with their names (at most 100): usually they consented themselves, but an administrator can create the consent for them |
| `directory_roles` | Entra roles assigned directly, with their scope |
| `azure_roles` | Azure RBAC roles, with their scope |
| `activity` | last sign-in, and the last one of each kind (`uses`): for a signed-in user or by the app itself, as the client that asks for access or as the API that is called. A date does not prove that the sign-in succeeded |
| `credential_use` | the credentials the application signed in with, by key ID, with the last use of each (at most 100 listed, all counted), and `listed`: whether the scan found that credential on the application, or null when it could not tell. With `--sign-in-log`, also the networks and countries each was used from, with a few addresses: from that log only the sign-ins that succeeded are taken |
| `assignments` | users, groups and apps assigned to the app (at most 100 listed, all counted), since when, and whether an assignment is required at all: when it is not, others can sign in too. Members of groups are not listed |
| `audit_trail` | who created the identity and who consented to it, as an administrator or for themselves, with the date (at most 20 events listed, all counted). Entra keeps its audit log for up to 30 days, or 7 without Entra ID P1: what happened before is not there, and neither are the permissions granted directly, without a consent. Who created an identity is not always who answers for it |

Each section states the reads it comes from (`sources`), when they finished (`read_at`) and its `status`:
`read`, `not_read` (the scan could not read it: unknown, not empty) or `not_applicable`. A `note` says
what the section does not cover yet. The record is new in contract version 2
(`metadata.contract_version`); payloads written by 0.1.x are version 1 and still validate.

## Limitations

- Point-in-time scan; identities and permissions change continuously. A clean result covers only the
  checks listed above: it does not prove that an identity is harmless.
- Application permissions are evaluated on Microsoft Graph for every identity, and on Exchange Online and
  SharePoint Online for third-party apps (NHI-PERM-004) and as the end of an attack chain. Permissions on
  other APIs are not read yet.
- NHI-AGENT-003 counts `Mail.Send` and the permissions that allow tenant takeover as ways to send data out. It does not count
  sharing a file, inviting someone to an event, forwarding the post of a group, a mailbox rule that forwards, mail sent through
  Exchange Online's own API, adding an outside person to a chat with `Chat.ReadWrite.All`, or `Teamwork.Migrate.All`, which can post
  to any chat or channel as anyone. An agent with one of these may have a way out that the report does not tell.
- Permissions given to an app inside one chat, team or site (resource-specific consent, `Sites.Selected`), and the ones given only in Exchange, are not
  read. Nor are the application access policies of Exchange, which can limit the mailboxes an application reaches.
- Entra roles held through role-assignable groups, Azure roles held through groups, and custom Azure
  roles equivalent to Owner or Contributor are not evaluated yet.
- Delegated permissions are read as consents. They act within each signed-in user's own access, which is
  not evaluated. The checks judge the consents to AI agents, and those of third-party apps when they were given for every
  user (NHI-PERM-005): a consent that single users gave to a third-party app is in its identity record, not among the
  findings. Permissions NHI-PERM-005 does not know, and the ones on other APIs, are listed as not judged. How many users
  signed in to the app, and whether the vendor keeps their tokens on its servers, is not read.
- Federated credentials are judged for GitHub Actions only. An issuer that imitates GitHub's is recognised when it starts
  exactly like it, not when it is misspelled, and whether the GitHub organization in a trust, or the enterprise
  its issuer names, is yours is not checked.
  GitHub's own branch and environment protection is not read. Flexible federated credentials are read through Graph v1.0,
  which does not return their matching expression.
- Azure AI account keys are judged by whether they are accepted, not by their age or use: key values, creation
  dates and diagnostic logs are not read. Who can list them is computed from the built-in roles that allow it;
  custom roles are not evaluated.
- Each proof of an attack chain carries the call that shows it again (`recheck`: one GET, the permission it needs and what to
  look for). `az rest --method GET --url '<url>'` signs in for both Graph and Azure, but its Graph permissions are fixed by
  Microsoft and may not cover the Entra roles: then use Graph Explorer, or `Connect-MgGraph -Scopes
  'Application.Read.All','RoleManagement.Read.Directory'` and `Invoke-MgGraphRequest`. Whoever repeats a Graph call also needs
  to be allowed to read the directory, for example as Global Reader; for Azure roles, Reader where the role is assigned, or above.
  A 403 means "not readable", not "not there". The calls follow Microsoft's documentation and were not all tried on a live
  tenant. An id in an unexpected shape leaves the proof without a call. Repeat a call only if its
  address begins with exactly `https://graph.microsoft.com/` or `https://management.azure.com/`, slash included: `az rest` can give
  your token to an address that only looks like them. The PDF writes no call to any other address. The rest of a report
  made from a file somebody else gave you, and the JSON itself, say what is in that file: do not follow an address found there.
- Identities outside Microsoft (GitHub, AWS, MCP servers, other LLM provider keys) are not covered yet.
- AI agents that are not Entra Agent ID objects are found with heuristics. Generic names such as "agent"
  or "bot" count only next to an AI term, so unlabelled agents may be missing.
- An app registration and its service principal are separate objects in Entra and are listed as two
  identities, so identity counts are higher than the number of applications.
- Dormancy uses sign-in activity per application, not per credential. That activity includes the use of the app as a
  resource and sign-ins that did not complete, so an identity with activity may still hold credentials nobody uses.
- `credential_use` needs Entra ID P1 and rests on two Microsoft Graph endpoints that are still in beta: they can change without
  notice, and this reading was tested on synthetic answers, not yet on a live tenant. Entra keeps the sign-in log for 30 days,
  and only 7 of them may be there soon after a tenant moves to P1. Some sign-ins of Microsoft's own apps are not in it.
  When the log is long, the scan reads the latest sign-ins first and says how far back it got. A credential that is not in this
  section had no use reported: it is not proof that nobody uses it. The date of the last use comes from a Microsoft report,
  which does not say whether that sign-in succeeded: only the ones counted from the log certainly did.
- `listed: false` means that an application signed in with a credential the scan did not find on it. A credential replaced
  in a normal rotation looks the same: one scan alone cannot tell them apart, so it raises no finding.
- A sign-in date that cannot be read, or that cannot be right (more than a day earlier than the application or later
  than the scan), never counts as "never used" or as dormant. A warning counts these applications and names the first
  five; the record of each identity says it.
- A PDF made from a saved scan (`--from-json`) needs the same `--dormant-days` as the scan, if it was not 90.
- Suggested commands are written for zsh and bash and were not tried in Windows shells. An id with letters outside ASCII
  (a resource group named `rg-prodè`) gets no command to run: a shell without a UTF-8 locale would drop the letter.
- A JSON payload can be edited by whoever gives it to you. With `--from-json` only commands of the kinds the scanner writes
  are shown as runnable, but which object they delete or disable is still what the file says: scan again before you run them.
- Only the Microsoft global cloud is supported.
- Readiness means visibility and identity hygiene; licensing and migration tooling are out of scope.

## Roadmap

Under consideration, not promised: keys of other LLM providers, workload exposure, and agents on non-Microsoft
platforms. Changes by version are in [CHANGELOG.md](CHANGELOG.md). `zetah-scanner` is the open-source engine of
**Zetah**, which adds continuous monitoring, history and agent governance across platforms.

## For developers

Pipeline: `collector.py` (Graph/ARM) → `snapshot.py` → `inventory.py` (with `record.py`) → `rules.py` → `models.py`
(`ZetahScanPayload`, validated with Pydantic) → JSON / PDF; `readiness.py` derives the Agent ID view
from the payload. Each rule emits at most one finding per identity, so
`finding_id = sha256(tenant_id + entity_id + rule_id)` is stable across scans. `--schema-out PATH`
writes the payload JSON Schema.

```bash
.venv/bin/pip install -r requirements-dev.txt && .venv/bin/python -m pytest -q
```

Tested with Python 3.13 and 3.14. Dependencies are pinned to exact versions.

## Contributing and security

Issues and pull requests are welcome. Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md), not in public issues.

## License and trademarks

Apache License 2.0, see [LICENSE](LICENSE). This is an independent project, not affiliated with or
endorsed by Microsoft. Microsoft, Microsoft Entra and Azure are trademarks of the Microsoft group of
companies. The fonts in `src/nhi_scanner/fonts/` (Inter and JetBrains Mono) are under the SIL Open Font License 1.1,
in [OFL.txt](src/nhi_scanner/fonts/OFL.txt).
