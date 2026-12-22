# Changelog

## Unreleased

**Attack chains (T-46).** NHI-CHAIN-001 and NHI-CHAIN-002 follow an attacker from a door to tenant takeover, Azure
subscription takeover or tenant-wide data, across identities: a mail or document an AI agent reads, a GitHub Actions
workflow a loose federated credential trusts, a breach at an app's vendor, or a leaked client secret; then ownership
with `Application.ReadWrite.OwnedBy`, or Owner, Contributor or User Access Administrator over the resource of a
managed identity that runs code (or any user-assigned one). Facts plus rules, searched backwards from each goal, with
Azure links found through an index of role scopes: a 100,000-identity scan takes the same time and memory as before.
Every step cites its read and its time; a step resting on what is not read makes the chain "possible", one severity
lower. The finding names the first link and what removing it takes away, with the command held. New category
`attack_chain` in the payload; chains do not change the hygiene score. The collector also reads each app's
`servicePrincipalLockConfiguration`. The PDF summary keeps its five weightiest recommendations. A read the chains
rest on that is missing or partial (one subscription, refused or not visible to the scanner, one API) is named in a
collection warning, and the PDF no longer shows the chain checks as passed. Owners are read in full when Graph's
expanded list is cut at 20, and an agent identity without an `appId` no longer stops the scan.

**New look of the PDF report.** The report now looks like the Zetah portal: the mark, Inter for the text and JetBrains
Mono for what was read from the tenant (both shipped with the scanner). The cover opens with one sentence that says
what to do first. Severity is four bars plus the word, and red and orange mean severity only. Every finding answers
four questions: what happened, why it is a risk, how to decide, how to fix it. An attack chain is drawn as a path,
with the read behind each step and the link to break. Polish, Turkish and other extended Latin names are drawn
instead of showing "?".

**Fixed in the PDF report.** A long comment in the commands wrapped without its "#", so the name of an app could place
a command at the start of a line: every line now has its own "#", and a long command wraps with a shell continuation.
Commands are checked again as they are drawn. What was not read no longer looks empty: "Not checked" instead of 0, and
federated credentials, blueprint credentials, sponsors and vendor permissions say "not read". A vendor app with many
permissions, or a saved payload with very long values, no longer stops the report.
When a subscription, Exchange Online or SharePoint Online refuses to be read, the checks that depend on it say "None
found, not all read" instead of "Pass".

**An account that sees no Azure subscription.** Azure answers with an empty list, and the scan took it for "no roles":
the Azure RBAC and Azure AI key checks said "Pass" without having read anything. They are now skipped, with a warning
that asks for Reader; a tenant without Azure gets the same warning, because the two cannot be told apart. The list of
subscriptions is read once for all the Azure checks, subscriptions of other tenants (Azure Lighthouse) are left out and
counted in a warning, an answer without its list of results counts as not read, and the record of an identity says when
its Azure roles or federated credentials were read only in part. The console no longer says "Clean tenant" when checks
were skipped.

**When to disable an identity.** The PDF report no longer advises to disable an identity that never signed in when it is
younger than the dormancy threshold (90 days, or `--dormant-days` when higher) or its creation date was not read: it may
not have started working yet. An app whose accepted tenants were not read gets the same caution, and an app
for personal Microsoft accounts is no longer judged dormant. NHI-DORM-001 and
NHI-DORM-002 hold their disable command in these cases, and when a lower threshold makes them fire before 90 days. A
sign-in row without a readable date used to count as "never used": it is now "not read", and the other activity dates
of the row are used when the main one is missing. A date that cannot be right (earlier than the application, later than
the scan, year 1) no longer counts as dormancy. A collection warning counts these applications, and the dormancy checks
then say "None found, not all read" instead of "Pass". For an identity already disabled, the report says to clean up
only when its sign-ins were read, are old enough, and neither an Azure resource nor another tenant depends on it. A
sign-in row without an application id, or a date outside the calendar, no longer stops the scan.

**Remediation lines.** Only a newline ends a line of a remediation block now, and the Unicode line and paragraph
separators, the bidirectional marks (U+061C included), the zero-width space and the byte order mark count as
control characters: a name carrying U+2028 could otherwise start a line
that passed the allowlist.

**Large tenants (T-14).** `--demo --demo-size N` generates a synthetic tenant of about N identities. On 100,000
identities the full scan (rules, JSON, PDF) takes about 30 seconds with a peak of about 2 GB on a laptop, down from
over 6 GB: the payload is re-validated one part at a time and written to disk in parts, byte for byte as before. The
PDF and the console list the most important rows (300 in the plan, 60 in detail, 1,000 identities) and count the rest
by rule; the JSON always holds everything. The collector asks for pages of 999 objects, reads federated credentials
from one expanded listing instead of one request per app, and does the remaining per-object reads eight at a time,
still only with `GET` (Graph's `$batch` is a POST). Throttling (429) gets its own retry budget, up to ten minutes of
waiting per request, and `Retry-After` is bounded. `tests/scale_benchmark.py` measures collection against a simulated
Graph with latency and throttling.

**Security review (26/11/2026).** The scanner was attacked from every side it has; `tests/test_attacks.py` keeps
every attack in the suite.
- Remediation commands are checked by an allowlist, not a list of dangers: only `az ad app`, `az ad sp`,
  `az role assignment` and `az rest`; no shell syntax outside quotes; `az rest` only towards Microsoft Graph or
  Azure Resource Manager, never with `--resource`, custom headers or an output file; no argument that loads a file.
  The old check let through `az` commands that could send a token to another host or upload a local file.
- The check runs again when the PDF is written and when a saved payload is loaded with `--from-json`: an edited
  payload can no longer put a live command in the report as if Zetah had suggested it.
- The collector no longer follows redirects, stops when a paging link repeats or pages never end, treats a response
  that is not a JSON object as a read that failed (a warning, not a crash), and checks every object id from a
  response before it becomes part of a URL.
- A malformed date reads as unknown instead of stopping the scan; `--dormant-days` must be between 1 and 3650.
- The PDF and the console cap the length of one value and the lines of one finding: a very long text or thousands of
  credentials on one identity no longer stop the report or take minutes. The JSON keeps everything.

**Third-party apps by vendor (T-34).** Apps published by another organization sign in with credentials that live in
the publisher's tenant: they cannot be seen, rotated or revoked from yours. The PDF has a new section that groups them
by the tenant that holds those credentials, with each app's status, last sign-in, tenant-wide application permissions
(those that can write or send highlighted) and delegated consents. The console prints a one-line summary.

**New check**
- `NHI-PERM-004`: a third-party app with application permissions valid across the tenant. Critical with a
  tenant-takeover Graph permission, high with mail, files or sites, medium otherwise. The finding names the vendor's
  tenant and verified publisher, the other apps of the same vendor, the account status and the last sign-in. Every
  suggested command is commented out: revoking breaks the vendor's integration. OWASP NHI3 and NHI5. A third-party
  app with a tenant-takeover or data permission also keeps its `NHI-PERM-001` or `NHI-PERM-002` finding: one says
  what the permission allows, the other who holds the credentials.

**Reads.** Application permissions on Exchange Online (`full_access_as_app`, `Exchange.ManageAsApp`, `Mail.*`) and
SharePoint Online (`Sites.FullControl.All`, ...) are now read, with the same `Application.Read.All` permission and only
`GET` requests. They are not listed in the identity record yet: the record keeps its Microsoft Graph section.

## 0.2.0 (2026-11-16)

The scanner now describes every non-human identity, not only the risky ones, and checks the paths that recent
incidents used: consents to AI clients, GitHub Actions trusts and AI accounts that still accept static keys.

**The identity record (contract version 2, #4).** Every identity carries a record of ten sections: profile, owners,
sponsors, credentials one by one, federated credentials, Microsoft Graph application permissions, delegated
permissions, Entra roles, Azure roles and activity. Each section says whether it was read, could not be read or does
not apply, and from which Graph or Azure Resource Manager read and when. "Not read" is never "empty". AI accounts
appear as a new entity type, `api_key`. Version 1 payloads are still accepted.

**New checks**
- `NHI-AGENT-006`: an AI client whose delegated consents let it read users' data and send it out (#5).
- `NHI-AGENT-008`: an AI client with `offline_access` on mail, files, chats or write scopes (#5). Both go up one
  level when a user who consented holds a privileged Entra role across the tenant (#8).
- `NHI-SEC-006`: a GitHub Actions federated credential bound too loosely (any pull request, a whole repository, a
  non-main branch, tags, an environment whose protection is not visible, a flexible credential), on app
  registrations and user-assigned managed identities (#6).
- `NHI-SEC-007`: an Azure OpenAI or AI Services account that still accepts static API keys, with the identities whose
  roles can list those keys (#7). Keys are never listed: listing them is an action.

**OWASP (#10).** Every rule names the entries of the OWASP Top 10 Non-Human Identities Risks 2025 and of the OWASP Top
10 for Agentic Applications 2026 its findings are an instance of. Findings carry them in the `owasp` field; the PDF,
the console and the README show them.

**Hardening against a hostile tenant (#9).** Names, descriptions and other values come from the tenant and are
treated as hostile: the access token is only ever sent to Microsoft Graph and Azure Resource Manager, even when a
paging link points elsewhere; suggested commands carry only identifiers that pass a strict check, and steps that could
break a workload stay commented on every line; control characters and terminal escape sequences are removed from the
console and the PDF.

**Other**
- When the scanner cannot sign in, its help suggests `az login`, a managed identity or workload identity federation,
  no longer a client secret.

New permission to read: `Reader` on Azure now also covers AI accounts and the federated credentials of user-assigned
managed identities. The read-only promise is unchanged: only `GET` requests, results stay on your machine.

## 0.1.1 (2026-11-05)

Sponsors of Entra Agent ID identities read from Microsoft Graph v1.0; the service principal publisher read from a
field Graph v1.0 returns (#1); pypdf 6.21.4 (#2).

## 0.1.0 (2026-10-30)

First release: the free, read-only Entra Agent ID readiness check, with inventory, hygiene score and PDF report.
