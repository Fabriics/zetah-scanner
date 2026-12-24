# Changelog

## Unreleased

- The attack chains (`NHI-CHAIN-001`, `NHI-CHAIN-002`) now follow Owner, Contributor and User Access Administrator held
  on a management group. Before, a chain that passed only through such a role was not reported, and removing a nearer
  role could make a chain disappear from the report while the way was still open: scan again if you closed one that
  way. The scan uses the subscriptions whose own list of role assignments shows the role, with no new permission and no
  new read. Between two chains that are otherwise equal (same door, same goal, same length, equally proven step by
  step), the one that does not need a role on a management group is told first. Another chain through such a role can
  take the place of the one reported before, when it is shorter, graver, better proven or starts from a more realistic
  door, so a chain you had accepted can come back for review. The finding says when the suggested cut reaches every
  subscription under a management group, or the whole tenant.
- When an id is not in a form the report puts in a command, the finding now says so and points to the evidence of the
  step. Before, it said that the id was not in the shape Microsoft gives it, which is not true of a management
  group or resource group with parentheses in its name.
- The README now says that the attack chains do not read deny assignments and resource locks.

## 0.3.1 (2026-12-23)

**Security: do not paste the commands of reports made by earlier versions, also when reopened from JSON. Scan again.**
- The command suggested to replace a flexible GitHub credential (`NHI-SEC-006`, in 0.2.0 and 0.3.0) copied the
  credential's audiences without checking them. Who can edit that credential could write one that starts a command of
  their choice when the line is run, or only pasted in zsh with its "#". Anything but a plain audience is now a
  placeholder.
- An interactive zsh, the default shell of macOS, does not know comments by default: pasted there, a line that starts with
  "#" can still run what follows a `;` or sits in `$(...)`. In 0.3.0 the comments of an attack chain (`NHI-CHAIN-001`,
  `NHI-CHAIN-002`) quote names of the tenant, so the name of an app could start a command.
- If you already pasted commands of these findings, read them again in the report. Look closely at any audience or name
  with a character other than letters, digits, spaces and `. _ - / :`. Brackets, quotes, `;`, `&`, `|`, backticks and
  `$` can all start a command in zsh. If part of it reads like a command, treat it as run on your computer with your
  Azure sign-in.
- In every version up to 0.3.0, the commented line of `NHI-SEC-005` that stores a new secret in Key Vault created that
  secret when pasted in zsh, and stored it nowhere. If you pasted it, open "Certificates & secrets" of the app the finding
  names, and delete the secret described as "rotated" that nobody uses.
- `--from-json` let through commands that a scan never writes: up to 0.2.0 any command, in 0.3.0 many `az` ones. In a
  payload edited by someone else, a runnable line could give someone a role, load a local file, or make `az rest` send
  your Microsoft Graph token to another site. If you ran commands from a payload you received, check for role
  assignments and credentials you do not know. Now only the commands the rules write pass, with their own options and
  requests to Graph, and commented commands are checked like the runnable ones, in the evidence of a chain too. A
  payload saved by an older version may show `[blocked]` on a command that has changed since: scan again.
- Every comment, blocked lines included, is now written so that zsh and bash do nothing with it even when they read it as
  words, also when a single line is copied from the PDF. For this a name in a comment can lose its quotes, brackets and
  accents, and letters of other alphabets become `?`; the text of the finding has it as it is. A name can no longer draw a
  line in the PDF that looks like a command to enable.

**Other fixes.** Half an emoji in any name of the tenant no longer stops the whole scan. The tests use pypdf 7.2.0, which
fixes CVE-2026-150312; the scanner itself does not use pypdf.

## 0.3.0 (2026-12-22)

The scanner now follows how an attacker moves from one identity to the next, groups third-party apps by vendor, reads
tenants with 100,000 identities, and no longer lets what it could not read look like a clean result. 24 rules.

**New checks**
- `NHI-CHAIN-001` and `NHI-CHAIN-002`: attack chains across identities, from a door (a mail or document an AI agent
  reads, a loosely trusted GitHub Actions workflow, a breach at a vendor, a leaked client secret) to tenant takeover,
  Azure subscription takeover or tenant-wide data. Every step cites its read and its time; a step resting on what was
  not read, or only inferred, makes the chain "possible", one severity lower. The finding names the first link to
  break and what that takes away. New category `attack_chain`; chains do not change the hygiene score (#14).
- `NHI-PERM-004`: a third-party app with application permissions valid across the tenant. Critical with a
  tenant-takeover Graph permission, high with a high-impact one (such as mail, files, sites, Teams chats, or changing
  users and groups), medium otherwise. Such an app keeps its `NHI-PERM-001` or `NHI-PERM-002` finding too: one says
  what the permission allows, the other who holds the credentials (#12).

The number `NHI-AGENT-007` was never used: the agent rules go from 006 to 008, and no rule was removed.

**Third-party apps by vendor.** They sign in with credentials that live in the publisher's tenant, so you cannot see,
rotate or revoke them. The PDF groups them by that tenant, with status, last sign-in, tenant-wide permissions and
delegated consents; the console prints a one-line summary (#12).

**Large tenants.** On 100,000 synthetic identities the full scan (rules, JSON, PDF) takes about 30 seconds with a peak
of about 2 GB on a laptop, down from over 6 GB. Collection asks for larger pages, reads eight objects at a time, and
waits up to ten minutes per request when throttled, still only with `GET`. The PDF and the console list the most
important rows and count the rest; the JSON always holds everything. `--demo --demo-size N` generates a synthetic
tenant of about N identities (#13).

**New PDF report.** It opens with one sentence that says what to do first. Every finding answers four questions: what
happened, why it is a risk, how to decide, how to fix it. An attack chain is drawn as a path, with the read behind each
step. Extended Latin names are drawn instead of showing "?" (#15).

**What was not read never looks clean**
- An account that sees no Azure subscription used to pass the Azure checks without reading anything: they are now
  skipped, with a warning that asks for Reader. A tenant without Azure gets the same warning, because the two cannot be
  told apart. Subscriptions of other tenants (Azure Lighthouse) are left out and
  counted (#16).
- When a subscription, Exchange Online, SharePoint Online or a read the chains rest on is refused or partial, a
  collection warning names it and the PDF says "None found, not all read" instead of "Pass". The console no longer
  says "Clean tenant" when checks were skipped (#14, #15, #16).
- A sign-in row without a readable date used to count as "never used": it is now "not read". A date that cannot be
  right (earlier than the application, later than the scan, year 1) no longer counts as dormancy (#17).

**When to disable an identity.** The report no longer advises to disable an identity whose use is not known: younger
than 90 days (or `--dormant-days` when higher), without a creation date, or accepting tenants that were not read.
`NHI-DORM-001` and `NHI-DORM-002` hold their disable command when what they need to know was not read, and when a lower
threshold makes them fire before 90 days. An app for personal Microsoft accounts is no longer judged dormant (#17).

**Security review.** `tests/test_attacks.py` keeps every attack in the suite.
- Remediation commands pass an allowlist (`az ad app`, `az ad sp`, `az role assignment` and `az rest` towards Microsoft
  Graph or Azure Resource Manager), not a list of dangers. The old check let through `az` commands that could send a
  token to another host or upload a local file. The check runs again when the PDF is written and when a saved payload
  is loaded with `--from-json`.
- The name of an app can no longer place a command at the start of a line, neither through wrapping in the PDF nor
  through Unicode line separators and invisible characters.
- The collector follows no redirects, stops when paging repeats or never ends, and checks every object id before it
  becomes part of a URL.
- Malformed dates, sign-in rows without an application id and very long values no longer stop the scan or the report.
  `--dormant-days` must be between 1 and 3650.

**Reads.** Application permissions on Exchange Online and SharePoint Online, and each app's
`servicePrincipalLockConfiguration`, with the same permissions as before and only `GET` requests. The identity record
does not list the Exchange and SharePoint ones yet. Owners are read in full when Graph's expanded list is cut at 20.
The contract stays at version 2; a consumer that validates the category of a finding must accept `attack_chain`.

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
