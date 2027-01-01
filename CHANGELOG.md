# Changelog

## Unreleased

**Every road of an attack chain.** `NHI-CHAIN-001` and `NHI-CHAIN-002` told one chain for each identity. Closing it
could leave another one open, and an identity that could take over both the tenant and Azure showed only the first. The
finding now lists the other roads too, in `evidence.other_roads`, each with its steps, the reads that prove them and the
link to remove: the ones still open after the change it asks for, and the ones to another goal. Two that share the first
link and the goal are told once. Up to ten are written in full, `other_roads_count` counts them all, and
`other_roads_partial` says when the search was cut short. The number of findings, their ids and their severity do not
change, and no new permission or read is needed. The commands of a saved scan (`--from-json`) are checked wherever they
are in the evidence, other roads included.

**Who is assigned to each app.** The identity record of a service principal has a new section, `assignments`: the users,
groups and apps assigned to it, groups first, with the date, and whether the app requires an assignment at all. When it does
not, the record says that others can sign in too, listed or not. It says who may use the app, not who does.
`delegated_permissions` now names the users with a consent of their own (`user_consents`), those with an Entra role first:
usually they gave it, but an administrator can create it for them. Both lists stop at 100 names per app and count everyone.
These are names of people in your tenant: they are in the JSON payload, not in the PDF, except the administrators who
consented to an AI client, whom the findings already named. No new permission is needed. A list Graph cut or refused is
"not read", never "nobody", and the warning counts the reads that were not even asked. Microsoft's own apps and managed identities are left out. If Graph keeps failing or throttling,
these reads give up after 12 minutes lost each, and the rest is "not read".

**Who created it, and how it is used.** Two more things in the identity record:
- `audit_trail`: who created the identity and who consented to it, from the Entra audit log. For an AI agent nobody answers
  for, it can be the only name to start from, a person or an app. Entra keeps that log for up to 30 days, or 7 without Entra ID
  P1. Permissions granted directly, without a consent, are not in it. The people are in
  the JSON payload, not in the PDF; their IP addresses are not kept.
- `activity.uses`: the last sign-in of each kind, for a signed-in user or by the app itself, as a client or as an API.
  Microsoft says that a date in its report does not prove that the sign-in succeeded, and that it can count a partial one
  as app-only: the note repeats both.

Both come with `AuditLog.Read.All`, which the scan already asked for.

Payloads of 0.2 and 0.3 still load. The contract version stays 2, but a reader that refuses unknown fields has to learn
the new ones.

**Which credential was used, and from where.** A new section of the identity record, `credential_use`: the credentials an
application signed in with, the last use of each, and whether the scan found that credential on the application. One that
signed in and is not there was removed, in a rotation or by somebody who added it, used it and cleaned up. With the new
`--sign-in-log HOURS` the scan also reads the Entra sign-in log and adds the networks and countries each credential was used
from. It is off by default, because that log can take minutes to read. It needs Entra ID P1 and no new permission. The
addresses, at most five for each network, are in the JSON payload, not in the PDF, with how many sign-ins had their address
hidden by Entra. Both endpoints are beta, and this reading
has not been tried on a live tenant yet.

**Proofs anyone can repeat.** Each proof of an attack chain now carries `recheck`: the exact read-only call that shows it
again, the least permission it needs and what to look for in the answer. The calls go to Microsoft Graph and Azure with the
sign-in of whoever repeats them. They hold no secret, and the scanner does not run them. They are in the JSON payload and,
for the road a finding tells, in the PDF.

**A vendor that can hold your users' tokens.** New rule `NHI-PERM-005`: a third-party app whose delegated permissions are
consented for every user, on Microsoft Graph, Exchange Online, SharePoint Online or Azure. Such an app needs no
permission of its own: it can keep the tokens of whoever signed in, and a breach at the vendor then reaches the data of each.
`offline_access` does not have to be in the consent, because Microsoft says to assume it with any delegated permission. The
finding says who can sign in to the app, names the permissions it does not judge, and suggests, commented out, the call that takes each
consent back to the sign-in. The page of the vendors shows it too. No new permission or read is needed.

**AI clients that can keep the access.** `NHI-AGENT-008` told an AI client only when `offline_access` was written in the
consent, and knew only some permissions of Microsoft Graph. Microsoft grants `offline_access` implicitly with any delegated
permission, so the rule no longer needs it, and says whether it is written there. It now judges the permissions that
`NHI-PERM-005` rates high, IMAP, Exchange Web Services and SharePoint included. Expect new findings. The rule stays silent on
every other permission, such as those that only read calendars, contacts or the directory, and on APIs it does not know.
- the evidence of `NHI-AGENT-006` and `NHI-AGENT-008` has the permissions consented for every user (`scopes_for_all_users`), and
  the text no longer says "for every user" of those that only some users have
- the suggested commands leave out the consents that hold only the sign-in, and the one for every user is commented out: without
  it the app stops for the whole tenant
- on a disabled app the finding says that its tokens cannot be renewed until someone enables it

**More ways to read and send.** `NHI-AGENT-006` knew a few permissions of Microsoft Graph. It now reads with the same permissions as
`NHI-AGENT-008`, IMAP, Exchange, SharePoint, notebooks, meeting transcripts and the content of groups included, and counts as sending
also SMTP, Exchange Web Services, ActiveSync and group conversations. `MailboxSettings.ReadWrite` cannot send, but can create a rule
that forwards mail: it counts only together with a permission that reads mail. Expect new findings. Sharing a file, inviting someone
to an event and `Chat.ReadWrite.All`, which Microsoft says cannot send, are not counted as sending. On a disabled app the finding says
that the path is closed until someone enables it. When Exchange Web Services are the only way, it says that Microsoft is turning them
off. `NHI-AGENT-008` judges the content of groups too.

**`Chat.ReadWrite.All` is not a permission to send.** `NHI-AGENT-003` was critical for an AI agent with this application permission
alone, and the attack chains took it for a way to send a stolen credential out. The tables of
[Microsoft's API](https://learn.microsoft.com/en-us/graph/api/chat-post-messages) list one application permission for sending a
message, `Teamwork.Migrate.All`, and `ChannelMessage.Send` exists only for a signed-in user. `Chat.ReadWrite.All` and `ChannelMessage.Send` no
longer count as sending for an application: findings and chains that rested only on them disappear, without anything having changed in the tenant.
- `NHI-AGENT-002` still reports an agent that can modify every chat, and now names what its own permissions allow, instead of the same
  three examples for every agent
- when mail is involved, `NHI-AGENT-003` says that Exchange can limit which mailboxes an application reaches, and that the scan does
  not read it
- the README lists the ways out that `NHI-AGENT-003` does not count yet

**A malformed answer no longer costs the scan.** One consent without its client, or one identity with a null `accountEnabled`, could
stop the whole scan with an error, or make findings disappear without a word. The tables the rules are built on are now checked first:
- a row without a field the scan cannot do without is left out, a value of another type is treated as missing, and so is an empty one
  where Microsoft always writes a value, such as the permissions of a consent or the end date of a secret
- a name or another text that the tenant or a publisher left empty, or wrote with spaces alone, is no value and no failed read
- all of it is said in a warning, with how many and in which fields, and that read counts as partial in the identity record, in the
  attack chains and in the PDF: "nothing found" is not "nothing there"
- what is not known is not taken for good: an identity whose account status cannot be read counts as enabled and an AI account whose key
  setting cannot be read counts as open to keys, an owner without an id is still an owner, and an agent whose sponsors cannot be read
  is not reported as orphaned. Nor is an identity whose app registration was left out, or could not be matched because its own `appId`,
  type or organization was not usable: its owners and credentials say that there may be more, and its trusts are "not read"
- an application that signed in with a credential it does not seem to have is not accused when one of its own could not be read
- "it may hold more" stands on the record of the identity that lost an owner or a secret, not on all of them, and a role or a permission
  whose name alone was lost shows its id: no list is incomplete for that
- where Azure answers without the settings of an AI account, its keys and its networks are "not read", not open
- a few losses left no word, and now they do: a credential or a trust without its id, a trust with an empty subject, a consent that does
  not say for whom it is, an app registration without the list of its owners, an Entra role without a name or a scope, a managed identity
  with an empty name among its own, a sign-in of an app named with spaces alone, and a last use that cannot be read
- a GitHub trust whose subject was lost is no longer called flexible: the finding, its command and the attack chain say that it was not read
- a warning says how many events of the audit log do not tell what happened, whether it succeeded or to what. The audit trail of each
  identity repeats it: "nobody created it" is then not proven

**GitHub trusts.**
- `NHI-SEC-006` took any issuer that starts like GitHub's for GitHub. An address that only imitates it
  (`https://token.actions.githubusercontent.com.example.net`) is now reported as what it is, a trust in someone else, high
  even when bound to `main`. In an attack chain it is a door of its own (`foreign_issuer`), for any subject. Only an
  address that starts exactly like GitHub's is recognised, not every look-alike.
- GitHub enterprises with data residency (`https://token.actions.<name>.ghe.com`) are now checked too. When an issuer names
  an enterprise the suggested command writes it again, with a placeholder: the one in the credential may be somebody else's,
  and a new subject alone would leave it trusted.
- When the issuer is not written as GitHub writes it (a final slash, capitals, a port), Entra may not accept GitHub's
  token: the chain is then "possible".

**Other fixes.** The last sign-in of an app is the latest of all the dates its report gives, not only of the summary one.
Errors no longer repeat the query of a request, which can hold ids of people.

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
