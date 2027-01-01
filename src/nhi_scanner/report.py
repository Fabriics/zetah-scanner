"""Terminal rendering of a ``ZetahScanPayload`` with rich."""

from __future__ import annotations

from datetime import datetime, timezone

from rich.console import Console, Group
import re

from rich.markup import escape as _markup_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import EntityType, NHIEntity, SectionStatus, Severity, ZetahScanPayload
from .rules import RULES
from .snapshot import partial_reads, sign_in_doubt
from .vendors import summary_line, vendor_view

# Rows of each console table on a large tenant; the JSON payload always holds every one.
CONSOLE_ROWS = 200
CONSOLE_TEXT = 500  # characters of one value

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def plain(text: object) -> str:
    """Tenant text for a terminal: no escape sequences (links, titles, cursor moves), no bells, no NUL, and short
    enough to wrap quickly (Entra caps names at 256 characters; a saved payload has no cap)."""
    value = str(text)
    if len(value) > CONSOLE_TEXT:
        value = value[:CONSOLE_TEXT] + f"… [{len(value) - CONSOLE_TEXT} more characters]"
    return _CONTROL.sub("?", value)


def escape(text: object) -> str:
    """Plain, then markup-escaped: neither the terminal nor rich may interpret what the tenant wrote."""
    return _markup_escape(plain(text))

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}
TYPE_LABEL = {
    EntityType.SERVICE_PRINCIPAL: "Service principal",
    EntityType.APP_REGISTRATION: "App registration",
    EntityType.MANAGED_IDENTITY: "Managed identity",
    EntityType.AI_AGENT: "AI agent",
    EntityType.API_KEY: "API keys",
}


def _score_style(score: int) -> str:
    return "bold green" if score >= 80 else "bold yellow" if score >= 50 else "bold red"


def _ago(dt: datetime | None) -> str:
    if dt is None:
        return "[dim]never[/]"
    days = (datetime.now(timezone.utc) - dt).days
    return "today" if days == 0 else f"{days}d ago"


def _last_sign_in(e: NHIEntity, scanned: datetime) -> str:
    if e.last_sign_in is None and e.record and e.record.activity.status is SectionStatus.NOT_READ:
        return "[dim]not read[/]"
    return "[dim]unclear date[/]" if sign_in_doubt(e.last_sign_in, e.created_datetime, scanned) else _ago(e.last_sign_in)


def render(payload: ZetahScanPayload, console: Console, tenant_name: str | None = None) -> None:
    md = payload.metadata
    sc = md.summary_counts

    sev = Text.assemble(
        *[(f" {n} {s.value} ", SEVERITY_STYLE[s]) for s, n in (
            (Severity.CRITICAL, sc.by_severity.critical), (Severity.HIGH, sc.by_severity.high),
            (Severity.MEDIUM, sc.by_severity.medium), (Severity.LOW, sc.by_severity.low))],
    )
    header = Table.grid(padding=(0, 2))
    header.add_column(style="dim")
    header.add_column()
    # Names come from the tenant, where anyone can register an app: never let rich read them as markup
    header.add_row("Tenant", f"{escape(tenant_name or md.tenant_id)}  [dim]({escape(md.tenant_id)})[/]")
    header.add_row("Scan ID", str(md.scan_id))
    header.add_row("Hygiene score", Text(f"{md.hygiene_score}/100", style=_score_style(md.hygiene_score)))
    header.add_row("Findings", sev)
    header.add_row(
        "Identities",
        f"{sc.total_entities} total · {sc.by_entity_type.app_registration} app regs · "
        f"{sc.by_entity_type.service_principal} SPs · {sc.by_entity_type.managed_identity} MIs · "
        f"{sc.by_entity_type.ai_agent} AI agents · [bold red]{sc.orphaned_identities} orphaned[/]",
    )
    console.print(Panel(header, title="[bold]Zetah · Entra NHI scan[/]", border_style="magenta"))

    for w in md.collection_warnings:
        console.print(f"[yellow]⚠ {escape(w)}[/]")

    ent = Table(title="Non-human identity inventory", title_justify="left", expand=True)
    ent.add_column("Identity", overflow="fold")
    ent.add_column("Type")
    ent.add_column("Owners", overflow="fold")
    ent.add_column("Last sign-in", justify="right")
    ent.add_column("Findings", justify="right")
    signins_known = any(r.startswith("NHI-DORM") for r in md.rules_evaluated)
    per_entity: dict[str, list[Severity]] = {}
    for f in payload.findings:
        per_entity.setdefault(f.entity_id, []).append(f.severity)
    entities = payload.entities
    if len(entities) > CONSOLE_ROWS:  # a large tenant: the most exposed first, the full list is in --json
        weight = {e.entity_id: sum(s.rank for s in per_entity.get(e.entity_id, [])) for e in entities}
        entities = sorted(entities, key=lambda e: -weight[e.entity_id])[:CONSOLE_ROWS]
    for e in entities:
        sevs = per_entity.get(e.entity_id, [])
        worst = max(sevs, key=lambda s: s.rank) if sevs else None
        none = "not read" if e.raw_metadata.get("sponsors_unknown") is True or e.raw_metadata.get("owners_unknown") is True else "n/a (by design)"
        owners = "[bold red]ORPHANED[/]" if e.is_orphaned else (escape(", ".join(e.owners)) or f"[dim]{none}[/]")
        no_local_sp = e.entity_type is EntityType.APP_REGISTRATION and not e.raw_metadata.get("service_principal_id")
        ent.add_row(
            escape(e.display_name) + ("" if e.is_enabled else " [dim](disabled)[/]"),
            TYPE_LABEL[e.entity_type],
            owners,
            "[dim]n/a[/]" if not signins_known or no_local_sp else _last_sign_in(e, md.scan_timestamp),
            Text(str(len(sevs)), style=SEVERITY_STYLE[worst]) if worst else Text("0", style="green"),
        )
    console.print(ent)
    if len(entities) < len(payload.entities):
        console.print(f"[dim]The {len(entities)} most exposed of {len(payload.entities)} identities; "
                      "the full inventory is in the JSON payload (--json).[/]")
    vendors = summary_line(vendor_view(payload))
    if vendors:
        console.print(f"Third-party vendors: {escape(vendors)} The PDF groups them by vendor.")

    if not payload.findings:
        skipped = len(RULES) - len(payload.metadata.rules_evaluated)
        if skipped or partial_reads(payload.metadata.collection_warnings):
            console.print(f"[bold yellow]No findings in what was read.[/] {skipped} of {len(RULES)} checks were skipped, and "
                          "others may have seen only a part: the collection warnings say what is missing.")
        else:
            console.print("[bold green]No findings. Every check ran.[/]")
        return

    fnd = Table(title="Security findings", title_justify="left", expand=True, show_lines=True)
    fnd.add_column("Severity", no_wrap=True)
    fnd.add_column("Rule", no_wrap=True)
    fnd.add_column("Identity", overflow="fold")
    fnd.add_column("Finding / attack path", overflow="fold", ratio=3)
    for f in payload.findings[:CONSOLE_ROWS]:
        fnd.add_row(
            Text(f.severity.value, style=SEVERITY_STYLE[f.severity]),
            Group(Text(f.rule_id), Text(" ".join(f.owasp), style="dim")) if f.owasp else f.rule_id,
            escape(f.entity_name),
            Group(Text(plain(f.title), style="bold"), Text(plain(f.attack_path_context), style="dim")),
        )
    console.print(fnd)
    if len(payload.findings) > CONSOLE_ROWS:
        console.print(f"[dim]The first {CONSOLE_ROWS} of {len(payload.findings)} findings, in order of priority; "
                      "all of them are in the JSON payload (--json) and the PDF counts them by rule.[/]")
