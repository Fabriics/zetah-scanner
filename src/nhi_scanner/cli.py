"""zetah-scanner command line.

    python -m src.nhi_scanner.cli --demo --pdf report.pdf
    python -m src.nhi_scanner.cli --demo --json scan.json
    python -m src.nhi_scanner.cli --from-json scan.json --pdf report.pdf --org-name "Contoso"
    python -m src.nhi_scanner.cli --tenant-id <GUID> --json scan.json --pdf report.pdf
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from .report import escape

from . import __version__
from .commands import safe_remediation
from .engine import run_scan, write_payload_json
from .models import Severity, ZetahScanPayload
from .readiness import agent_readiness
from .rules import RuleConfig
from .signins import MAX_LOG_HOURS


# The synthetic tenant lives in memory: about 20 MB per 1,000 identities, so a typo cannot ask for a terabyte.
MAX_DEMO_SIZE = 1_000_000

# A secret is the credential the scanner warns about, so it is not what the help suggests: an interactive login, or an
# identity that has no secret at all (managed identity, workload identity federation).
SIGN_IN_HELP = (
    "Could not sign in to Microsoft Entra. Run `az login --tenant <TENANT_GUID>` first, or run the scanner where a "
    "managed identity or workload identity federation is available (set AZURE_CLIENT_ID for a user-assigned "
    "identity), then try again."
)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="zetah-scanner",
        description="Read-only Entra Agent ID readiness check: inventory and risk-score non-human identities.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--demo", action="store_true", help="scan a synthetic tenant instead of a real one")
    p.add_argument("--demo-size", type=int, metavar="N",
                   help="with --demo, pad the synthetic tenant to about N identities (scale test)")
    p.add_argument("--tenant-id", help="Entra tenant to scan (default: the credential's home tenant)")
    p.add_argument("--skip-azure-rbac", action="store_true", help="do not read Azure RBAC role assignments")
    p.add_argument("--dormant-days", type=int, default=90, help="inactivity threshold for dormancy rules (default 90)")
    p.add_argument("--sign-in-log", type=int, default=0, metavar="HOURS",
                   help="also read which credential each application signed in with, and from which networks, in the last HOURS "
                        "(up to 720; needs Entra ID P1). Off by default: it can take up to 15 minutes")
    p.add_argument("--json", metavar="PATH", type=Path, help="write the validated ZetahScanPayload to PATH")
    p.add_argument("--pdf", metavar="PATH", type=Path, help="write the executive PDF report to PATH")
    p.add_argument("--from-json", metavar="PATH", type=Path,
                   help="load a saved ZetahScanPayload instead of scanning (e.g. to re-render the PDF)")
    p.add_argument("--org-name", help="organization name shown in reports (default: the tenant display name)")
    p.add_argument("--schema-out", metavar="PATH", type=Path, help="write the ZetahScanPayload JSON Schema to PATH")
    p.add_argument("--quiet", action="store_true", help="no tables, only status lines")
    p.add_argument(
        "--fail-on", choices=[s.value.lower() for s in Severity],
        help="exit with code 2 if any finding is at or above this severity (CI gating)",
    )
    return p


def _check_fixes(evidence: object) -> None:
    """Every command in the evidence, wherever it is: in the steps of the chain, of its other roads, or anywhere else."""
    todo = [evidence]
    while todo:
        here = todo.pop()
        if isinstance(here, dict):
            if "fix" in here:
                here["fix"] = safe_remediation(str(here["fix"]))
            todo += here.values()
        elif isinstance(here, list):
            todo += here


def main(argv: Optional[list[str]] = None) -> int:
    args = _parser().parse_args(argv)
    console = Console()
    err = Console(stderr=True)

    if args.schema_out:
        args.schema_out.write_text(
            json.dumps(ZetahScanPayload.model_json_schema(mode="serialization"), indent=2), encoding="utf-8"
        )
        console.print(f"[green]✓[/] JSON Schema written to {args.schema_out}")
        if not (args.demo or args.tenant_id or args.json or args.pdf or args.from_json):
            return 0

    if not 1 <= args.dormant_days <= 3650:
        err.print("[red]✗ --dormant-days must be between 1 and 3650[/]")
        return 1

    if not 0 <= args.sign_in_log <= MAX_LOG_HOURS or args.sign_in_log and (args.demo or args.from_json):
        err.print(f"[red]✗ --sign-in-log needs a live scan and between 1 and {MAX_LOG_HOURS} hours[/]")
        return 1

    if args.demo_size is not None and (not args.demo or not 1 <= args.demo_size <= MAX_DEMO_SIZE):
        err.print(f"[red]✗ --demo-size needs --demo and between 1 and {MAX_DEMO_SIZE:,} identities[/]")
        return 1

    if args.from_json:
        if args.demo or args.tenant_id:
            err.print("[red]✗ --from-json cannot be combined with --demo or --tenant-id[/]")
            return 1
        try:
            payload = ZetahScanPayload.model_validate_json(args.from_json.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            err.print(f"[red]✗ {escape(str(args.from_json))} is not a valid ZetahScanPayload: {escape(str(exc))}[/]")
            return 1
        # a saved payload may have been edited by anyone: its commands pass the same check as freshly made ones
        for f in payload.findings:
            f.remediation_cli = safe_remediation(f.remediation_cli)
            _check_fixes(f.evidence)
        org_name = args.org_name or payload.metadata.tenant_id
    else:
        cfg = RuleConfig(dormant_days=args.dormant_days)
        with console.status("[bold magenta]Collecting tenant data…[/]") as status:
            if args.demo:
                from .demo import build_demo_snapshot, build_scale_snapshot
                snap = build_scale_snapshot(args.demo_size) if args.demo_size else build_demo_snapshot()
            else:
                from azure.core.exceptions import ClientAuthenticationError

                from .collector import CollectionError, collect
                try:
                    snap = collect(
                        tenant_id=args.tenant_id,
                        include_azure_rbac=not args.skip_azure_rbac,
                        sign_in_log_hours=args.sign_in_log,
                        progress=lambda msg: status.update(f"[bold magenta]Collecting: {msg}…[/]"),
                    )
                except ClientAuthenticationError:
                    err.print(f"[red]✗ {SIGN_IN_HELP}[/]")
                    return 1
                except CollectionError as exc:
                    err.print(f"[red]✗ Collection failed: {escape(str(exc))}[/]")
                    return 1
                except Exception as exc:  # noqa: BLE001 — a scan must end with a message, not a traceback
                    err.print(f"[red]✗ Scan failed: {escape(str(exc))}[/]")
                    return 1
            status.update("[bold magenta]Evaluating rules…[/]")
            payload = run_scan(snap, cfg)
        org_name = args.org_name or snap.tenant_name

    if not args.quiet:
        from .report import render
        render(payload, console, org_name)

    ready = agent_readiness(payload)
    if ready.agents or not ready.agent_id_readable:
        on_agent_id = ready.count("agent_id") if ready.agent_id_readable else "unknown"
        console.print(
            f"[bold]Entra Agent ID readiness:[/] {len(ready.agents)} AI agents · {on_agent_id} on Agent ID · "
            f"{ready.count('legacy')} outside Agent ID · {ready.unaccountable} with nobody accountable"
            + (f" · {ready.unknown} unknown" if ready.unknown else "")
        )

    if args.json:
        write_payload_json(payload, args.json)
        console.print(f"[green]✓[/] ZetahScanPayload written to {args.json} "
                      f"([dim]{len(payload.entities)} entities, {len(payload.findings)} findings[/])")

    if args.pdf:
        from .pdf_report import write_pdf_report
        try:
            with console.status("[bold magenta]Rendering PDF report…[/]"):
                write_pdf_report(payload, args.pdf, org_name, args.dormant_days)
        except Exception as exc:  # noqa: BLE001 — a report that cannot be laid out ends with a message
            err.print(f"[red]✗ PDF report not written: {escape(str(exc)[:300])}[/]")
            return 1
        console.print(f"[green]✓[/] PDF report written to {args.pdf}")

    if args.fail_on:
        threshold = Severity(args.fail_on.upper()).rank
        if any(f.severity.rank >= threshold for f in payload.findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
