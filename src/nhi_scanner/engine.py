"""Scan pipeline: TenantSnapshot -> inventory -> rules -> validated ZetahScanPayload."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from pydantic import BaseModel

from .intake import usable
from .inventory import build_inventory
from .models import CONTRACT_VERSION, EntityType, FindingCategory, ScanMetadata, SecurityFinding, Severity, SummaryCounts, ZetahScanPayload
from .commands import CONTROL
from .rules import RuleConfig, build_context, run_rules
from .chains import not_read  # after rules, which registers the chain rules
from .snapshot import CHAINS_NOT_SEARCHED, CONSENTS_NOT_JUDGED, SIGN_INS_UNUSABLE, TenantSnapshot, sign_in_doubt

# (weight per finding, most points the severity can cost in total). Each
# severity's penalty approaches its cap hyperbolically (cap * x / (x + cap)), so
# the score stays explainable ("criticals cost up to 60 points") without
# saturating after a handful of findings. The high cap is close to the critical
# one on purpose: a handful of high findings is never "Good" (5 -> 77) and many
# of them reach "At risk" (80 -> 49). The score is an integer, so with many
# findings of one severity a single fix can move it by less than a point:
# finding counts are the exact progress measure, and the report says so.
SCORE_PENALTIES: dict[Severity, tuple[float, float]] = {
    Severity.CRITICAL: (25, 60),
    Severity.HIGH: (8, 55),
    Severity.MEDIUM: (3, 15),
    Severity.LOW: (1, 5),
}
# A single tenant-takeover path keeps the score out of the "healthy" band.
CRITICAL_CEILING = 74


def hygiene_score(findings: list[SecurityFinding]) -> int:
    # An attack chain joins findings the score already counts: counting it again would charge the same risk twice.
    findings = [f for f in findings if getattr(f, "category", None) is not FindingCategory.ATTACK_CHAIN]
    penalty = 0.0
    for sev, (each, cap) in SCORE_PENALTIES.items():
        x = each * sum(f.severity is sev for f in findings)
        penalty += cap * x / (x + cap)
    score = round(100 - penalty)
    if any(f.severity is Severity.CRITICAL for f in findings):
        score = min(score, CRITICAL_CEILING)
    return max(0, min(100, score))


def run_scan(
    snap: TenantSnapshot,
    cfg: Optional[RuleConfig] = None,
    now: Optional[datetime] = None,
) -> ZetahScanPayload:
    now = now or datetime.now(timezone.utc)
    snap = usable(snap)
    inv = build_inventory(snap)
    ctx = build_context(snap, inv, cfg or RuleConfig(), now)
    findings, evaluated = run_rules(ctx)
    # the chain rules ran, so a consumer would read "no finding" as "no chain": say when they could not see everything
    gaps = not_read(ctx) if "NHI-CHAIN-001" in evaluated else []
    warnings = [*snap.warnings, f"{CHAINS_NOT_SEARCHED}{', '.join(gaps)}."] if gaps else list(snap.warnings)
    # the dormancy rules skip these identities, so "no finding" is not "not dormant"
    unusable = sorted({e.app_id or e.entity_id for e in inv.entities if (
        e.app_id in snap.signin_unreadable or sign_in_doubt(e.last_sign_in, e.created_datetime, now) if e.app_id else
        # the keys of an AI account have no app id either, but no dormancy rule judges them
        snap.signin_activity is not None and e.entity_type is not EntityType.API_KEY and e.record and e.record.credentials.items)})
    if unusable:
        warnings.append(f"{SIGN_INS_UNUSABLE} {len(unusable)} application(s), so dormancy is not judged for them: "
                        f"{', '.join(CONTROL.sub('?', a) for a in unusable[:5])}{', ...' if len(unusable) > 5 else ''}")
    # a vendor whose permissions the rule does not know has no finding, and that is not "nothing to see"
    if unknown := ctx.cache.get("consents_not_judged"):
        warnings.append(f"{CONSENTS_NOT_JUDGED} {len(unknown)} third-party app(s) hold only permissions NHI-PERM-005 does not know: "
                        f"{', '.join(CONTROL.sub('?', a) for a in unknown[:5])}{', ...' if len(unknown) > 5 else ''}")
    entities = sorted(inv.entities, key=lambda e: (e.entity_type.value, e.display_name.lower()))

    payload = ZetahScanPayload(
        metadata=ScanMetadata(
            contract_version=CONTRACT_VERSION,
            tenant_id=snap.tenant_id,
            scan_timestamp=now,
            hygiene_score=hygiene_score(findings),
            summary_counts=SummaryCounts.from_inventory(entities, findings),
            rules_evaluated=evaluated,
            collection_warnings=warnings,
        ),
        entities=entities,
        findings=findings,
    )
    # What leaves the scanner must re-validate from its own JSON, byte for byte. Each part is checked on its own (the
    # payload-level checks ran when it was built): re-reading the whole payload at once would hold a second, larger
    # copy of it, several GB on a tenant of 100,000 identities.
    for part in [payload.metadata, *payload.entities, *payload.findings]:
        _round_trip(part)
    return payload


def _round_trip(model: BaseModel) -> None:
    data = model.model_dump_json()
    if type(model).model_validate_json(data).model_dump_json() != data:
        raise ValueError(f"{type(model).__name__} does not read back from its own JSON")


def write_payload_json(payload: ZetahScanPayload, path: Path) -> None:
    """The payload as ``model_dump_json(indent=2)`` writes it, byte for byte, one part at a time.

    Building the whole string first costs about four times the file in memory: 2 GB for the 520 MB payload of a
    tenant of 100,000 identities. Each part here is serialised with the same indent and shifted to its depth.
    """
    def part(model: BaseModel, depth: int) -> str:
        return model.model_dump_json(indent=2).replace("\n", "\n" + " " * depth)

    with path.open("w", encoding="utf-8") as out:
        out.write('{\n  "metadata": ' + part(payload.metadata, 2))
        for name, items in (("entities", payload.entities), ("findings", payload.findings)):
            out.write(f',\n  "{name}": ')
            if not items:
                out.write("[]")
                continue
            out.write("[\n")
            for i, item in enumerate(items):
                out.write(("    " if i == 0 else ",\n    ") + part(item, 4))
            out.write("\n  ]")
        out.write("\n}\n")
