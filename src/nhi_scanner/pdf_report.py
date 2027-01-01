"""Executive PDF report for CISOs, rendered from a ``ZetahScanPayload``.

Pure reportlab (no system libraries), A4, with the fonts in ``fonts/``. Sections: cover, executive summary, risk
overview, remediation plan, detailed findings, NHI inventory, methodology & coverage.

The look is the one of the Zetah portal. Red and orange mean severity and nothing else, always next to the word; the
monospaced font marks what was read from the tenant (ids, permissions, evidence, commands); a dashed box marks what
was not read, which is never the same as "nothing found".
"""

from __future__ import annotations

import functools
import re
import textwrap
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    KeepTogether,
    LongTable,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from . import __version__, owasp
from .engine import CRITICAL_CEILING, SCORE_PENALTIES
from .models import (
    AccountableObjectType,
    EntityType,
    FindingCategory,
    NHIEntity,
    SectionStatus,
    SecurityFinding,
    Severity,
    ZetahScanPayload,
)
from .readiness import agent_readiness
from .recheck import EXPECT, PERMISSIONS
from .commands import _command_part, is_safe_held, looks_held, quiet, safe_remediation
from .rules import RULES, Rule, RuleConfig, audience_not_read
from .snapshot import CONSENTS_NOT_JUDGED, OTHER_TENANTS, SIGN_INS_NAMELESS, creation_date, partial_reads, sign_in_doubt
from .vendors import VENDOR_RULE, Vendor, summary_line, vendor_view

# --------------------------------------------------------------------------- #
# Design tokens
# --------------------------------------------------------------------------- #

INK = colors.HexColor("#0B1120")
INK_2 = colors.HexColor("#2B3245")
MUTED = colors.HexColor("#586174")
LINE = colors.HexColor("#E5E8EF")
LINE_STRONG = colors.HexColor("#CDD2DD")
PANEL = colors.HexColor("#F6F7FA")
SURFACE = colors.HexColor("#F9FAFC")
ON_DARK = colors.HexColor("#C4CAD6")
# The third layer of the mark, on light and on dark paper: the only blue in the report
LAYER = colors.HexColor("#2563EB")
LAYER_ON_DARK = colors.HexColor("#60A5FA")

SEV_COLOR = {
    Severity.CRITICAL: colors.HexColor("#B42318"),
    Severity.HIGH: colors.HexColor("#C4320A"),
    Severity.MEDIUM: colors.HexColor("#B54708"),
    Severity.LOW: colors.HexColor("#475467"),
}
SEV_TINT = {
    Severity.CRITICAL: colors.HexColor("#FEF3F2"),
    Severity.HIGH: colors.HexColor("#FFF4ED"),
    Severity.MEDIUM: colors.HexColor("#FFFAEB"),
    Severity.LOW: colors.HexColor("#F2F4F7"),
}
SEV_LABEL = {sev: sev.value.capitalize() for sev in Severity}
SEV_WEIGHT = {Severity.CRITICAL: 10, Severity.HIGH: 5, Severity.MEDIUM: 2, Severity.LOW: 1}
# A large tenant has tens of thousands of findings: past these sizes the report shows the most important rows and
# points to the JSON payload, which always holds every one. A PDF of 30,000 pages is read by nobody.
PLAN_ROWS = 300
MAX_TEXT = 600  # characters of one value in a table cell; Entra caps names at 256
MAX_PARAGRAPH = 4000  # characters of a full-width paragraph
EVIDENCE_LINES = 40  # per finding
EVIDENCE_TEXT = 2000  # characters of one line of evidence
PERMISSION_ROWS = 12  # per app in the vendor table
COMMAND_LINES = 60  # per finding
DETAILED_FINDINGS = 60
INVENTORY_ROWS = 1000
VENDOR_APP_ROWS = 400
PRIORITY = {Severity.CRITICAL: "P1", Severity.HIGH: "P2", Severity.MEDIUM: "P3", Severity.LOW: "P4"}
PRIORITY_HINT = {
    Severity.CRITICAL: "Immediately",
    Severity.HIGH: "Within 30 days",
    Severity.MEDIUM: "Within 90 days",
    Severity.LOW: "Next review cycle",
}

TYPE_LABEL = {
    EntityType.SERVICE_PRINCIPAL: "Service principal",
    EntityType.APP_REGISTRATION: "App registration",
    EntityType.MANAGED_IDENTITY: "Managed identity",
    EntityType.AI_AGENT: "AI agent",
    EntityType.API_KEY: "API keys",
}
# inside a sentence
TYPE_NOUN = {
    EntityType.SERVICE_PRINCIPAL: "service principal",
    EntityType.APP_REGISTRATION: "app registration",
    EntityType.MANAGED_IDENTITY: "managed identity",
    EntityType.AI_AGENT: "AI agent",
    EntityType.API_KEY: "keys of an Azure AI account",
}
CATEGORY_LABEL = {
    FindingCategory.SECRET_HYGIENE: "Secret hygiene",
    FindingCategory.DORMANT_NHI: "Dormant identities",
    FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS: "Excessive Entra / Graph privilege",
    FindingCategory.AZURE_RBAC_PRIVILEGE: "Azure RBAC privilege",
    FindingCategory.AI_AGENT_GOVERNANCE: "AI agent governance",
    FindingCategory.ATTACK_CHAIN: "Attack chains",
}
CATEGORY_RECOMMENDATION = {
    FindingCategory.SECRET_HYGIENE: (
        "Eliminate static secrets. Move workloads to managed identities or workload identity federation, "
        "enforce a maximum secret lifetime (180 days or less) with an app management policy, and remove "
        "expired or unexplained credentials."
    ),
    FindingCategory.DORMANT_NHI: (
        "Decommission unused identities. Confirm with whoever answers for them that nothing needs them, then disable them, revoke their credentials, "
        "and review non-human sign-in activity at least quarterly."
    ),
    FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS: (
        "Apply least privilege in Entra ID. Revoke tenant-takeover Graph permissions and privileged directory "
        "roles from workloads, and scope data access with resource-specific consent."
    ),
    FindingCategory.AZURE_RBAC_PRIVILEGE: (
        "Contain the Azure blast radius. Remove Owner and User Access Administrator from workloads and re-scope "
        "Contributor to the resource groups each pipeline actually needs."
    ),
    FindingCategory.AI_AGENT_GOVERNANCE: (
        "Govern AI agents like privileged users. Every agent needs an accountable owner, delegated or scoped "
        "permissions, no path from data access to external egress, and secretless authentication."
    ),
    FindingCategory.ATTACK_CHAIN: (
        "Break the paths between identities. Remove the link where one identity can act as another, check what that "
        "identity loses, and scan again: other links can join the same identities."
    ),
}
REQUIREMENT_LABEL = {
    "signin": "Skipped: sign-in activity not available",
    "azure": "Skipped: Azure RBAC not scanned",
    "graph_permissions": "Skipped: Graph permissions not available",
    "directory_roles": "Skipped: directory roles not available",
    "delegated_grants": "Skipped: delegated consents not available",
    "federation": "Skipped: federated credentials not available",
    "ai_accounts": "Skipped: Azure AI accounts not read",
}

PAGE_W, PAGE_H = A4
MARGIN = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN

# --------------------------------------------------------------------------- #
# Fonts and text helpers
# --------------------------------------------------------------------------- #

SANS, SEMI, BOLD, MONO = "Inter-Regular", "Inter-SemiBold", "Inter-Bold", "JetBrainsMono-Regular"
_FONTS = Path(__file__).with_name("fonts")
for _name in (SANS, SEMI, BOLD, MONO):
    pdfmetrics.registerFont(TTFont(_name, str(_FONTS / f"{_name}.ttf")))
for _name in (SEMI, BOLD, MONO):  # <b> changes nothing in a font that has one weight here
    pdfmetrics.registerFontFamily(_name, normal=_name, bold=_name, italic=_name, boldItalic=_name)
pdfmetrics.registerFontFamily(SANS, normal=SANS, bold=SEMI, italic=SANS, boldItalic=SEMI)
CODE_CHARS = int((CONTENT_W - 8) / pdfmetrics.stringWidth("0", MONO, 6.8)) - 1  # of a command, on one line
# What every font can draw: Latin letters and common punctuation. The rest becomes "?", control characters and
# bidirectional marks included, so a name cannot reorder or hide the text around it.
_DRAWABLE = frozenset.intersection(
    *(frozenset(pdfmetrics.getFont(n).face.charToGlyph) for n in (SANS, SEMI, BOLD, MONO))) - {0xFFFF}

_REPLACEMENTS = {"→": "->", "≥": ">=", "≤": "<=", "✓": "v", "✗": "x", "☁️": "", " ": " "}


def _plain(value: Any, limit: Optional[int] = None) -> str:
    """Text limited to what the PDF fonts can draw, and short enough to fit a page.

    A table row taller than the page stops the whole report, and a saved payload can carry text of any length.
    """
    text = "" if value is None else str(value)
    limit = limit or MAX_TEXT
    if len(text) > limit:
        text = text[:limit] + f"… [{len(text) - limit} more characters in the JSON payload]"
    for src, dst in _REPLACEMENTS.items():
        text = text.replace(src, dst)
    return "".join(c if c in "\n\t" or ord(c) in _DRAWABLE else "?" for c in text)


def _t(value: Any, limit: Optional[int] = None) -> str:
    """``_plain`` text, escaped for a Paragraph."""
    return _plain(value, limit).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _fit(value: Any, font: str, size: float, width: float) -> str:
    """One line of ``_plain`` text for the canvas, cut where it would run past ``width``."""
    text = " ".join(_plain(value).split())
    if pdfmetrics.stringWidth(text, font, size) <= width:
        return text
    while text and pdfmetrics.stringWidth(text + "…", font, size) > width:
        text = text[:-1]
    return text.rstrip() + "…"


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _hex(c: colors.Color) -> str:
    return "#" + c.hexval()[2:]


def _date(d: Optional[datetime], with_time: bool = False) -> str:
    if d is None:
        return "-"
    return f"{d.strftime('%d %b')} {d.year:04d}" + (d.strftime(" %H:%M UTC") if with_time else "")


def _command_spans(lines: list[str]) -> list[tuple[int, int]]:
    """First and last line, counted from 1, of each command drawn on several lines. A run too long for one page is left
    out: only an edited payload has one, and it would stop the report."""
    spans, start = [], None
    for n, line in enumerate(lines, 1):
        if start is None and line.endswith("\\"):
            start = n
        elif start is not None and not line.endswith("\\"):
            spans.append((start, n))
            start = None
    return [(a, b) for a, b in spans if b - a < 45]


def _names(names: list[str], limit: int = 3) -> str:
    """Shortened list of people: reportlab cannot split a table row taller than a page."""
    extra = len(names) - limit
    return ", ".join(names[:limit]) + (f" and {extra} more" if extra > 0 else "")


def _name_lines(names: list[str], width: float, limit: int = 3) -> str:
    """The same for a narrow cell, escaped: one name per line, and a long address breaks after its "@"."""
    lines = []
    for name in names[:limit]:
        text = _t(name, 120)
        if pdfmetrics.stringWidth(_plain(name), SANS, 7.8) > width:
            text = text.replace("@", "@<br/>", 1)
        lines.append(text)
    return "<br/>".join(lines + ([f"and {len(names) - limit} more"] if len(names) > limit else []))


def _rule_codes(findings: list[SecurityFinding], limit: int = 12) -> str:
    codes = sorted({f.rule_id for f in findings})
    return ", ".join(_t(c, 40) for c in codes[:limit]) + (f" and {len(codes) - limit} more" if len(codes) > limit else "")


def _wrap_comment(line: str, width: int = 0) -> list[str]:
    """A comment in lines that fit the page, each with its own "#". Copying from a PDF keeps the line breaks, so a
    comment left to wrap by itself would continue as a command, and a name in the tenant could choose which one."""
    width = width or CODE_CHARS
    if len(line) <= width:
        return [line]
    held = line.lstrip("# ")
    if is_safe_held(held) and _command_part(held) is not None:
        # a command left for the reader to enable: whole again once one "#" is removed
        return ["# " + x for x in _wrap_command(held, width - 2)]  # its own note keeps a "#" even then
    # each line is made harmless by itself: one copied without the others has lost the quote that opened before it
    # and the ones after the first say so: a name may have put there what reads as a command, or as advice of the report
    lines = map(quiet, textwrap.wrap(line.lstrip("#").strip(), width - 6, break_on_hyphens=False))
    return [f"# ... {x}" if i or looks_held(x) else f"# {x}" for i, x in enumerate(lines)] or ["#"]


def _wrap_command(line: str, width: int = 0) -> list[str]:
    """A checked command in lines that fit the page and still run as one: every break is a shell continuation."""
    width = width or CODE_CHARS
    if len(line) <= width:
        return [line]
    command = _command_part(line)
    if command is None:  # not reached by a line that passed the check: shown, never runnable
        return _wrap_comment(line, width)
    comment, rest, out = line[len(command):], command.rstrip(), []
    quote = ""  # the quote that is open where the next line starts
    most = width - 3  # room for a closing quote and the backslash
    while len(rest) > width:
        space = rest.rfind(" ", 0, most + 1)
        cut = space + 1 if space > most // 2 else most
        head, rest = rest[:cut], rest[cut:]
        for c in head:
            quote = "" if c == quote else quote or (c if c in "'\"" else "")
        # quotes close before the break and open again after it: a backslash means nothing inside single ones, and a line
        # copied alone would be without the quote that protects it
        out.append(head + quote + "\\")
        rest, quote = quote + rest, ""
    return out + [rest] + (_wrap_comment(comment, width) if comment else [])


def _command_lines(text: str) -> list[str]:
    """The commands as the page draws them: checked again once the characters the fonts lack are replaced, because the
    replacement can be another command."""
    drawn = "\n".join(_plain(line, MAX_PARAGRAPH) for line in safe_remediation(text).split("\n"))
    lines = safe_remediation(drawn).split("\n")
    if len(lines) > COMMAND_LINES:
        lines = lines[:COMMAND_LINES] + [f"# ... {len(lines) - COMMAND_LINES} more lines in the JSON payload (--json)"]
    return [x for line in lines for x in (_wrap_comment(line) if line.startswith("#") else _wrap_command(line))]


def _access_lines(e: NHIEntity, now: datetime, azure_partial: bool = False) -> list[str]:
    """What the identity can do and with which keys, from its record (contract version 2)."""
    r = e.record
    if r is None:
        return ["-"]
    if e.entity_type is EntityType.API_KEY:
        live = e.raw_metadata.get("local_auth_enabled")
        return [f"{e.raw_metadata.get('kind')} account keys", "Keys disabled" if not live else
                "2 static keys accept requests" if e.raw_metadata.get("local_auth_read", True) else "2 static keys, perhaps disabled: not read"]
    if e.entity_type is EntityType.APP_REGISTRATION:
        parts = ["Access: see its service principal"]
    else:
        parts = []
        for section, label in ((r.graph_permissions, "Graph permission(s)"),
                               (r.delegated_permissions, "delegated scope(s)"),
                               (r.directory_roles, "Entra role(s)"), (r.azure_roles, "Azure role(s)")):
            if section.status is SectionStatus.NOT_READ:
                parts.append(f"{label.split(' ')[0].capitalize()} not read")
            elif section.status is SectionStatus.READ and section.items:
                parts.append(f"{len(section.items)} {label}")
        parts = [", ".join(parts) or "No Graph permissions or roles"]
        if azure_partial and r.azure_roles.status is SectionStatus.READ:
            parts[0] += ", Azure partly read"
    creds = r.credentials.items
    live = sorted(c.end for c in creds if c.end and c.end > now)
    if e.raw_metadata.get("servicePrincipalType") == "ManagedIdentity":
        parts.append("Credentials managed by Azure")
    elif not creds and e.raw_metadata.get("is_external_app"):
        parts.append("Publisher's credentials not visible here")
    elif not creds:
        parts.append("No credentials")
    elif not live and all(c.end for c in creds):
        parts.append(f"{len(creds)} credential(s), all expired")
    else:
        parts.append(f"{len(creds)} credential(s)" + (f", next expiry {_date(live[0])}" if live else ""))
    federated = r.federated_credentials
    if federated.status is SectionStatus.NOT_READ:
        if "agent_identity_blueprint_id" in e.raw_metadata:  # it signs in through its blueprint
            parts[-1] = "Blueprint credentials not read"
        else:
            parts[-1] = parts[-1].replace("No credentials", "No secrets or certificates") + ", federated credentials not read"
    elif federated.items:
        parts[-1] = (parts[-1] + ", " if creds or parts[-1] != "No credentials" else "") + f"{len(federated.items)} federated"
    return parts


def _owner_not_read(e: NHIEntity) -> Optional[str]:
    return ("Sponsors not read" if e.raw_metadata.get("sponsors_unknown") is True else
            "Owners not read" if e.raw_metadata.get("owners_unknown") is True else None)


def _accountable(e: NHIEntity) -> tuple[list[str], list[str], list[str]]:
    """Who can answer for an identity, owners and sponsors together: people who can, people whose account is disabled,
    and owners that are not people (an application cannot sign). Without a record only the names are known."""
    if e.record is None:
        return list(e.owners), [], []
    active, off, things = [], [], []
    for o in {o.object_id: o for o in [*e.record.owners.items, *e.record.sponsors.items]}.values():
        name = o.user_principal_name or o.display_name or o.object_id
        (off if o.account_enabled is False else
         things if o.object_type is AccountableObjectType.SERVICE_PRINCIPAL else active).append(name)
    return (active, off, things) if active or off or things else (list(e.owners), [], [])


def _humanize_key(key: str) -> str:
    return key.replace("_", " ").capitalize()


_ISO_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _fmt_scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "yes" if v else "no"
    if v is None:
        return "-"
    if isinstance(v, str) and _ISO_TS.match(v):
        try:
            return _date(datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:  # shaped like a timestamp, not one: 2026-13-45T99:00:00Z
            return v
    if isinstance(v, str) and v in {"client_secret", "certificate"}:
        return v.replace("_", " ")
    if isinstance(v, list):
        return ", ".join(_fmt_scalar(x) for x in v) or "none"
    return str(v)


def _fmt_time(v: Any) -> str:
    """The time of a read, to the minute: a proof without its time proves less."""
    if isinstance(v, str) and _ISO_TS.match(v):
        try:
            return _date(datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ"), with_time=True)
        except ValueError:
            return v
    return "at an unknown time" if v is None else str(v)


def _road_line(road: dict[str, Any]) -> Optional[str]:
    """Another road of an attack chain in one line: where it arrives, through whom, the link to remove. Its proofs are in
    the JSON. None when it is not in the shape the scanner writes: then everything it holds is shown."""
    steps = road.get("steps")
    if not isinstance(steps, list) or not all(isinstance(s, dict) and isinstance(s.get("text"), str) for s in steps):
        return None
    links = [s for s in steps if s.get("kind") == "control"]
    if not links or not isinstance(road.get("goal"), str):
        return None
    names = [links[0].get("identity_name"), *(s.get("to_name") for s in links)]
    return (f"{_humanize_key(road['goal'])}, {'proven' if road.get('proven') is True else 'not proven'}: "
            f"{' -> '.join(repr(n) for n in names)}. The link to remove: {links[0]['text']}")


# A payload saved and changed must not send the reader, and the token of the reader, to another address, nor hold what a shell
# would run. Only the characters the scanner itself writes in a call
_RECHECK_URL = re.compile(r"https://(?:graph\.microsoft\.com|management\.azure\.com)/(?!.*\$\()[A-Za-z0-9/._%?=&,$()-]{1,1500}", re.ASCII)


def _recheck_line(value: Any) -> str:
    """The call that shows a proof again, in words; empty when it is not in the shape the scanner writes."""
    if (not isinstance(value, dict) or value.get("method") != "GET" or not isinstance(value.get("url"), str)
            or not _RECHECK_URL.fullmatch(value["url"])):
        return ""
    expect, permission = value.get("expect"), value.get("permission")
    # these are part of the sentence: another text in their place could name another address, in the voice of the scanner
    if (not isinstance(permission, str) or permission not in PERMISSIONS
            or expect is not None and not (isinstance(expect, str) and EXPECT.fullmatch(expect))):
        return ""
    return f"check it again with GET {value['url']}" + (f" (look for: {expect})" if expect else "") + f", with {permission}"


def _with_calls(value: Any) -> Any:
    """The evidence with each call as a line of text, and without the ones the scanner did not write, wherever they are."""
    if isinstance(value, list):
        return [_with_calls(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {k: _recheck_line(v) if k == "recheck" else _with_calls(v) for k, v in value.items()}
    return {k: v for k, v in out.items() if k != "recheck" or v}


def _evidence_lines(evidence: dict[str, Any]) -> list[str]:
    evidence = _with_calls(evidence)

    def text(value: str) -> str:
        return _t(value, EVIDENCE_TEXT)

    def nested(v: Any) -> str:  # reads inside an item, e.g. the proofs of a chain
        if isinstance(v, list) and v and all(isinstance(d, dict) for d in v):
            return "; ".join(", ".join(str(x) for x in d.values()) for d in v)
        return _fmt_scalar(v)

    lines: list[str] = []
    for key, value in evidence.items():
        label = f"<font name='{SEMI}' color='{_hex(INK)}'>{_t(_humanize_key(key))}:</font>"
        if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
            lines.append(label)
            lines += ["&nbsp;&nbsp;• " + text((_road_line(item) if key == "other_roads" else None)
                                              or "; ".join(f"{_humanize_key(k)}: {nested(v)}" for k, v in item.items()))
                      for item in value]
        elif isinstance(value, dict):
            lines.append(f"{label} {text(', '.join(f'{_humanize_key(k)}={_fmt_scalar(v)}' for k, v in value.items()))}")
        else:
            lines.append(f"{label} {text(_fmt_scalar(value))}")
    return lines


# --------------------------------------------------------------------------- #
# Styles
# --------------------------------------------------------------------------- #


def _styles() -> dict[str, ParagraphStyle]:
    base = ParagraphStyle("base", fontName=SANS, fontSize=9, leading=13.5, textColor=INK_2)

    def style(name: str, **kw: Any) -> ParagraphStyle:
        return ParagraphStyle(name, parent=base, **kw)

    return {
        "body": base,
        "lead": style("lead", spaceAfter=5),
        "small": style("small", fontSize=7.8, leading=11, textColor=MUTED),
        "tiny": style("tiny", fontSize=7, leading=9.5, textColor=MUTED),
        "h1": style("H1", fontName=BOLD, fontSize=21, leading=26, textColor=INK, spaceAfter=3),
        "h1sub": style("h1sub", fontSize=9.5, leading=14, textColor=MUTED, spaceAfter=12),
        "h2": style("H2", fontName=BOLD, fontSize=12, leading=16, textColor=INK, spaceBefore=12, spaceAfter=6),
        "h3": style("h3", fontName=SEMI, fontSize=10.5, leading=14, textColor=INK),
        "label": style("label", fontName=SEMI, fontSize=7, leading=10, textColor=MUTED, spaceBefore=8, spaceAfter=2),
        "cell": style("cell", fontSize=7.8, leading=10.8),
        "cellb": style("cellb", fontName=SEMI, fontSize=7.8, leading=10.8, textColor=INK),
        "cellhead": style("cellhead", fontName=SEMI, fontSize=6.6, leading=9, textColor=MUTED),
        "mono": style("mono", fontName=MONO, fontSize=7, leading=9.8, textColor=MUTED, wordWrap="CJK"),
        "monoright": style("monoright", fontName=MONO, fontSize=7, leading=9.5, textColor=MUTED, alignment=TA_RIGHT),
        "codes": style("codes", fontName=MONO, fontSize=7, leading=9.8, textColor=MUTED),
        "code": style("code", fontName=MONO, fontSize=6.8, leading=9.6, textColor=INK, wordWrap="CJK"),
        "codecomment": style("codecomment", fontName=MONO, fontSize=6.8, leading=9.6, textColor=MUTED, wordWrap="CJK"),
        "evidence": style("evidence", fontName=MONO, fontSize=7, leading=10, textColor=MUTED, wordWrap="CJK"),
        "evidencehead": style("evidencehead", fontName=MONO, fontSize=7, leading=10, textColor=MUTED, keepWithNext=1),
        "bullet": style("bullet", leftIndent=12, bulletIndent=0, spaceAfter=4),
        "advice": style("advice", fontSize=8, leading=11, spaceAfter=3),
        "metric_value": style("mv", fontName=BOLD, fontSize=17, leading=21, textColor=INK),
        "metric_label": style("ml", fontSize=7.5, leading=10, textColor=MUTED),
        "headline": style("headline", fontName=BOLD, fontSize=30, leading=36, textColor=colors.white),
    }


# --------------------------------------------------------------------------- #
# Custom flowables
# --------------------------------------------------------------------------- #


def score_band(score: int) -> str:
    return "Good" if score >= 80 else "Needs attention" if score >= 50 else "At risk"


def draw_mark(c: rl_canvas.Canvas, x: float, y: float, size: float, dark: bool = False) -> None:
    """The five layers of the Zetah mark; ``x`` and ``y`` are its bottom left corner."""
    u = size / 64
    for i, (left, top, width) in enumerate(((8, 4, 48), (32, 16, 24), (20, 28, 24), (8, 40, 24), (8, 52, 48))):
        accent, plain = (LAYER_ON_DARK, colors.white) if dark else (LAYER, INK)
        c.setFillColor(accent if i == 2 else plain)
        c.rect(x + left * u, y + (64 - top - 8) * u, width * u, 8 * u, stroke=0, fill=1)


# The wordmark in outlines (Inter SemiBold), in the 202 x 64 box of the lockup: kerning included, no font needed
_WORDMARK = (
    "M 80.09 48 V 44.43 L 93.51 25.1 Q 94.29 24 95.16 22.91 Q 96.03 21.81 96.93 20.71 Q 95.38 20.78 93.83 20.8 Q "
    "92.27 20.82 90.7 20.82 H 80 V 15.99 H 103.63 V 19.6 L 90.44 38.59 Q 89.6 39.75 88.68 40.93 Q 87.76 42.11 "
    "86.79 43.27 Q 88.4 43.21 90.01 43.19 Q 91.62 43.17 93.23 43.17 H 103.74 V 48 Z M 118.91 48.49 Q 115.28 48.49 "
    "112.67 46.97 Q 110.06 45.44 108.65 42.67 Q 107.24 39.9 107.24 36.14 Q 107.24 32.45 108.63 29.64 Q 110.01 "
    "26.84 112.56 25.26 Q 115.11 23.68 118.54 23.68 Q 121.47 23.68 123.97 24.96 Q 126.47 26.24 128 28.91 Q 129.52 "
    "31.59 129.52 35.8 V 37.56 H 112.81 Q 112.91 40.76 114.6 42.44 Q 116.29 44.11 118.97 44.11 Q 120.82 44.11 "
    "122.14 43.32 Q 123.46 42.52 124.02 41 L 129.16 42.05 Q 128.3 44.95 125.6 46.72 Q 122.91 48.49 118.91 48.49 Z "
    "M 112.83 33.76 H 124.09 Q 123.83 31.18 122.44 29.62 Q 121.06 28.06 118.57 28.06 Q 116.01 28.06 114.52 29.71 "
    "Q 113.02 31.35 112.83 33.76 Z M 144.54 23.98 V 28.36 H 139.9 V 41.23 Q 139.9 42.54 140.45 43.16 Q 141 43.77 "
    "142.28 43.77 Q 142.67 43.77 143.29 43.67 Q 143.92 43.57 144.33 43.49 L 145.21 47.81 Q 144.28 48.09 143.32 "
    "48.2 Q 142.35 48.32 141.47 48.32 Q 138.01 48.32 136.16 46.6 Q 134.31 44.88 134.31 41.71 V 28.36 H 130.9 V "
    "23.98 H 134.31 V 18.27 H 139.9 V 23.98 Z M 155 48.49 Q 152.73 48.49 150.9 47.67 Q 149.07 46.84 148.02 45.23 "
    "Q 146.97 43.62 146.97 41.25 Q 146.97 38.55 148.29 37.05 Q 149.61 35.56 151.71 34.88 Q 153.8 34.21 156.12 "
    "33.97 Q 159.26 33.63 160.65 33.34 Q 162.05 33.05 162.05 31.8 V 31.69 Q 162.05 29.93 160.98 28.95 Q 159.9 "
    "27.98 157.86 27.98 Q 155.76 27.98 154.51 28.9 Q 153.26 29.82 152.83 31.01 L 147.66 29.95 Q 148.71 26.77 "
    "151.47 25.23 Q 154.23 23.68 157.84 23.68 Q 159.54 23.68 161.27 24.08 Q 163 24.47 164.44 25.41 Q 165.88 26.34 "
    "166.76 27.94 Q 167.64 29.54 167.64 31.95 V 48 H 162.29 V 44.69 H 162.07 Q 161.28 46.24 159.54 47.37 Q 157.8 "
    "48.49 155 48.49 Z M 156.44 44.35 Q 159.02 44.35 160.56 42.87 Q 162.09 41.38 162.09 39.38 V 36.55 Q 161.71 "
    "36.85 160.72 37.08 Q 159.73 37.3 158.62 37.46 Q 157.52 37.62 156.79 37.73 Q 154.9 37.99 153.64 38.76 Q "
    "152.38 39.54 152.38 41.19 Q 152.38 42.74 153.52 43.54 Q 154.66 44.35 156.44 44.35 Z M 178.27 33.93 V 48 H "
    "172.69 V 15.99 H 178.19 V 28.43 Q 180.38 23.68 185.47 23.68 Q 189.19 23.68 191.44 26.04 Q 193.7 28.41 193.7 "
    "32.72 V 48 H 188.09 V 33.58 Q 188.09 31.18 186.85 29.8 Q 185.6 28.43 183.41 28.43 Q 181.17 28.43 179.72 "
    "29.87 Q 178.27 31.31 178.27 33.93 Z "
)


def draw_lockup(c: rl_canvas.Canvas, x: float, y: float, height: float, dark: bool = False) -> None:
    draw_mark(c, x, y, height, dark)
    u = height / 64
    path = c.beginPath()
    at = start = (0.0, 0.0)
    for op, args in re.findall(r"([MLHVQZ])([^MLHVQZ]*)", _WORDMARK):
        n = [float(v) for v in args.split()]
        if op == "Z":
            path.close()
            at = start
            continue
        if op == "Q":  # quadratic curves, written as the cubic ones a PDF has
            for cx, cy, ex, ey in zip(n[0::4], n[1::4], n[2::4], n[3::4], strict=True):
                one = (at[0] + 2 / 3 * (cx - at[0]), at[1] + 2 / 3 * (cy - at[1]))
                two = (ex + 2 / 3 * (cx - ex), ey + 2 / 3 * (cy - ey))
                path.curveTo(*(v for px, py in (one, two, (ex, ey)) for v in (x + px * u, y + (64 - py) * u)))
                at = (ex, ey)
            continue
        if op in "ML":
            points = list(zip(n[0::2], n[1::2], strict=True))
        else:
            points = [(v, at[1]) if op == "H" else (at[0], v) for v in n]
        for point in points:
            (path.moveTo if op == "M" else path.lineTo)(x + point[0] * u, y + (64 - point[1]) * u)
            at = point
            start = point if op == "M" else start
    c.setFillColor(colors.white if dark else INK)
    c.drawPath(path, stroke=0, fill=1)


class SeverityChip(Flowable):
    """Severity as four rising bars, as many filled as the level, plus the word: never the colour alone."""

    HEIGHT = 13.0

    def __init__(self, sev: Severity):
        super().__init__()
        self.sev = sev
        self.width = 24 + pdfmetrics.stringWidth(SEV_LABEL[sev], SEMI, 7)
        self.height = self.HEIGHT

    def draw(self) -> None:
        c, color, tint = self.canv, SEV_COLOR[self.sev], SEV_TINT[self.sev]
        c.saveState()
        c.setLineWidth(0.5)
        c.setStrokeColor(colors.linearlyInterpolatedColor(tint, color, 0, 1, 0.22))
        c.setFillColor(tint)
        c.roundRect(0, 0, self.width, self.height, 3, stroke=1, fill=1)
        level = 4 - list(Severity).index(self.sev)
        for i in range(4):
            c.setFillColor(color if i < level else colors.linearlyInterpolatedColor(tint, color, 0, 1, 0.25))
            c.rect(5 + i * 3.1, 3.2, 2, 2.6 + i * 1.4, stroke=0, fill=1)
        c.setFillColor(color)
        c.setFont(SEMI, 7)
        c.drawString(19.5, 4, SEV_LABEL[self.sev])
        c.restoreState()


class ScoreScale(Flowable):
    """The hygiene score as a number, a word and its place on the 0-100 scale, with the two band limits marked."""

    def __init__(self, score: int, width: float):
        super().__init__()
        self.score, self.width, self.height = score, width, 82

    def draw(self) -> None:
        c = self.canv
        c.setFillColor(MUTED)
        c.setFont(SEMI, 7)
        c.drawString(0, 74, "HYGIENE SCORE")
        c.setFillColor(INK)
        c.setFont(BOLD, 38)
        number = str(self.score)
        c.drawString(0, 40, number)
        x = pdfmetrics.stringWidth(number, BOLD, 38) + 4
        c.setFillColor(MUTED)
        c.setFont(SANS, 9)
        c.drawString(x, 40, "/ 100")
        c.setFillColor(INK)
        c.setFont(SEMI, 9)
        c.drawString(0, 25, score_band(self.score))
        c.setFillColor(LINE)
        c.rect(0, 12, self.width, 4, stroke=0, fill=1)
        c.setFillColor(INK)
        c.rect(0, 12, self.width * self.score / 100, 4, stroke=0, fill=1)
        c.setFont(SANS, 6.5)
        for limit in (0, 50, 80, 100):
            at = self.width * limit / 100
            c.setFillColor(MUTED)
            (c.drawString if limit == 0 else c.drawRightString if limit == 100 else c.drawCentredString)(
                at, 2, str(limit))
            if 0 < limit < 100:
                c.setFillColor(colors.white)
                c.rect(at - 0.5, 12, 1, 4, stroke=0, fill=1)


class SectionRule(Flowable):
    def __init__(self, width: float):
        super().__init__()
        self.width, self.height = width, 3

    def draw(self) -> None:
        self.canv.setStrokeColor(LINE)
        self.canv.setLineWidth(0.75)
        self.canv.line(0, 1, self.width, 1)


# --------------------------------------------------------------------------- #
# Document scaffolding
# --------------------------------------------------------------------------- #


class _NumberedCanvas(rl_canvas.Canvas):
    """Defers page output so every page can show "Page x of y"."""

    def __init__(self, *args: Any, decorate: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._saved: list[dict[str, Any]] = []
        self._decorate = decorate
        self._bookmarks: list[tuple[str, str, int]] = []

    def defer_bookmark(self, key: str, title: str, level: int) -> None:
        self._bookmarks.append((key, title, level))

    def showPage(self) -> None:  # noqa: N802 — reportlab API
        self._saved.append(dict(self.__dict__))
        self._bookmarks = []
        self._startPage()

    def save(self) -> None:
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            # Pages are only written here, so a bookmark set earlier would point at the first page
            for key, title, level in self._bookmarks:
                self.bookmarkPage(key)
                self.addOutlineEntry(title, key, level=level, closed=True)
            self._decorate(self, self._pageNumber, total)
            super().showPage()
        super().save()


class _Doc(BaseDocTemplate):
    def afterFlowable(self, flowable: Flowable) -> None:  # noqa: N802 — reportlab API
        if isinstance(flowable, Paragraph) and flowable.style.name in {"H1", "H2"}:
            text = re.sub(r"<[^>]+>", "", flowable.getPlainText())
            self.canv.defer_bookmark(f"h{id(flowable)}", text, 0 if flowable.style.name == "H1" else 1)


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #


class _Report:
    def __init__(self, payload: ZetahScanPayload, org_name: str, dormant_days: int = RuleConfig.dormant_days):
        self.p = payload
        self.md = payload.metadata
        self.org = org_name
        self.s = _styles()
        self.entities = {e.entity_id: e for e in payload.entities}
        self.by_entity: dict[str, list[SecurityFinding]] = defaultdict(list)
        for f in payload.findings:
            self.by_entity[f.entity_id].append(f)
        self.rules = {r.rule_id: r for r in RULES}
        self.generated = datetime.now(timezone.utc)
        self.signins_known = any(r.startswith("NHI-DORM") for r in self.md.rules_evaluated)
        self.azure_known = any(r.startswith("NHI-RBAC") for r in self.md.rules_evaluated)
        self.permissions_known = "NHI-PERM-001" in self.md.rules_evaluated
        self.consents_known = "NHI-AGENT-006" in self.md.rules_evaluated
        self.roles_known = "NHI-PERM-003" in self.md.rules_evaluated
        self.partial = partial_reads(self.md.collection_warnings)
        # the threshold of the scan, given or carried by a dormancy finding, never below the default
        used = [f.evidence.get("threshold_days") for f in payload.findings if f.rule_id.startswith("NHI-DORM")]
        self.dormant_days = max([RuleConfig.dormant_days, dormant_days, *(d for d in used if type(d) is int)])

        self.nameless = any(w.startswith(SIGN_INS_NAMELESS) for w in self.md.collection_warnings)
        # a scan saved before the scanner warned about these dates says nothing of them
        if any(self.undated(e) or self.doubt(e) for e in payload.entities):
            self.partial.add("sign_ins")

    # ---- small builders -------------------------------------------------- #

    def para(self, text: str, style: str = "body") -> Paragraph:
        return Paragraph(text, self.s[style])

    def h1(self, title: str, subtitle: str) -> list[Flowable]:
        return [self.para(_t(title), "h1"), SectionRule(CONTENT_W), Spacer(1, 4), self.para(subtitle, "h1sub")]

    def data_table(self, header: list[str], rows: list[list[Any]], widths: list[float],
                   extra_style: Iterable[tuple] = ()) -> LongTable:
        data = [[self.para(_t(h.upper()), "cellhead") for h in header]] + rows
        t = LongTable(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SURFACE),
            ("LINEABOVE", (0, 0), (-1, 0), 0.75, LINE), ("LINEBELOW", (0, 0), (-1, -1), 0.75, LINE),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            *extra_style]))
        return t

    def cards(self, cells: list[list[Any]], columns: int = 4) -> Table:
        """A grid of facts between hairlines."""
        rows = [cells[i:i + columns] for i in range(0, len(cells), columns)]
        t = Table(rows, colWidths=[CONTENT_W / columns] * columns)
        t.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.75, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.75, LINE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
        return t

    def not_read(self, text: str) -> Table:
        """The dashed box that only ever means "not read"."""
        return Table([[self.para(text, "cell")]], colWidths=[CONTENT_W], style=TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.75, LINE_STRONG, 0, (3, 2)),
            ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))

    def missing_reads(self) -> list[str]:
        return [n for n, ok in (("Graph permissions", self.permissions_known),
                                ("delegated consents", self.consents_known), ("directory roles", self.roles_known),
                                ("sign-in activity", self.signins_known), ("Azure RBAC", self.azure_known)) if not ok]

    def worst(self, findings: list[SecurityFinding]) -> Optional[Severity]:
        return max((f.severity for f in findings), key=lambda s: s.rank, default=None)

    def entity_label(self, e: NHIEntity) -> str:
        return f"{_t(e.display_name)}<br/><font size=7 color='{_hex(MUTED)}'>{TYPE_LABEL[e.entity_type]}</font>"

    # ---- page decoration ------------------------------------------------- #

    def decorate(self, c: rl_canvas.Canvas, page: int, total: int) -> None:
        if page == 1:
            return
        c.saveState()
        c.setStrokeColor(LINE)
        c.setLineWidth(0.75)
        c.line(MARGIN, PAGE_H - 13 * mm, PAGE_W - MARGIN, PAGE_H - 13 * mm)
        c.line(MARGIN, 12 * mm, PAGE_W - MARGIN, 12 * mm)
        draw_mark(c, MARGIN - 1.5, PAGE_H - 11.4 * mm, 12)
        c.setFillColor(MUTED)
        c.setFont(SANS, 7.5)
        c.drawString(MARGIN + 15, PAGE_H - 10.4 * mm, "Non-Human Identity Security Assessment")
        c.drawRightString(PAGE_W - MARGIN, PAGE_H - 10.4 * mm, _fit(self.org, SANS, 7.5, CONTENT_W / 2))
        c.setFont(SEMI, 7)
        c.drawString(MARGIN, 8 * mm, "Confidential")
        c.setFont(MONO, 6.6)
        c.drawCentredString(PAGE_W / 2, 8 * mm, f"scan {str(self.md.scan_id)[:8]}, {_date(self.md.scan_timestamp)}")
        c.setFont(SANS, 7)
        c.drawRightString(PAGE_W - MARGIN, 8 * mm, f"Page {page} of {total}")
        c.restoreState()

    def headline(self) -> str:
        """The cover as one sentence: what the reader has to do first. Counted from the findings, never judged."""
        n = self.md.summary_counts.by_severity
        if n.critical:
            return f"{_plural(n.critical, 'critical finding')} {'needs' if n.critical == 1 else 'need'} action now."
        if n.high:
            return f"No critical finding, {n.high} high to fix within 30 days."
        if n.medium or n.low:
            return f"No critical or high finding, {n.medium + n.low} smaller to schedule."
        return "No finding in the checks that ran."

    def draw_cover(self, c: rl_canvas.Canvas, _doc: Any) -> None:
        md, sc = self.md, self.md.summary_counts
        band_h = PAGE_H * 0.60
        c.saveState()
        c.setFillColor(INK)
        c.rect(0, PAGE_H - band_h, PAGE_W, band_h, stroke=0, fill=1)
        # the ink of the mark, not its empty margin, lines up with the text
        draw_lockup(c, MARGIN - 4, PAGE_H - 30 * mm, 32, dark=True)
        c.setFillColor(ON_DARK)
        c.setFont(SEMI, 8)
        c.drawRightString(PAGE_W - MARGIN, PAGE_H - 25.5 * mm, "Confidential")

        c.drawString(MARGIN, PAGE_H - 66 * mm, "NON-HUMAN IDENTITY SECURITY ASSESSMENT")
        title = self.para(self.headline(), "headline")
        _, h = title.wrapOn(c, CONTENT_W * 0.86, 120 * mm)
        top = PAGE_H - 71 * mm
        title.drawOn(c, MARGIN, top - h)
        c.setFillColor(ON_DARK)
        c.setFont(SANS, 10)
        c.drawString(MARGIN, top - h - 20, "Microsoft Entra ID and Azure: service principals, app registrations, managed "
                                           "identities and AI agents.")
        others = re.compile(r"\d+ " + re.escape(OTHER_TENANTS))
        if self.missing_reads() or any(not others.fullmatch(w) and not w.startswith(CONSENTS_NOT_JUDGED) for w in md.collection_warnings):
            c.drawString(MARGIN, top - h - 35, "Some reads are missing or partial: see Methodology & coverage.")

        c.setFillColor(colors.white)
        c.setFont(SEMI, 15)
        c.drawString(MARGIN, PAGE_H - band_h + 21 * mm, _fit(self.org, SEMI, 15, CONTENT_W * 0.68))
        c.setFillColor(ON_DARK)
        c.setFont(MONO, 7.5)
        c.drawString(MARGIN, PAGE_H - band_h + 14 * mm, _fit(f"tenant {md.tenant_id}", MONO, 7.5, CONTENT_W * 0.68))
        # the word stays white: the severity red is unreadable on ink
        c.setFont(SANS, 8)
        c.drawRightString(PAGE_W - MARGIN, PAGE_H - band_h + 14 * mm, f"Hygiene score: {score_band(md.hygiene_score)}")
        c.setFont(SANS, 10)
        c.drawRightString(PAGE_W - MARGIN, PAGE_H - band_h + 21 * mm, "/ 100")
        x = PAGE_W - MARGIN - pdfmetrics.stringWidth("/ 100", SANS, 10) - 4
        c.setFillColor(colors.white)
        c.setFont(BOLD, 34)
        c.drawRightString(x, PAGE_H - band_h + 21 * mm, str(md.hygiene_score))

        # severity counts, then the facts of the scan
        tile_w, y = CONTENT_W / 4, PAGE_H - band_h - 34 * mm
        c.setLineWidth(0.75)
        for i, sev in enumerate(Severity):
            x = MARGIN + i * tile_w
            c.setStrokeColor(LINE)
            c.rect(x, y, tile_w, 22 * mm, stroke=1, fill=0)
            c.setFillColor(INK)
            c.setFont(BOLD, 22)
            c.drawString(x + 10, y + 11.5 * mm, str(getattr(sc.by_severity, sev.value.lower())))
            SeverityChip(sev).drawOn(c, x + 10, y + 3.6 * mm)
        y -= 14 * mm
        for label, font, value in (
            ("Scan date", MONO, _date(md.scan_timestamp, with_time=True)),
            ("Report generated", MONO, _date(self.generated, with_time=True)),
            ("Scope", SANS, f"{sc.total_entities} non-human identities, {_plural(sc.total_findings, 'finding')}"),
            ("Scan ID", MONO, str(md.scan_id)),
            ("Scanner", SANS, f"zetah-scanner {md.scanner_version}, read-only"),
        ):
            c.setFont(SEMI, 7)
            c.setFillColor(MUTED)
            c.drawString(MARGIN, y, label.upper())
            c.setFont(font, 8)
            c.setFillColor(INK)
            c.drawString(MARGIN + tile_w, y, _fit(value, font, 8, CONTENT_W - tile_w))
            y -= 6.6 * mm

        c.setFont(SANS, 7)
        c.setFillColor(MUTED)
        c.drawString(MARGIN, 14 * mm, "This report names identities, privileges and attack paths. Share it only with those "
                                      "who need it.")
        c.restoreState()

    # ---- sections ---------------------------------------------------------- #

    def executive_summary(self) -> list[Flowable]:
        md, sc = self.md, self.md.summary_counts
        out = self.h1("Executive summary", f"{_t(self.org)}, as read on {_date(md.scan_timestamp, with_time=True)}.")

        out.append(Table(
            [[ScoreScale(md.hygiene_score, 40 * mm), [self.para(p, "lead") for p in self.narrative()]]],
            colWidths=[52 * mm, CONTENT_W - 52 * mm],
            style=TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0)]),
        ))
        missing = self.missing_reads()
        if missing:
            out += [Spacer(1, 2), self.not_read(
                f"<b>Coverage note:</b> {', '.join(missing)} could not be evaluated, so what depends on them is unknown, "
                "not clean. See Methodology &amp; coverage.")]
        out.append(Spacer(1, 10))
        out.append(self.cards([
            [self.para(str(getattr(sc.by_severity, sev.value.lower())), "metric_value"), SeverityChip(sev), Spacer(1, 3),
             self.para(PRIORITY_HINT[sev], "metric_label")] for sev in Severity]))

        out.append(self.para("Key indicators", "h2"))
        out.append(self.metrics_grid())

        out.append(self.para("Top risks", "h2"))
        top = [f for f in self.p.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)][:6] or self.p.findings[:6]
        if top:
            for f in top:
                e = self.entities[f.entity_id]
                out.append(Table(
                    [[SeverityChip(f.severity), self.para(
                        f"<font color='{_hex(INK)}'><b>{_t(f.title)}</b></font>, {_t(e.display_name)}, "
                        f"{TYPE_NOUN[e.entity_type]}", "cell")]],
                    colWidths=[20 * mm, CONTENT_W - 20 * mm],
                    style=TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                      ("LINEBELOW", (0, 0), (-1, -1), 0.75, LINE),
                                      ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]),
                ))
        else:
            out.append(self.para("No findings were raised in this assessment."))

        # the five categories that weigh most: the summary is one page, and the risk overview lists every category
        recs = self.recommendations()[:5]
        if recs:
            out.append(CondPageBreak(50 * mm))
            out.append(self.para("Strategic recommendations", "h2"))
            for i, (cat, text) in enumerate(recs, 1):
                head, _, rest = text.partition(". ")
                out.append(self.para(f"<b>{i}. {_t(head)}.</b> {_t(rest)}", "advice"))
        return out

    def agent_id_readiness(self) -> list[Flowable]:
        r = agent_readiness(self.p)
        out = self.h1(
            "Entra Agent ID readiness",
            "Where this tenant's AI agents stand before adopting Microsoft Entra Agent ID: which already are agent "
            "identities, which still run as ordinary identities, who is accountable for them, and which to bring "
            "under governance first.",
        )
        total = len(r.agents)
        accountable = f"{r.accountable} of {total}" + (f" ({r.unknown} unknown)" if r.unknown else "")
        tiles = [
            (str(total), "AI agents found"),
            (str(r.count("agent_id")) if r.agent_id_readable else "Unknown", "On Entra Agent ID"),
            (str(r.count("legacy")), "Outside Agent ID"),
            (accountable, "With an accountable person"),
        ]
        out += [self.cards([[self.para(_t(v), "metric_value"), self.para(label, "metric_label")] for v, label in tiles]),
                Spacer(1, 10)]
        unreadable = (
            "Entra Agent ID identities could not be read in this scan (the scanning identity needs "
            "AgentIdentity.Read.All), so agents created with Agent ID may be missing from this page."
        )
        if not total:
            out.append(self.para(
                "No AI agents were identified. Agents that are not Entra Agent ID objects are found from tags and "
                "naming patterns, so unlabelled agents may still exist among the service principals."))
            return out + ([] if r.agent_id_readable else [Spacer(1, 6), self.not_read(unreadable)])

        out.append(self.para("Bring under governance first", "h2"))
        first = r.govern_first()
        if first:
            out.append(self.para(
                "Agents running as ordinary identities with open findings, riskiest first. They carry the "
                "permissions and credentials an attacker would use, without the sponsor and lifecycle that Agent ID "
                "adds.", "lead"))
            rows = []
            for i, a in enumerate(first, 1):
                owner = self.owner_cell(a.entity, CONTENT_W * 0.20 - 12)
                where = ("Managed identity" if a.entity.raw_metadata.get("servicePrincipalType") == "ManagedIdentity"
                         else "App registration / service principal")
                label = f"{_t(a.entity.display_name)}<br/><font size=7 color='{_hex(MUTED)}'>{where}</font>"
                rows.append([
                    self.para(str(i), "cell"), self.para(label, "cell"), SeverityChip(a.worst),
                    self.para(str(len(a.findings)), "cell"),
                    self.para(_rule_codes(a.findings), "codes"),
                    self.para(owner, "cell"),
                ])
            w = CONTENT_W
            out.append(self.data_table(["#", "Agent", "Worst", "Findings", "Rules", "Accountable"], rows,
                                       [w * n for n in (0.04, 0.25, 0.13, 0.09, 0.29, 0.20)]))
        else:
            out.append(self.para("No agent outside Agent ID has open findings."))

        on_id = [a for a in r.agents if a.kind in ("agent_id", "blueprint")]
        out.append(self.para("Agents already on Entra Agent ID", "h2"))
        if on_id:
            rows = []
            for a in sorted(on_id, key=lambda a: a.risk, reverse=True):
                kind = "Agent identity" if a.kind == "agent_id" else "Agent identity blueprint"
                rows.append([
                    self.para(f"<b>{_t(a.entity.display_name)}</b><br/><font size=7 color='{_hex(MUTED)}'>{kind}"
                              "</font>", "cell"),
                    self.para(self.owner_cell(a.entity, CONTENT_W * 0.34 - 11), "cell"),
                    SeverityChip(a.worst) if a.worst else self.para("-", "cell"),
                    self.para(str(len(a.findings)), "cell"),
                ])
            w = CONTENT_W
            out.append(self.data_table(["Agent", "Owner or sponsor", "Worst", "Findings"], rows,
                                       [w * 0.38, w * 0.34, w * 0.15, w * 0.13]))
        elif r.agent_id_readable:
            out.append(self.para("None yet: every AI agent found runs as an ordinary identity."))
        else:
            out.append(self.not_read(unreadable))
        out.append(Spacer(1, 6))
        out.append(self.para(
            f"<font color='{_hex(MUTED)}'>Readiness here means visibility and identity hygiene. It does not assess "
            "licensing or how agents are migrated to Agent ID.</font>", "body"))
        return out

    def narrative(self) -> list[str]:
        md, sc = self.md, self.md.summary_counts
        types = sc.by_entity_type
        parts = [
            f"<b>{_t(self.org)}</b> scored <b>{md.hygiene_score}/100 ({score_band(md.hygiene_score)})</b>. "
            f"The assessment inventoried <b>{sc.total_entities}</b> non-human identities "
            f"({types.app_registration} app registrations, {types.service_principal} service principals, "
            f"{types.managed_identity} managed identities, {types.ai_agent} AI agents"
            + (f", {types.api_key} sets of AI account keys" if types.api_key else "") + ") "
            f"and raised <b>{sc.total_findings}</b> findings."
        ]
        crit = sc.by_severity.critical
        if crit:
            parts.append(
                f"<b>{crit} critical finding{'s' if crit != 1 else ''}</b> represent direct paths to tenant or Azure "
                "takeover, or a likely persistence mechanism, and should be remediated immediately."
            )
        if sc.orphaned_identities:
            pct = round(100 * sc.orphaned_identities / max(sc.total_entities, 1))
            parts.append(
                f"<b>{sc.orphaned_identities} identities ({pct}%)</b> have no accountable owner, so nobody reviews "
                "their credentials or permissions."
            )
        agents = [e for e in self.p.entities if e.entity_type is EntityType.AI_AGENT]
        if agents:
            risky = sum(1 for a in agents if self.by_entity.get(a.entity_id))
            parts.append(
                f"<b>{len(agents)} AI agent{'s' if len(agents) != 1 else ''}</b> were identified; "
                f"{risky} carr{'y' if risky != 1 else 'ies'} governance or privilege findings."
            )
        return parts

    def metrics_grid(self) -> Table:
        sc = self.md.summary_counts
        rules = Counter(f.rule_id for f in self.p.findings)
        privileged = {
            f.entity_id for f in self.p.findings
            if f.rule_id in {"NHI-PERM-001", "NHI-RBAC-001"}
            or (f.rule_id == "NHI-PERM-003" and f.severity is Severity.CRITICAL)
        }
        takeover_read = (self.permissions_known and self.roles_known and self.azure_known
                         and not self.partial & {"azure_role_assignments", "graph_permissions", "directory_roles", "service_principals"})
        metrics = [
            (str(sc.total_entities), "Non-human identities"),
            (str(sc.orphaned_identities), "Orphaned (no owner)"),
            (str(len(privileged)) if privileged or takeover_read else "Not read",
             "Identities with tenant / Azure takeover rights" + ("" if takeover_read else ", not all read")),
            (str(sc.by_entity_type.ai_agent), "AI agents identified"),
            (str(rules["NHI-DORM-001"] + rules["NHI-DORM-002"]) if self.signins_known else "Not read",
             "Dormant or unused with valid credentials" + (", not all read" if "sign_ins" in self.partial else "")),
            (str(rules["NHI-SEC-002"]), "Apps with long-lived secrets"),
            (str(rules["NHI-SEC-004"]), "Service principals with hidden credentials"),
            (str(rules["NHI-AGENT-003"]) if self.permissions_known else "Not read", "AI agents with an exfiltration path"),
        ]
        return self.cards([[self.para(v, "metric_value"), self.para(_t(label), "metric_label")] for v, label in metrics])

    def recommendations(self) -> list[tuple[FindingCategory, str]]:
        per_cat: dict[FindingCategory, list[SecurityFinding]] = defaultdict(list)
        for f in self.p.findings:
            per_cat[f.category].append(f)
        ordered = sorted(per_cat, key=lambda c: (-max(f.severity.rank for f in per_cat[c]), -len(per_cat[c])))
        return [(c, CATEGORY_RECOMMENDATION[c]) for c in ordered]

    def risk_overview(self) -> list[Flowable]:
        out = self.h1("Risk overview", "Where the exposure sits, by risk category and by identity.")
        out.append(self.para("Findings by category and severity", "h2"))
        rows = []
        for cat in FindingCategory:
            counts = Counter(f.severity for f in self.p.findings if f.category is cat)
            total, checked = sum(counts.values()), self.checked(cat)
            zero = f"<font color='{_hex(MUTED)}'>{'0' if checked == 'all' else '-'}</font>"
            note = {"all": "", "some": f"<br/><font size=7 color='{_hex(MUTED)}'>not all checked</font>",
                    "none": ""}[checked]
            rows.append([self.para(CATEGORY_LABEL[cat] + note, "cellb"),
                         *(self.para(f"<b>{counts[sev]}</b>" if counts[sev] else zero, "cell") for sev in Severity),
                         self.para("Not checked" if checked == "none" and not total else str(total) if total else zero,
                                   "cellb")])
        table = self.data_table(["Category", *SEV_LABEL.values(), "Total"], rows,
                                [CONTENT_W * w for w in (0.38, 0.12, 0.12, 0.12, 0.12, 0.14)])
        out.append(table)

        out.append(self.para("Identity inventory composition", "h2"))
        inv_rows = []
        for et in EntityType:
            ents = [e for e in self.p.entities if e.entity_type is et]
            with_findings = sum(1 for e in ents if self.by_entity.get(e.entity_id))
            orphaned = sum(1 for e in ents if e.is_orphaned)
            worst = self.worst([f for e in ents for f in self.by_entity.get(e.entity_id, [])])
            inv_rows.append([
                self.para(TYPE_LABEL[et], "cellb"), self.para(str(len(ents)), "cell"),
                self.para(str(with_findings), "cell"), self.para(str(orphaned), "cell"),
                SeverityChip(worst) if worst else self.para("-", "cell"),
            ])
        w = CONTENT_W
        out.append(self.data_table(["Identity type", "Count", "With findings", "Orphaned", "Worst severity"],
                                   inv_rows, [w * 0.34, w * 0.14, w * 0.18, w * 0.14, w * 0.20]))

        out.append(self.para("Most exposed identities", "h2"))
        ranked = sorted(
            (e for e in self.p.entities if self.by_entity.get(e.entity_id)),
            key=lambda e: -sum(SEV_WEIGHT[f.severity] for f in self.by_entity[e.entity_id]),
        )[:8]
        rows = []
        for i, e in enumerate(ranked, 1):
            fs = self.by_entity[e.entity_id]
            rows.append([
                self.para(str(i), "cell"), self.para(self.entity_label(e), "cell"),
                SeverityChip(self.worst(fs)), self.para(str(len(fs)), "cell"),
                self.para(_rule_codes(fs), "codes"),
                self.para(self.owner_cell(e, CONTENT_W * 0.20 - 12), "cell"),
            ])
        if rows:
            out.append(self.data_table(["#", "Identity", "Worst", "Findings", "Rules", "Owner"], rows,
                                       [w * n for n in (0.04, 0.23, 0.13, 0.09, 0.31, 0.20)]))
        else:
            out.append(self.para("No identity has open findings."))
        return out

    def remediation_plan(self) -> list[Flowable]:
        shown = self.p.findings[:PLAN_ROWS]
        capped = len(shown) < len(self.p.findings)
        out = self.h1(
            "Remediation plan",
            (f"The first {len(shown)} of {len(self.p.findings)} findings, ordered by priority, after a count by rule. "
             if capped else "Every finding, ordered by priority. ")
            + "P1 items enable tenant or Azure takeover and should be handled immediately; detailed commands are in "
              "the next section.",
        )
        if not self.p.findings:
            return out + [self.para("Nothing to remediate.")]
        if capped:
            out += self.findings_by_rule()
        rows = []
        for i, f in enumerate(shown, 1):
            rule = self.rules.get(f.rule_id)
            rows.append([
                [SeverityChip(f.severity), Spacer(1, 2),
                 self.para(f"<b>{PRIORITY[f.severity]}</b>, {PRIORITY_HINT[f.severity].lower()}", "cell")],
                self.para(f"<font color='{_hex(MUTED)}'>{i:02d}</font> {_t(f.title)}<br/>"
                          f"<font name='{MONO}' size=7 color='{_hex(MUTED)}'>{_t(', '.join([f.rule_id, *f.owasp]))}</font>",
                          "cell"),
                self.para(self.entity_label(self.entities[f.entity_id]), "cell"),
                self.para(_t(rule.action if rule else "See detailed findings"), "cell"),
            ])
        w = CONTENT_W
        sev_style = [("LINEBEFORE", (0, i), (0, i), 3, SEV_COLOR[f.severity]) for i, f in enumerate(shown, 1)]
        out.append(self.data_table(["Priority", "Issue", "Identity", "Recommended action"], rows,
                                   [w * 0.165, w * 0.325, w * 0.24, w * 0.27], extra_style=sev_style))
        if capped:
            out.append(self.more_in_json(len(self.p.findings) - len(shown), "findings"))
        return out

    def findings_by_rule(self) -> list[Flowable]:
        """Every finding counted by rule: what the capped list leaves out is still accounted for."""
        per_rule: dict[str, list[SecurityFinding]] = defaultdict(list)
        for f in self.p.findings:
            per_rule[f.rule_id].append(f)
        ordered = sorted(per_rule.items(), key=lambda kv: (-kv[1][0].severity.rank, -len(kv[1]), kv[0]))
        rows = []
        for rule_id, fs in ordered:
            rule = self.rules.get(rule_id)
            rows.append([SeverityChip(fs[0].severity), self.para(f"<b>{_t(rule_id)}</b><br/>{_t(fs[0].title)}", "cell"),
                         self.para(str(len(fs)), "cell"),
                         self.para(_t(rule.action if rule else "See detailed findings"), "cell")])
        w = CONTENT_W
        return [self.para("Findings by rule", "h2"),
                self.data_table(["Severity", "Rule", "Findings", "Recommended action"], rows,
                                [w * 0.15, w * 0.40, w * 0.12, w * 0.33]),
                self.para("Findings in order of priority", "h2")]

    def more_in_json(self, count: int, what: str) -> Paragraph:
        return self.para(f"{count} more {what} are not listed here. The JSON payload of this scan (--json) holds all "
                         "of them, with the same detail.", "small")

    def detailed_findings(self) -> list[Flowable]:
        shown = self.p.findings[:DETAILED_FINDINGS]
        out = self.h1("Detailed findings",
                      ("Technical detail for each finding" if len(shown) == len(self.p.findings) else
                       f"Technical detail for the first {len(shown)} findings in order of priority")
                      + ": what was found, how it can be abused, the evidence collected and the commands to fix it.")
        out.append(Table(
            [[self.para(
                "<b>Review every command before you run it.</b> These commands change a live tenant and come from a "
                "point-in-time scan: check that they still apply, understand what depends on the identity, and run "
                "them in a change window. Steps that could break a running workload are commented out on purpose: "
                "uncomment them only after the check described above them. A line that ends with \\ continues on the next one, in "
                "bash and zsh.", "cell")]],
            colWidths=[CONTENT_W],
            style=TableStyle([("BACKGROUND", (0, 0), (-1, -1), PANEL), ("BOX", (0, 0), (-1, -1), 0.75, LINE_STRONG),
                              ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                              ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]),
        ))
        out.append(Spacer(1, 12))
        for i, f in enumerate(shown, 1):
            e = self.entities[f.entity_id]
            head = Table(
                [[SeverityChip(f.severity), self.para(f"{i:02d}. {_t(f.title)}", "h3"), self.para(_t(f.rule_id), "monoright")]],
                colWidths=[25 * mm, CONTENT_W - 53 * mm, 28 * mm],
                style=TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                  ("LEFTPADDING", (0, 0), (0, 0), 8), ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                                  ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                                  ("LINEABOVE", (0, 0), (-1, -1), 0.75, LINE), ("LINEBELOW", (0, 0), (-1, -1), 0.75, LINE),
                                  ("LINEBEFORE", (0, 0), (0, 0), 3, SEV_COLOR[f.severity])]),
            )
            ids = f"object {_t(e.entity_id)}" + (f", app {_t(e.app_id)}" if e.app_id else "") + f", finding {f.finding_id[:16]}"
            block: list[Flowable] = [KeepTogether([
                head, Spacer(1, 6), self.para(self.involved(e)), self.para(ids, "mono"),
                self.para("WHAT HAPPENED", "label"), self.para(_t(f.description, MAX_PARAGRAPH)), Spacer(1, 3),
            ])]
            path = self.chain_path(f)
            evidence = {k: v for k, v in f.evidence.items() if k != "steps"} if path else f.evidence
            if evidence:
                lines = _evidence_lines(evidence)
                if len(lines) > EVIDENCE_LINES:
                    lines = lines[:EVIDENCE_LINES] + [f"… {len(lines) - EVIDENCE_LINES} more lines of evidence in the "
                                                      "JSON payload (--json)"]
                block += [self.para(line, "evidencehead" if line.endswith(":</font>") else "evidence") for line in lines]
            why = [self.para("WHY IT IS A RISK", "label"),
                   path or self.para(_t(f.attack_path_context, MAX_PARAGRAPH).replace("\n", "<br/>"))]
            if path:
                why.append(Spacer(1, 5))
            why.append(self.para(f"Category: {CATEGORY_LABEL[f.category]}." + (
                f" OWASP: {_t(', '.join(owasp.label(c) for c in f.owasp))}." if f.owasp else ""), "small"))
            block += why
            block.append(KeepTogether([self.para("HOW TO DECIDE", "label"), *(self.para(t) for t in self.decide(f, e))]))
            # the label is the head of the table: it opens every page the commands reach, with the finding they belong to
            label = (f"HOW TO FIX IT: REVIEW BEFORE RUNNING<font name='{SANS}'>, finding {i:02d}, "
                     f"{_t(e.display_name, 60)}</font>")
            commands = _command_lines(f.remediation_cli)
            code_rows = [[self.para(label, "label")]] + [
                [self.para(_t(line, MAX_PARAGRAPH) or "&nbsp;", "codecomment" if line.startswith("#") else "code")]
                for line in commands]
            block.append(Spacer(1, 6))
            block.append(Table(code_rows, colWidths=[CONTENT_W], repeatRows=1, style=TableStyle([
                ("BACKGROUND", (0, 1), (-1, -1), PANEL),
                ("LEFTPADDING", (0, 0), (-1, 0), 0), ("LEFTPADDING", (0, 1), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
                ("TOPPADDING", (0, 1), (-1, 1), 6), ("BOTTOMPADDING", (0, -1), (-1, -1), 6),
                ("NOSPLIT", (0, 0), (0, min(3, len(code_rows) - 1))),
                # a command never continues on the next page: copying it would pick up the footer in the middle
                *(("NOSPLIT", (0, a), (0, b)) for a, b in _command_spans(commands)),
            ])))
            block.append(Spacer(1, 20))
            out += [CondPageBreak(45 * mm), *block]
        if len(shown) < len(self.p.findings):
            out.append(self.more_in_json(len(self.p.findings) - len(shown), "findings"))
        return out

    def chain_path(self, f: SecurityFinding) -> Optional[Table]:
        """An attack chain drawn step by step, each with the read that proves it. None when the evidence is not in the
        shape the scanner writes, or says something else than the text of the finding: then the text is shown."""
        steps, cut = f.evidence.get("steps"), f.evidence.get("cut_step")
        if f.category is not FindingCategory.ATTACK_CHAIN or not isinstance(steps, list) or not 0 < len(steps) <= 12:
            return None
        for st in steps:
            proofs = st.get("proofs") if isinstance(st, dict) else None
            if (not isinstance(proofs, list) or len(proofs) > 12 or not all(isinstance(x, dict) for x in proofs)
                    or not isinstance(st.get("text"), str)):
                return None
        told = "\n".join(f"{i}. {st['text']}" + (f" (assumes {st['assumption']})" if st.get("assumption") else "")
                         for i, st in enumerate(steps, 1))
        if told != f.attack_path_context:  # the drawing never says less, or something else, than the text
            return None
        rows, style = [], []
        for i, st in enumerate(steps, 1):
            kind = {"door": "WAY IN", "control": "LINK", "goal": "WHERE IT ARRIVES"}.get(str(st.get("kind")), "STEP")
            label = kind + (", NOT PROVEN" if st.get("proven") is not True else "") + (
                f", <font color='{_hex(INK)}'>BREAK IT HERE</font>" if i == cut else "")
            cell = [self.para(label, "cellhead"), self.para(f"<font color='{_hex(INK)}'>{_t(st['text'])}</font>")]
            if st.get("assumption"):
                cell.append(self.para(f"Holds if {_t(st['assumption'])}.", "small"))
            # each proof is a row of its own, so that a long step can continue on the next page
            style += [("TOPPADDING", (0, len(rows)), (-1, len(rows)), 4),
                      ("NOSPLIT", (0, len(rows)), (0, len(rows) + min(1, len(st["proofs"]))))]
            rows.append([self.para(str(i), "cellb"), cell])
            # the call is a paragraph of its own: cut in the middle it would be worth nothing
            rows += [["", [self.para(_t(f"{x.get('source')}, read {_fmt_time(x.get('read_at'))}: {x.get('item')}"), "mono"),
                           *([self.para(_t(again, EVIDENCE_TEXT), "mono")] if (again := _recheck_line(x.get("recheck"))) else [])]]
                     for x in st["proofs"]]
            style.append(("BOTTOMPADDING", (0, len(rows) - 1), (-1, len(rows) - 1), 6))
        return Table(rows, colWidths=[7 * mm, CONTENT_W - 7 * mm], style=TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEAFTER", (0, 0), (0, -1), 1.5, LINE_STRONG),
            ("LEFTPADDING", (0, 0), (0, -1), 0), ("LEFTPADDING", (1, 0), (1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0), *style]))

    def checked(self, cat: FindingCategory) -> str:
        """Whether the checks of a category ran: "all", "some" or "none". A zero is a result only when all did."""
        rules = [r.rule_id for r in RULES if r.category is cat]
        ran = sum(r in self.md.rules_evaluated for r in rules)
        full = ran == len(rules) and all(self.read_in_full(r) for r in RULES if r.category is cat)
        return "all" if full else "some" if ran else "none"

    def read_in_full(self, rule: Rule) -> bool:
        """Whether a rule that ran saw everything it judges: if not, no finding does not mean a pass."""
        if rule.category is FindingCategory.ATTACK_CHAIN:
            return not self.partial - {"ai_accounts", "sponsors", "sign_ins"}
        needs = {"azure": {"azure_role_assignments"}, "ai_accounts": {"ai_accounts"},
                 "federation": {"app_federated_credentials", "mi_federated_credentials"},
                 "signin": {"sign_ins"}, "graph_permissions": {"graph_permissions"}, "directory_roles": {"directory_roles"},
                 "delegated_grants": {"delegated_grants"}}.get(rule.requires or "", set())
        if rule.rule_id == VENDOR_RULE:
            needs = {"resource_permissions", "graph_permissions"}
        elif rule.category in (FindingCategory.AI_AGENT_GOVERNANCE, FindingCategory.EXCESSIVE_GRAPH_PERMISSIONS,
                               FindingCategory.AZURE_RBAC_PRIVILEGE):  # agents hold permissions and roles too
            needs = needs | {"agent_identities"}
        if rule.rule_id == "NHI-AGENT-001":
            needs = needs | {"sponsors"}
        return not self.partial & (needs | {"applications", "service_principals"})

    def owner_cell(self, e: NHIEntity, width: float) -> str:
        if e.is_orphaned:
            return "<b>Nobody</b>"
        if e.owners:
            off = len(_accountable(e)[1])
            return _name_lines(e.owners, width) + (f"<br/><b>{_plural(off, 'account')} disabled</b>" if off else "")
        return _owner_not_read(e) or "None, by design"

    def involved(self, e: NHIEntity) -> str:
        """Who is involved, in one line: the identity, its kind, who answers for it, its last sign-in."""
        active, off, things = _accountable(e)
        if not e.is_orphaned and (active or off or things):
            owner = f"owner <b>{_t(_names([*active, *(f'{n} (account disabled)' for n in off), *things]))}</b>"
        else:
            owner = "<b>no owner</b>" if e.is_orphaned else (_owner_not_read(e) or "no owner by design").lower()
        seen = {"seen": f"last sign-in {_date(e.last_sign_in)}", "never": "no sign-in recorded",
                "elsewhere": "no service principal in this tenant", "not_read": "sign-ins not read"}[self.activity(e)]
        if self.doubt(e):
            seen += ", a date that cannot be right"
        if e.entity_type is EntityType.API_KEY:
            seen = "key use not read"
        return f"<b>{_t(e.display_name)}</b>, {TYPE_NOUN[e.entity_type]}, {owner}, {seen}" + (
            "." if e.is_enabled else ", <b>disabled</b>.")

    def activity(self, e: NHIEntity) -> str:
        """What is known of its sign-ins: "seen", "never", "elsewhere" (they happen in other tenants) or "not_read"."""
        if e.entity_type is EntityType.APP_REGISTRATION and not e.raw_metadata.get("service_principal_id"):
            return "not_read" if e.raw_metadata.get("service_principal_unknown") else "elsewhere"
        # the sign-in report is keyed by application: without an app id there is nothing to look up
        if not self.signins_known or e.entity_type is EntityType.API_KEY or not e.app_id:
            return "not_read"
        if self.undated(e):
            return "not_read"
        return "seen" if e.last_sign_in else "never"

    def undated(self, e: NHIEntity) -> bool:
        """The report was read and lists this identity, without a date that can be read."""
        return bool(self.signins_known and e.app_id and e.last_sign_in is None and e.record
                    and e.record.activity.status is SectionStatus.NOT_READ)

    def doubt(self, e: NHIEntity) -> Optional[str]:
        """Why its last sign-in cannot be right. One of the last week still says that something uses it, whatever the
        creation date says."""
        if self.activity(e) != "seen":
            return None
        why, now = sign_in_doubt(e.last_sign_in, e.created_datetime, self.md.scan_timestamp), self.md.scan_timestamp
        return None if why == "before_creation" and (now - e.last_sign_in).days < 7 else why

    def last_seen(self, e: NHIEntity) -> str:
        seen = _date(e.last_sign_in) + (" (unreliable)" if self.doubt(e) else "")
        return {"seen": seen, "never": "Never", "elsewhere": "n/a", "not_read": "Not read"}[self.activity(e)]

    def who_decides(self, e: NHIEntity) -> str:
        active, off, things = _accountable(e)
        if active:
            return f"Decide with {_t(_names(active))}." + (
                f" The account of {_t(_names(off))} is disabled." if off else "")
        if off:
            return ("The account of every recorded owner is disabled: name a person who answers for this identity "
                    "before you change it.")
        if things:
            return (f"No person answers for this identity, only {_t(_names(things))}: name a person who does before "
                    "you change it.")
        if e.is_orphaned:
            return "Nobody answers for this identity: name a person who does before you change it."
        raw = e.raw_metadata
        if raw.get("sponsors_unknown") is True:
            return "Its sponsors were not read: find out who answers for it before you change it."
        if raw.get("owners_unknown") is True:
            return "Its app registration could not be read, and its owners with it: find out who answers for it before you change it."
        if raw.get("is_microsoft_first_party") is True and raw.get("servicePrincipalType") != "ManagedIdentity":
            return "This is a Microsoft service, with no owner here: decide with whoever administers the tenant."
        if raw.get("is_external_app") is True and raw.get("servicePrincipalType") != "ManagedIdentity":
            return "Its owners are in the publisher's tenant: decide with whoever uses this app here."
        return "It has no owner by design: decide with whoever runs the Azure resource it belongs to."

    def before_changing(self, e: NHIEntity) -> Optional[str]:
        """What stops working, from the last sign-in that was read. Never "disable it" where that would break something
        or cannot be done."""
        if e.record is None or e.raw_metadata.get("is_microsoft_first_party") is True:
            return None  # a Microsoft service stays on: what has to go is in the recommendation of the rule
        if e.entity_type is EntityType.API_KEY:
            return "Key use was not read: find what calls this account before you change it." if e.is_enabled else None
        activity, doubt, on, now = self.activity(e), self.doubt(e), _date(e.last_sign_in), self.md.scan_timestamp
        managed = e.raw_metadata.get("servicePrincipalType") == "ManagedIdentity"
        elsewhere = (e.record.profile.sign_in_audience or "") not in ("", "AzureADMyOrg")
        days = max((now - e.last_sign_in).days, 0) if e.last_sign_in and not doubt else None
        created = creation_date(e.created_datetime, now)
        age = max((now - created).days, 0) if created else None
        if not e.is_enabled:  # deleting cannot be undone for long: never on what is not known
            off = "It is already disabled"
            if managed:
                return f"{off}: check with whoever runs the Azure resource before you clean up."
            if activity == "elsewhere" or elsewhere:
                return (f"{off} in this tenant, but the app accepts other tenants and its sign-ins there cannot be seen "
                        "from here: ask whoever runs it before you delete the app.")
            if audience_not_read(e):
                return (f"{off} in this tenant, but which tenants the app accepts was not read: ask whoever runs it before "
                        "you delete the app.")
            if activity == "not_read" or doubt:
                what = "the date of its last sign-in cannot be right" if doubt else (
                    "the date of its last sign-in was not read" if self.undated(e) else "sign-ins were not read")
                return f"{off}, but {what}: it may have been in use until recently. Ask before you clean up."
            if days is not None and days < self.dormant_days:
                return (f"{off}, but its last sign-in was on {on}, {_plural(days, 'day')} before the scan: make sure "
                        "nothing stopped working before you clean up.")
            if days is None and (age is None or age < self.dormant_days):
                why = "its creation date was not read or cannot be right" if age is None else f"it was created {_plural(age, 'day')} before the scan"
                return f"{off} and never signed in, but {why}: it may be waiting to start. Ask before you clean up."
            if days is None and self.nameless:
                return (f"{off} and no sign-in is recorded, but the sign-in report has rows that name no application: it may "
                        "have been in use. Ask before you clean up.")
            return f"{off}: make sure nobody plans to enable it again, then clean up."
        if activity == "elsewhere":
            return "It has no service principal in this tenant: sign-ins in other tenants cannot be seen from here."
        if self.undated(e):
            return ("Entra lists this application without a sign-in date that can be read: whether and when it was used is "
                    "not known. Ask before you change it.")
        if activity == "not_read":
            return "Sign-ins were not read, so nothing here says whether a workload uses it: ask before you change it."
        if doubt:
            why = {"impossible": "is not a possible date", "after_scan": "is later than the scan",
                   "before_creation": f"is earlier than its creation ({_date(created)})"}[doubt]
            return f"Its last sign-in ({on}) {why}: do not rely on that date, ask before you change it."
        if days is None or days >= self.dormant_days:  # the silence means nothing for what the dormancy rules skip
            quiet = "No sign-in is recorded in this tenant" if days is None else f"No sign-in in the {days} days before the scan"
            if managed:
                return f"{quiet}: check with whoever runs the Azure resource before you change it."
            if elsewhere:
                return (f"{quiet}, but the app accepts other tenants and its sign-ins there cannot be seen from here: ask "
                        "whoever runs it before you change it.")
            if audience_not_read(e):
                return (f"{quiet}, but which tenants the app accepts was not read: it may sign in elsewhere. Ask whoever "
                        "runs it before you change it.")
        if days is None:  # never used means little for an identity that is, or may be, new
            if age is None:
                return (f"{quiet}, and its creation date was not read or cannot be right: it may be new. Ask whoever "
                        "created it before you change it.")
            if age < self.dormant_days:
                return (f"{quiet}, but it was created on {_date(created)}, {_plural(age, 'day')} before the scan: it may "
                        "not have started working yet. Ask whoever created it before you change it.")
            if self.nameless:
                return (f"{quiet}, but the sign-in report has rows that name no application: it may have signed in. Ask "
                        "before you change it.")
            return (f"{quiet} in the {age} days since it was created: check with whoever created it, then disable it "
                    "first.")
        if days < 7:
            when = "in the week before the scan" if e.last_sign_in <= now else "at the time of the scan"
            return f"Last sign-in {on}, {when}: something uses it. Find that workload first."
        if days < self.dormant_days:
            return (f"Last sign-in {on}, {_plural(days, 'day')} before the scan: it may be a monthly or quarterly job. Ask "
                    "before you change it.")
        return f"{quiet}: disable it first, wait a week, then clean up."

    def decide(self, f: SecurityFinding, e: NHIEntity) -> list[str]:
        """What to settle before running anything, from the data read and the rule."""
        out = [self.who_decides(e), self.before_changing(e)]
        rule = self.rules.get(f.rule_id)
        if rule:
            out.append(f"Recommended: {_t(rule.action[:1].lower() + rule.action[1:])}.")
        out.append(f"Priority {PRIORITY[f.severity]}, {PRIORITY_HINT[f.severity].lower()}.")
        return [x for x in out if x]

    def vendors(self) -> list[Flowable]:
        vendors = vendor_view(self.p)
        if not vendors:
            return []
        out = self.h1(
            "Third-party apps by vendor",
            "Apps published by other organizations, grouped by the tenant that holds their credentials. Those "
            "credentials cannot be seen or rotated from here: if a vendor is breached, everything in its group is "
            "exposed at once.")
        out += [self.para(_t(summary_line(vendors) or "")), Spacer(1, 8)]
        w = CONTENT_W
        widths = [w * 0.24, w * 0.15, w * 0.39, w * 0.22]
        rows: list[list[Any]] = []
        header_rows: list[int] = []
        listed = apps_listed = 0
        for v in vendors:
            if apps_listed and apps_listed + len(v.apps) > VENDOR_APP_ROWS:
                break
            listed += 1
            apps_listed += len(v.apps)
            header_rows.append(len(rows) + 1)
            rows.append([self.para(self._vendor_label(v), "cell"), "", "", SeverityChip(v.worst) if v.worst else ""])
            for a in v.apps:
                e = a.entity
                status = self.status_cell(e)
                if a.permissions is None:
                    perms = "Not read in this scan"
                elif not a.permissions:
                    perms = f"<font color='{_hex(MUTED)}'>None {'tenant-wide' if a.all_apis_read else 'on Microsoft Graph'}</font>"
                else:
                    shown = sorted(a.permissions, key=lambda p: (-p.severity.rank, not p.write))[:PERMISSION_ROWS]
                    perms = "<br/>".join(
                        f"<font name='{MONO}' size=7 color='{_hex(INK if p.write else MUTED)}'>{_t(p.permission, 80)}</font>"
                        + (" <b>(write)</b>" if p.write else "") + f" <font size=7 color='{_hex(MUTED)}'>{_t(p.api, 60)}</font>"
                        for p in shown)
                    if len(shown) < len(a.permissions):
                        perms += f"<br/>and {len(a.permissions) - len(shown)} more in the JSON payload (--json)"
                if a.permissions is not None and not a.all_apis_read:
                    perms += "<br/>Exchange or SharePoint not read"
                consents = ("Not read" if not a.delegated_read else "None" if not a.delegated_scopes else
                            f"{a.delegated_scopes} scope(s)" + ("<br/>for all users" if a.delegated_all_users else ""))
                named = list(dict.fromkeys(p.permission for p in a.consented))
                if a.delegated_all_users and not a.consents_judged:
                    consents += "<br/>Not judged in this scan"
                if named:
                    consents += "<br/>" + "<br/>".join(f"<font name='{MONO}' size=7>{_t(n, 60)}</font>" for n in named[:PERMISSION_ROWS])
                    if len(named) > PERMISSION_ROWS:
                        consents += f"<br/>and {len(named) - PERMISSION_ROWS} more"
                rows.append([self.para(self.entity_label(e), "cell"), self.para(status, "cell"),
                             self.para(perms, "cell"), self.para(consents, "cell")])
        style = [s for r in header_rows for s in (
            ("SPAN", (0, r), (2, r)), ("BACKGROUND", (0, r), (-1, r), PANEL),
            ("LINEABOVE", (0, r), (-1, r), 0.75, LINE_STRONG))]
        out.append(self.data_table(["Vendor / app", "Status", "Tenant-wide application permissions",
                                    "Delegated consents"], rows, widths, extra_style=style))
        if listed < len(vendors):
            rest = vendors[listed:]
            out.append(self.more_in_json(len(rest), f"vendors, with {sum(len(v.apps) for v in rest)} apps,"))
        out += [Spacer(1, 6), self.para(
            "Application permissions are read on Microsoft Graph, Exchange Online and SharePoint Online. Write "
            "permissions can change data or send mail on behalf of the organization. Delegated consents act as the "
            "user who signs in, within that user's own access: the ones named were consented for every user and open "
            "data or power.", "small")]
        return out

    def _vendor_label(self, v: Vendor) -> str:
        name = ", ".join(v.publishers) or "No verified publisher"
        return (f"<b>{_t(name)}</b>, {len(v.apps)} app(s)<br/>"
                f"<font name='{MONO}' size=7 color='{_hex(MUTED)}'>Publisher tenant {_t(v.tenant_id)}</font>")

    def inventory(self) -> list[Flowable]:
        entities = self.p.entities
        if len(entities) > INVENTORY_ROWS:
            exposure = {e.entity_id: sum(SEV_WEIGHT[f.severity] for f in self.by_entity.get(e.entity_id, []))
                        for e in entities}
            entities = sorted(entities, key=lambda e: -exposure[e.entity_id])[:INVENTORY_ROWS]
            subtitle = (f"The {len(entities)} most exposed of the {len(self.p.entities)} identities in scope, as "
                        "observed at scan time. The JSON payload of this scan (--json) lists every one.")
        else:
            subtitle = f"All {len(entities)} identities in scope, as observed at scan time."
        out = self.h1("Non-human identity inventory", subtitle)
        rows = []
        for e in entities:
            fs = self.by_entity.get(e.entity_id, [])
            worst = self.worst(fs)
            rows.append([
                self.para(f"<font color='{_hex(INK)}'>{_t(e.display_name)}</font><br/><font name='{MONO}' size=7 color='{_hex(MUTED)}'>"
                          f"{_t(e.app_id or e.entity_id, 200)}</font>", "cell"),
                self.para(TYPE_LABEL[e.entity_type], "cell"),
                self.para(self.owner_cell(e, CONTENT_W * 0.20 - 11), "cell"),
                self.para(f"<font size=7>{'<br/>'.join(map(_t, _access_lines(e, self.md.scan_timestamp, "azure_role_assignments" in self.partial)))}</font>",
                          "cell"),
                self.para(self.status_cell(e), "cell"),
                [self.para(str(len(fs)), "cell"), *([SeverityChip(worst)] if worst else [])],
            ])
        w = CONTENT_W
        out.append(self.data_table(["Identity", "Type", "Owner(s)", "Access & credentials", "Status", "Findings"], rows,
                                   [w * n for n in (0.24, 0.115, 0.20, 0.18, 0.13, 0.135)]))
        return out

    def status_cell(self, e: NHIEntity) -> str:
        read = e.raw_metadata.get("enabled_read", True) and e.raw_metadata.get("local_auth_read", True)
        status = "<b>Disabled</b>" if not e.is_enabled else "Enabled" if read else "Perhaps disabled: not read"
        return f"{status}<br/>Last sign-in {self.last_seen(e)}"

    def methodology(self) -> list[Flowable]:
        md = self.md
        out = self.h1("Methodology & coverage", "How the data was collected, which checks ran and how to read the score.")
        out.append(self.para("Approach", "h2"))
        out.append(self.para(
            "zetah-scanner performs a <b>read-only</b> collection through Microsoft Graph and Azure Resource "
            "Manager. No configuration is changed and no credential values are read: only credential metadata "
            "(identifiers, display names, validity dates). Each rule emits at most one finding per identity, "
            "aggregating every instance it found into the evidence, so the finding ID stays stable across scans."
        ))

        out.append(self.para("Data sources", "h2"))
        ok = "<b>Collected</b>"
        ko = f"<font color='{_hex(MUTED)}'>Not read</font>"
        src_rows = [
            [self.para("Microsoft Graph: directory", "cellb"),
             self.para("App registrations, service principals, owners, credential metadata", "cell"),
             self.para(ok, "cell")],
            [self.para("Microsoft Graph: permissions", "cellb"),
             self.para("Application permissions on Microsoft Graph", "cell"),
             self.para(ko if not self.permissions_known else "Partly read" if "graph_permissions" in self.partial else ok, "cell")],
            [self.para("Microsoft Graph: consents", "cellb"),
             self.para("Delegated permissions consented to client apps, for all users or per user", "cell"),
             self.para(ko if not self.consents_known else "Partly read" if "delegated_grants" in self.partial else ok, "cell")],
            [self.para("Microsoft Graph: roles", "cellb"),
             self.para("Entra directory role assignments, directly to service principals", "cell"),
             self.para(ko if not self.roles_known else "Partly read" if "directory_roles" in self.partial else ok, "cell")],
            [self.para("Microsoft Graph: sign-in activity", "cellb"),
             self.para("Last sign-in per service principal (servicePrincipalSignInActivities; requires "
                       "AuditLog.Read.All and Entra ID P1)", "cell"),
             self.para(ko if not self.signins_known else "Partly read" if "sign_ins" in self.partial else ok, "cell")],
            [self.para("Azure Resource Manager", "cellb"),
             self.para("Role assignments to service principals and managed identities, in the subscriptions the scanner's "
                       "account can see",
                       "cell"), self.para(ko if not self.azure_known else "Partly read"
                                         if "azure_role_assignments" in self.partial else ok, "cell")],
        ]
        w = CONTENT_W
        out.append(self.data_table(["Source", "What it provides", "Status"], src_rows, [w * 0.28, w * 0.54, w * 0.18]))
        if md.collection_warnings:
            out.append(self.para("Collection warnings", "h2"))
            for warn in md.collection_warnings:
                out.append(self.para(f"• {_t(warn)}", "bullet"))

        out.append(self.para("Checks performed", "h2"))
        evaluated = set(md.rules_evaluated)
        hits = Counter(f.rule_id for f in self.p.findings)
        rule_rows = []
        for r in RULES:
            if r.rule_id in evaluated:
                status = (f"<b>{_plural(hits[r.rule_id], 'finding')}</b>" if hits[r.rule_id]
                          else f"<font color='{_hex(MUTED)}'>None found, not all read</font>"
                          if not self.read_in_full(r)
                          else "Pass")
            else:
                # another rule ran on the same data: it was there, and this one was not
                newer = any(o.rule_id in evaluated for o in RULES if o.requires == r.requires)
                why = "Skipped: not in the version that made this scan" if newer else REQUIREMENT_LABEL.get(r.requires or "", "Skipped")
                status = f"<font color='{_hex(MUTED)}'>{_t(why)}</font>"
            rule_rows.append([
                self.para(_t(r.rule_id), "mono"), self.para(CATEGORY_LABEL[r.category], "cell"),
                self.para(_t(r.title), "cell"),
                self.para("<br/>".join(_t(c) for c in r.owasp) if r.owasp else f"<font color='{_hex(MUTED)}'>None</font>", "cell"),
                self.para(status, "cell"),
            ])
        out.append(self.data_table(["Rule", "Category", "Check", "OWASP", "Result"], rule_rows,
                                   [w * 0.16, w * 0.21, w * 0.29, w * 0.14, w * 0.20]))
        out.append(Spacer(1, 5))
        out.append(self.para(
            f"OWASP codes refer to the <link href='{owasp.NHI_URL}' color='{_hex(INK)}'>{owasp.NHI_LIST}</link> "
            f"(NHI1 to NHI10) and the <link href='{owasp.ASI_URL}' color='{_hex(INK)}'>{owasp.ASI_LIST}</link> "
            "(ASI01 to ASI10). A check names an entry only when each of its findings is an instance of that risk; "
            "agentic entries are named only by checks on AI agents and AI accounts. None means that no entry "
            "describes the risk, not that the check is less important.", "small"))

        out.append(self.para("Hygiene score", "h2"))
        caps = ", ".join(f"{sev.value.lower()} up to {int(cap)}" for sev, (_each, cap) in SCORE_PENALTIES.items())
        out.append(self.para(
            "The score starts at 100. Each severity removes points with diminishing returns, up to a cap "
            f"({caps} points), so a tenant with many issues is not simply stuck at zero and fixing them raises "
            "the score. The score is a whole number: with many findings of the same severity, several fixes may "
            "be needed before it moves by one point, and the finding counts in this report are the exact measure "
            f"of progress. Any open critical finding caps the score at {CRITICAL_CEILING}. Bands: 80-100 <b>Good</b>, "
            "50-79 <b>Needs attention</b>, 0-49 <b>At risk</b>."
        ))
        out.append(self.para("Severity and priority", "h2"))
        sev_rows = [
            [SeverityChip(Severity.CRITICAL), self.para("P1, immediately", "cellb"),
             self.para("Direct path to tenant or Azure takeover, data exfiltration by an AI agent, or a likely "
                       "persistence mechanism.", "cell")],
            [SeverityChip(Severity.HIGH), self.para("P2, within 30 days", "cellb"),
             self.para("Tenant-wide data access, privileged roles, or weaknesses on privileged identities.", "cell")],
            [SeverityChip(Severity.MEDIUM), self.para("P3, within 90 days", "cellb"),
             self.para("Hygiene gaps that enlarge the attack surface or slow incident response.", "cell")],
            [SeverityChip(Severity.LOW), self.para("P4, next review", "cellb"),
             self.para("Housekeeping and operational risk.", "cell")],
        ]
        out.append(self.data_table(["Severity", "Priority", "Meaning"], sev_rows, [w * 0.17, w * 0.23, w * 0.60]))
        out.append(self.para("Limitations", "h2"))
        for text in (
            "This is a point-in-time assessment; identities and permissions change continuously.",
            "A clean result covers only the checks listed in this report: it does not prove that an identity is "
            "harmless.",
            "Application permissions are evaluated on Microsoft Graph for every identity, and on Exchange Online "
            "and SharePoint Online for third-party apps (NHI-PERM-004) and as the end of an attack chain. Permissions on "
            "other APIs are not read. Azure is read only in the subscriptions the scanner's account can see.",
            "Entra roles held through role-assignable groups, Azure roles held through groups, and custom Azure "
            "roles equivalent to Owner or Contributor are not evaluated.",
            "AI agents are recognised from Entra Agent ID objects, agent tags and naming patterns. Naming-based "
            "classification is heuristic: generic names such as 'agent' or 'bot' count only next to an AI term, so "
            "unlabelled agents may be missing. The matched signals are recorded for every agent.",
            "An app registration and its service principal are separate objects in Entra and are listed as two "
            "identities, so identity counts are higher than the number of applications.",
            "Delegated permissions are read as consents in this tenant. They act within each user's own access, "
            "which is not evaluated. The checks judge the consents of AI agents, and those of third-party apps for every user.",
            "Federated credentials are judged for GitHub Actions only. An issuer that imitates GitHub's is recognised "
            "when it starts exactly like it, not when it is misspelled, and whether the GitHub organization in a trust, "
            "or the enterprise its issuer names, is yours is not checked. Branch and environment protection rules live in "
            "GitHub and are not read, so a credential bound to an environment is flagged for review. Flexible "
            "credentials are read through Graph v1.0, which does not return their matching expression.",
            "Azure AI account keys are judged by whether they are accepted, not by their age or use. Who can list "
            "them is computed from built-in roles only.",
            "Conditional Access for workload identities and activity inside other tenants are out of scope for this "
            "version.",
            "Sign-in activity is recorded per application, not per credential, and only covers sign-ins into this "
            "tenant; multi-tenant apps are excluded from dormancy checks for that reason.",
            "Only the Microsoft global cloud is supported.",
        ):
            out.append(self.para(f"• {_t(text)}", "bullet"))
        out.append(Spacer(1, 10))
        out.append(self.para(
            f"Generated by zetah-scanner {__version__} on {_date(self.generated, with_time=True)}, "
            f"scan {md.scan_id}", "tiny"))
        return out

    # ---- assembly ---------------------------------------------------------- #

    def build(self, path: Path) -> None:
        doc = _Doc(
            str(path), pagesize=A4,
            leftMargin=MARGIN, rightMargin=MARGIN, topMargin=18 * mm, bottomMargin=18 * mm,
            title=f"NHI Security Assessment - {_plain(self.org)}",
            author="zetah-scanner (Zetah)",
            subject=f"Non-human identity security assessment, scan {self.md.scan_id}",
            creator=f"zetah-scanner {__version__}",
        )
        frame = Frame(MARGIN, 18 * mm, CONTENT_W, PAGE_H - 36 * mm, id="body",
                      leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        doc.addPageTemplates([
            PageTemplate(id="cover", frames=[frame], onPage=self.draw_cover),
            PageTemplate(id="body", frames=[frame]),
        ])
        story: list[Flowable] = [NextPageTemplate("body"), Spacer(1, 1), PageBreak()]
        for section in (self.executive_summary, self.agent_id_readiness, self.risk_overview, self.remediation_plan,
                        self.detailed_findings, self.vendors, self.inventory, self.methodology):
            part = section()
            if part:
                story += part
                story.append(PageBreak())
        story.pop()
        doc.build(story, canvasmaker=functools.partial(_NumberedCanvas, decorate=self.decorate))


def write_pdf_report(payload: ZetahScanPayload, path: Path, org_name: Optional[str] = None,
                     dormant_days: int = RuleConfig.dormant_days) -> Path:
    _Report(payload, org_name or payload.metadata.tenant_id, dormant_days).build(path)
    return path
