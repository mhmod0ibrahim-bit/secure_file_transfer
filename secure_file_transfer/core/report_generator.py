"""
PDF Report Generator
Produces professional audit + operation reports using reportlab
"""

from pathlib import Path
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether,
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT

REPORTS_DIR = Path.home() / "SecureTransfer" / "Reports"

# ── Colour palette (matches app dark theme) ───────────────────────────────────
C_BG        = colors.HexColor("#0f172a")
C_ACCENT    = colors.HexColor("#60a5fa")
C_GREEN     = colors.HexColor("#4ade80")
C_RED       = colors.HexColor("#f87171")
C_ORANGE    = colors.HexColor("#fb923c")
C_YELLOW    = colors.HexColor("#fbbf24")
C_MUTED     = colors.HexColor("#94a3b8")
C_ROW_ODD   = colors.HexColor("#1e293b")
C_ROW_EVEN  = colors.HexColor("#0f172a")
C_HEADER_BG = colors.HexColor("#1e40af")
C_WHITE     = colors.white
C_BLACK     = colors.black


SEV_COLOR = {
    "critical": C_RED,
    "high":     C_ORANGE,
    "medium":   C_YELLOW,
    "low":      C_ACCENT,
    "info":     C_MUTED,
    "clean":    C_GREEN,
}


def _sev_color(sev: str):
    return SEV_COLOR.get(str(sev).lower(), C_MUTED)


def _styles():
    base = getSampleStyleSheet()
    custom = {}

    custom["Title"] = ParagraphStyle(
        "ReportTitle", parent=base["Title"],
        fontSize=22, textColor=C_WHITE, backColor=C_BG,
        alignment=TA_LEFT, spaceAfter=4,
    )
    custom["Subtitle"] = ParagraphStyle(
        "Subtitle", parent=base["Normal"],
        fontSize=10, textColor=C_MUTED,
        spaceAfter=14,
    )
    custom["SectionHeader"] = ParagraphStyle(
        "SectionHeader", parent=base["Heading1"],
        fontSize=13, textColor=C_ACCENT,
        spaceBefore=14, spaceAfter=6,
        borderPad=4,
    )
    custom["BodyText"] = ParagraphStyle(
        "BodyText", parent=base["Normal"],
        fontSize=9, textColor=C_WHITE,
        leading=14,
    )
    custom["SmallMuted"] = ParagraphStyle(
        "SmallMuted", parent=base["Normal"],
        fontSize=8, textColor=C_MUTED,
    )
    custom["StatLabel"] = ParagraphStyle(
        "StatLabel", parent=base["Normal"],
        fontSize=10, textColor=C_MUTED, alignment=TA_CENTER,
    )
    custom["StatValue"] = ParagraphStyle(
        "StatValue", parent=base["Normal"],
        fontSize=22, textColor=C_ACCENT, alignment=TA_CENTER,
        fontName="Helvetica-Bold",
    )
    return custom


def _header_footer(canvas, doc):
    """Draw fixed header/footer on every page."""
    w, h = A4
    canvas.saveState()

    # Header bar
    canvas.setFillColor(C_BG)
    canvas.rect(0, h - 28*mm, w, 28*mm, fill=1, stroke=0)
    canvas.setFillColor(C_ACCENT)
    canvas.setFont("Helvetica-Bold", 14)
    canvas.drawString(20*mm, h - 16*mm, "Secure Transfer")
    canvas.setFillColor(C_MUTED)
    canvas.setFont("Helvetica", 9)
    canvas.drawRightString(w - 20*mm, h - 16*mm, f"Generated: {datetime.now():%Y-%m-%d %H:%M}")

    # Footer
    canvas.setFillColor(C_BG)
    canvas.rect(0, 0, w, 12*mm, fill=1, stroke=0)
    canvas.setFillColor(C_MUTED)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(20*mm, 4*mm, "CONFIDENTIAL — Internal Use Only")
    canvas.drawRightString(w - 20*mm, 4*mm, f"Page {doc.page}")

    canvas.restoreState()


def _stat_table(stats: dict) -> Table:
    """4-column stat summary block."""
    labels = ["Encrypted", "Decrypted", "DLP Blocks", "Total Events"]
    values = [
        str(stats.get("encrypted",  0)),
        str(stats.get("decrypted",  0)),
        str(stats.get("dlp_blocks", 0)),
        str(stats.get("total",      0)),
    ]
    styles = _styles()

    header_cells = [Paragraph(l, styles["StatLabel"]) for l in labels]
    value_cells  = [Paragraph(v, styles["StatValue"]) for v in values]

    t = Table([header_cells, value_cells], colWidths=[40*mm]*4, rowHeights=[10*mm, 18*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), C_ROW_ODD),
        ("GRID",       (0,0), (-1,-1), 0.5, colors.HexColor("#334155")),
        ("VALIGN",     (0,0), (-1,-1), "MIDDLE"),
        ("ALIGN",      (0,0), (-1,-1), "CENTER"),
        ("TOPPADDING", (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1), 4),
    ]))
    return t


def _audit_table(rows: list[dict]) -> Table:
    col_headers = ["Timestamp", "Event", "File", "Severity", "Description"]
    col_widths  = [36*mm, 28*mm, 34*mm, 20*mm, 52*mm]
    styles = _styles()

    header_row = [
        Paragraph(f"<b>{h}</b>", ParagraphStyle("H", parent=styles["BodyText"],
                  textColor=C_WHITE, fontSize=8, fontName="Helvetica-Bold"))
        for h in col_headers
    ]
    data = [header_row]

    for i, row in enumerate(rows[:200]):
        sev = str(row.get("severity", "info")).lower()
        sc  = _sev_color(sev)
        bg  = C_ROW_ODD if i % 2 == 0 else C_ROW_EVEN
        cells = []
        for key in ["timestamp", "event", "file_name", "severity", "description"]:
            val = str(row.get(key, ""))[:60]
            col = sc if key == "severity" else C_WHITE
            cells.append(Paragraph(val, ParagraphStyle(
                "Cell", parent=styles["SmallMuted"], textColor=col, fontSize=7.5,
            )))
        data.append(cells)

    t = Table(data, colWidths=col_widths, repeatRows=1)
    style_cmds = [
        ("BACKGROUND",    (0,0), (-1,0),  C_HEADER_BG),
        ("GRID",          (0,0), (-1,-1), 0.4, colors.HexColor("#334155")),
        ("VALIGN",        (0,0), (-1,-1), "TOP"),
        ("TOPPADDING",    (0,0), (-1,-1), 3),
        ("BOTTOMPADDING", (0,0), (-1,-1), 3),
        ("LEFTPADDING",   (0,0), (-1,-1), 4),
    ]
    for i in range(1, len(data)):
        bg = C_ROW_ODD if i % 2 == 1 else C_ROW_EVEN
        style_cmds.append(("BACKGROUND", (0,i), (-1,i), bg))
    t.setStyle(TableStyle(style_cmds))
    return t


def _dlp_table(rows: list[dict]) -> Table:
    col_headers = ["Timestamp", "File", "Rule", "Severity", "Action", "Description"]
    col_widths  = [32*mm, 30*mm, 28*mm, 20*mm, 18*mm, 42*mm]
    styles = _styles()

    header_row = [
        Paragraph(f"<b>{h}</b>", ParagraphStyle("H", parent=styles["BodyText"],
                  textColor=C_WHITE, fontSize=8, fontName="Helvetica-Bold"))
        for h in col_headers
    ]
    data = [header_row]

    for i, row in enumerate(rows[:100]):
        sev = str(row.get("severity","info")).lower()
        act = str(row.get("action","")).lower()
        sc  = _sev_color(sev)
        ac  = C_RED if act == "block" else C_YELLOW
        bg  = C_ROW_ODD if i % 2 == 0 else C_ROW_EVEN
        cells = []
        for key in ["timestamp","file_name","rule","severity","action","description"]:
            val = str(row.get(key,""))[:50]
            if key == "severity":  col = sc
            elif key == "action":  col = ac
            else:                  col = C_WHITE
            cells.append(Paragraph(val, ParagraphStyle(
                "Cell2", parent=styles["SmallMuted"], textColor=col, fontSize=7.5,
            )))
        data.append(cells)

    t = Table(data, colWidths=col_widths, repeatRows=1)
    cmds = [
        ("BACKGROUND",    (0,0), (-1,0),  C_HEADER_BG),
        ("GRID",          (0,0), (-1,-1), 0.4, colors.HexColor("#334155")),
        ("VALIGN",        (0,0), (-1,-1), "TOP"),
        ("TOPPADDING",    (0,0), (-1,-1), 3),
        ("BOTTOMPADDING", (0,0), (-1,-1), 3),
        ("LEFTPADDING",   (0,0), (-1,-1), 4),
    ]
    for i in range(1, len(data)):
        bg = C_ROW_ODD if i % 2 == 1 else C_ROW_EVEN
        cmds.append(("BACKGROUND", (0,i), (-1,i), bg))
    t.setStyle(TableStyle(cmds))
    return t


def generate_report(db, report_type: str = "full") -> str:
    """
    Generate a PDF report.
    report_type: 'full' | 'audit' | 'dlp' | 'operations'
    Returns path to saved PDF.
    """
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = REPORTS_DIR / f"SecureTransfer_Report_{report_type}_{ts}.pdf"

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        leftMargin=20*mm, rightMargin=20*mm,
        topMargin=32*mm,  bottomMargin=16*mm,
        title="Secure Transfer Report",
        author="Secure Transfer System",
    )

    styles = _styles()
    story  = []

    # ── Cover / Title ─────────────────────────────────────────────────
    story.append(Spacer(1, 6*mm))
    type_labels = {
        "full":       "Full System Report",
        "audit":      "Audit Log Report",
        "dlp":        "DLP Events Report",
        "operations": "Operations Log Report",
    }
    story.append(Paragraph("Secure Transfer", styles["Title"]))
    story.append(Paragraph(type_labels.get(report_type, "Report"), styles["Subtitle"]))
    story.append(Paragraph(
        f"Report generated: {datetime.now():%A, %B %d, %Y at %H:%M:%S}  |  "
        f"Classification: CONFIDENTIAL",
        styles["SmallMuted"]
    ))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=10))

    # ── Statistics Summary ────────────────────────────────────────────
    stats = db.stats()
    story.append(Paragraph("System Statistics", styles["SectionHeader"]))
    story.append(_stat_table(stats))
    story.append(Spacer(1, 6*mm))

    # ── Audit Log ─────────────────────────────────────────────────────
    if report_type in ("full", "audit", "operations"):
        audit_rows = db.get_logs(limit=200)
        story.append(Paragraph(
            f"Audit Log  ({len(audit_rows)} most recent events)",
            styles["SectionHeader"]
        ))
        if audit_rows:
            story.append(_audit_table(audit_rows))
        else:
            story.append(Paragraph("No audit events recorded.", styles["BodyText"]))
        story.append(Spacer(1, 8*mm))

    # ── DLP Events ────────────────────────────────────────────────────
    if report_type in ("full", "dlp"):
        dlp_rows = db.get_dlp_events(limit=100)
        story.append(PageBreak())
        story.append(Paragraph(
            f"DLP Violation Events  ({len(dlp_rows)} events)",
            styles["SectionHeader"]
        ))
        if dlp_rows:
            story.append(_dlp_table(dlp_rows))
        else:
            story.append(Paragraph("No DLP violations recorded.", styles["BodyText"]))
        story.append(Spacer(1, 8*mm))

    # ── Summary / Footer note ─────────────────────────────────────────
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_MUTED, spaceAfter=6))
    story.append(Paragraph(
        "This report was automatically generated by Secure Transfer. "
        "All encryption operations use AES-256-GCM with PBKDF2-HMAC-SHA256 key derivation "
        "(200,000 iterations). Data is stored locally and never transmitted to external servers.",
        styles["SmallMuted"]
    ))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return str(out_path)
