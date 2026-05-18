from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.scan import Scan


def build_scan_pdf(scan: Scan) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, title=f"SecuScan AI report - {scan.name}")
    styles = getSampleStyleSheet()
    results = scan.results or {}
    summary = results.get("summary", {}) if isinstance(results, dict) else {}
    findings = _findings(results)

    story = [
        Paragraph("SecuScan AI Security Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"<b>Target:</b> {escape(scan.target)}", styles["BodyText"]),
        Paragraph(f"<b>Status:</b> {escape(str(scan.status))}", styles["BodyText"]),
        Paragraph(f"<b>Score:</b> {scan.score or 'N/A'} / 100", styles["BodyText"]),
        Paragraph(f"<b>Grade:</b> {scan.grade or 'N/A'}", styles["BodyText"]),
        Paragraph(f"<b>Risk level:</b> {scan.risk_level or 'N/A'}", styles["BodyText"]),
        Spacer(1, 16),
        Paragraph("Executive Summary", styles["Heading2"]),
        Paragraph(
            f"{summary.get('finding_count', 0)} passive findings were identified. "
            "All checks are non-destructive and based on public or lightly fetched metadata.",
            styles["BodyText"],
        ),
        Spacer(1, 16),
        Paragraph("Findings", styles["Heading2"]),
    ]

    rows = [["Severity", "Finding", "Recommendation"]]
    for finding in findings[:50]:
        rows.append(
            [
                str(finding.get("severity", "info")).upper(),
                str(finding.get("title", ""))[:80],
                str(finding.get("recommendation", ""))[:120],
            ]
        )
    if len(rows) == 1:
        rows.append(["INFO", "No passive findings recorded", "Keep recurring monitoring enabled."])

    table = Table(rows, colWidths=[70, 180, 260])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f766e")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#94a3b8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ]
        )
    )
    story.append(table)
    doc.build(story)
    return buffer.getvalue()


def _findings(results: dict) -> list[dict]:
    modules = results.get("modules", []) if isinstance(results, dict) else []
    findings: list[dict] = []
    for module in modules:
        if isinstance(module, dict):
            findings.extend(item for item in module.get("findings", []) if isinstance(item, dict))
    return findings
