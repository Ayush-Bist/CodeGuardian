"""Render a Report as JSON, HTML (Jinja2, autoescaped) and PDF (ReportLab).

All repository-derived text is untrusted: HTML autoescaping and XML escaping for ReportLab
paragraphs prevent report-injection (XSS in the HTML report, markup injection in the PDF)."""

from __future__ import annotations

import io
import json
from xml.sax.saxutils import escape

from jinja2 import Environment, select_autoescape

from ..schema import Report, Severity

SEVERITY_COLOURS = {"critical": "#b91c1c", "major": "#c2410c", "minor": "#a16207", "info": "#2563eb"}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>CodeGuardian AI report - {{ r.repo }}</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7fb;color:#0f172a}
 header{background:#0b1f4d;color:#fff;padding:24px 32px}
 header h1{margin:0 0 4px;font-size:22px} header p{margin:0;opacity:.8;font-size:13px}
 main{padding:24px 32px;max-width:1100px}
 .tiles{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}
 .tile{background:#fff;border-radius:10px;padding:12px 18px;min-width:110px;box-shadow:0 1px 2px #0001}
 .tile b{display:block;font-size:24px} .tile span{font-size:12px;color:#475569;text-transform:uppercase}
 .finding{background:#fff;border-radius:10px;padding:16px 20px;margin-bottom:14px;box-shadow:0 1px 2px #0001;border-left:5px solid #94a3b8}
 .finding h3{margin:0 0 6px;font-size:16px} .meta{font-size:12px;color:#475569;margin-bottom:8px}
 .badge{display:inline-block;color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;text-transform:uppercase;margin-right:6px}
 pre{background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:6px;overflow-x:auto;font-size:12px}
 .fix{background:#ecfdf5;border-radius:6px;padding:8px 12px;font-size:13px}
 .cites{font-size:12px;color:#475569} .pre{opacity:.75}
</style></head><body>
<header><h1>CodeGuardian AI - Security Report</h1>
<p>{{ r.repo }} &middot; {{ r.branch }}{% if r.commit %} &middot; {{ r.commit[:12] }}{% endif %} &middot; {{ r.mode.value }} scan &middot; {{ r.created_at }} &middot; scan {{ r.scan_id }}</p></header>
<main>
<div class="tiles">
 <div class="tile"><b>{{ r.findings|length }}</b><span>findings</span></div>
 {% for sev in severities %}<div class="tile"><b style="color:{{ colours[sev] }}">{{ r.summary.get(sev, 0) }}</b><span>{{ sev }}</span></div>{% endfor %}
 <div class="tile"><b>{{ r.files_scanned }}</b><span>files scanned</span></div>
 <div class="tile"><b>{{ r.rejected_count }}</b><span>rejected (FP)</span></div>
</div>
<p class="meta">Tools: {{ r.tools_run|join(", ") }}</p>
{% if not r.findings %}<p>No confirmed findings.</p>{% endif %}
{% for f in r.findings %}
<div class="finding{% if f.pre_existing %} pre{% endif %}" style="border-left-color:{{ colours[f.severity.value] }}">
 <h3><span class="badge" style="background:{{ colours[f.severity.value] }}">{{ f.severity.value }}</span>{{ f.title }}</h3>
 <div class="meta">{{ f.evidence.file_path }}:{{ f.evidence.line_start }} &middot; {{ f.category.value }}
  {% if f.cwe %} &middot; {{ f.cwe }}{% endif %}{% if f.owasp %} &middot; {{ f.owasp }}{% endif %}
  &middot; {{ (f.tools or [f.tool])|join("+") }} &middot; confidence {{ "%.2f"|format(f.confidence) }}
  {% if f.pre_existing %} &middot; pre-existing (outside diff){% endif %}</div>
 <pre>{{ f.evidence.snippet }}</pre>
 {% if f.explanation %}<p>{{ f.explanation }}</p>{% endif %}
 {% if f.fix %}<div class="fix"><b>Fix:</b> {{ f.fix }}</div>{% endif %}
 {% if f.citations %}<p class="cites">Sources: {% for c in f.citations %}{% if c.url %}<a href="{{ c.url }}" rel="noopener noreferrer">{{ c.title }}</a>{% else %}{{ c.title }}{% endif %}{% if not loop.last %}; {% endif %}{% endfor %}</p>{% endif %}
</div>
{% endfor %}
</main></body></html>
"""

_env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
_template = _env.from_string(HTML_TEMPLATE)


def render_json(report: Report) -> bytes:
    return json.dumps(report.model_dump(mode="json"), indent=2).encode()


def render_html(report: Report) -> bytes:
    return _template.render(
        r=report, severities=[s.value for s in Severity], colours=SEVERITY_COLOURS
    ).encode()


def render_pdf(report: Report) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title=f"CodeGuardian AI report {report.scan_id}")
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=8, textColor=colors.HexColor("#475569"))
    code = ParagraphStyle("code", parent=styles["Code"], fontSize=7.5, backColor=colors.HexColor("#f1f5f9"))
    e = lambda s: escape(str(s or ""))  # noqa: E731

    story = [
        Paragraph("CodeGuardian AI - Security Report", styles["Title"]),
        Paragraph(e(f"{report.repo} | {report.branch} | {report.mode.value} scan | {report.created_at} | scan {report.scan_id}"), small),
        Spacer(1, 8),
    ]
    rows = [["Total", *[s.value.title() for s in Severity], "Files", "Rejected"],
            [len(report.findings), *[report.summary.get(s.value, 0) for s in Severity], report.files_scanned, report.rejected_count]]
    table = Table(rows)
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1f4d")),
                               ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                               ("FONTSIZE", (0, 0), (-1, -1), 8), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    story += [table, Spacer(1, 6), Paragraph(e("Tools: " + ", ".join(report.tools_run)), small), Spacer(1, 10)]

    for i, f in enumerate(report.findings, start=1):
        colour = SEVERITY_COLOURS[f.severity.value]
        story.append(Paragraph(f'<font color="{colour}"><b>[{e(f.severity.value.upper())}]</b></font> {i}. {e(f.title)}', styles["Heading4"]))
        story.append(Paragraph(e(f"{f.evidence.file_path}:{f.evidence.line_start} | {f.category.value} | {f.cwe or '-'} | {f.owasp or '-'}"
                                 + (" | pre-existing" if f.pre_existing else "")), small))
        story.append(Preformatted(f.evidence.snippet[:300], code))
        if f.explanation:
            story.append(Paragraph(e(f.explanation), styles["BodyText"]))
        if f.fix:
            story.append(Paragraph(f"<b>Fix:</b> {e(f.fix)}", styles["BodyText"]))
        if f.citations:
            story.append(Paragraph(e("Sources: " + "; ".join(c.title for c in f.citations)), small))
        story.append(Spacer(1, 8))
    doc.build(story)
    return buf.getvalue()


RENDERERS = {"json": render_json, "html": render_html, "pdf": render_pdf}
