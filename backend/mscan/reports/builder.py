"""HTML and PDF report builder."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

REPORT_DIR = Path("reports")


def generate_report(scan_id: str, fmt: str = "html") -> str:
    from mscan.db.repo import get_findings, get_scan, get_score_history
    from mscan.scoring.posture import explain_score

    scan = get_scan(scan_id)
    if scan is None:
        raise LookupError(f"Scan {scan_id} not found")
    findings = get_findings(scan_id)
    score = explain_score(scan_id)
    fails = [f for f in findings if f.status == "FAIL"]
    history = get_score_history()

    # Score before (previous scan)
    scores = [(r.scan_id, r.score) for r in history]
    before = None
    for i, (sid, _s) in enumerate(scores):
        if sid == scan_id and i > 0:
            before = scores[i - 1][1]

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"scan_{scan_id}.{fmt}"

    html = _render_html(scan, fails, score, before)

    if fmt == "html":
        path.write_text(html, encoding="utf-8")
    elif fmt == "pdf":
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas

            c = canvas.Canvas(str(path), pagesize=letter)
            c.setFont("Helvetica-Bold", 16)
            c.drawString(72, 750, "AWS Misconfiguration Scanner Report")
            c.setFont("Helvetica", 11)
            c.drawString(72, 730, f"Scan ID: {scan_id}")
            c.drawString(72, 712, f"Posture Score: {score['posture_score']}/100")
            c.drawString(72, 694, f"FAIL findings: {len(fails)} / {len(findings)}")
            if before is not None:
                c.drawString(72, 676, f"Previous scan score: {before}/100")
            y = 652
            c.setFont("Helvetica-Bold", 11)
            c.drawString(72, y, "Top Findings:")
            y -= 18
            c.setFont("Helvetica", 9)
            for f in fails[:20]:
                c.drawString(
                    80, y, f"[{f.severity}] {f.check_id}: {f.resource_id[:60]}"
                )
                y -= 14
                if y < 100:
                    c.showPage()
                    y = 750
            c.save()
        except ImportError:
            # Fall back to HTML if reportlab unavailable
            path = REPORT_DIR / f"scan_{scan_id}.html"
            path.write_text(html, encoding="utf-8")

    # Absolute: Flask's send_file() would resolve a relative path against the app's
    # root folder (backend/), not the working directory the file was written to.
    return str(path.resolve())


def _render_html(scan, fails, score, before_score) -> str:
    delta = ""
    if before_score is not None:
        diff = round(score["posture_score"] - before_score, 1)
        sign = "+" if diff >= 0 else ""
        delta = f"({sign}{diff} from previous scan)"

    rows = "".join(
        f"<tr><td>{f.severity}</td><td>{f.check_id}</td>"
        f"<td>{f.resource_id}</td><td>{f.cis_control}</td>"
        f"<td>{f.title[:80]}</td></tr>"
        for f in fails[:50]
    )

    svc_rows = "".join(
        f"<tr><td>{svc}</td><td>{d['pass']}</td><td>{d['fail']}</td>"
        f"<td>{d['compliance_pct']}%</td></tr>"
        for svc, d in score.get("by_service", {}).items()
    )

    return f"""<!DOCTYPE html><html><head>
<meta charset="utf-8"><title>mscan Report</title>
<style>body{{font-family:Arial,sans-serif;margin:40px;background:#f9f9f9;}}
h1{{color:#1a3c5e;}} table{{border-collapse:collapse;width:100%;margin:20px 0;}}
th,td{{border:1px solid #ccc;padding:8px;text-align:left;}}
    th{{background:#1a3c5e;color:#fff;}}
.score{{font-size:48px;font-weight:bold;color:#2563eb;}}
.fail{{color:#dc2626;}} .pass{{color:#16a34a;}}</style></head><body>
<h1>AWS Misconfiguration Scanner Report</h1>
<p>Scan ID: <code>{getattr(scan, "id", "N/A")}</code> &mdash;
   Generated: {datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")}</p>
<div class="score">{score["posture_score"]}</div>
<p>Posture Score / 100 {delta}</p>
<h2>Summary</h2>
<p>FAIL: <span class="fail">{score["coverage"]["fail"]}</span> |
   PASS: <span class="pass">{score["coverage"]["pass"]}</span> |
   ERROR: {score["coverage"]["error"]} | NA: {score["coverage"]["na"]}</p>
<h2>Compliance by Service</h2>
<table><tr><th>Service</th><th>Pass</th><th>Fail</th><th>Compliance</th></tr>
{svc_rows}</table>
<h2>Top Findings</h2>
<table><tr><th>Severity</th><th>Check</th><th>Resource</th><th>CIS</th><th>Title</th></tr>
{rows}</table>
</body></html>"""
