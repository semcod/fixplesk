"""Human renderers for the read-only DNS divergence report."""
from __future__ import annotations

import html as html_lib

from .models import DnsReport

STATUS_LABEL = {
    "ok": "OK",
    "info": "INFO",
    "warning": "WARNING",
    "error": "ERROR",
    "critical": "CRITICAL",
}


def _md(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", "<br>")


def _ns_cell(values: dict[str, list[str]]) -> str:
    if not values:
        return "(brak)"
    return "<br>".join(f"{_md(ns)}: {_md(', '.join(vals) or '(brak)')}" for ns, vals in sorted(values.items()))


def render_markdown(report: DnsReport) -> str:
    lines = [
        f"# DNS divergence report: {report.domain}",
        "",
        f"- Status: **{STATUS_LABEL[report.status]}**",
        f"- Checked at: `{report.checked_at.isoformat()}`",
        f"- Expected origins: {', '.join(report.expected_origins) or '(not provided)'}",
        f"- Read-only: `{str(report.read_only).lower()}`",
        "",
        report.summary,
        "",
        "## Host matrix",
        "",
        "| Host | Plesk A | Module A | Authoritative A | Plesk CNAME | Authoritative CNAME | Verdict |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in report.hosts:
        lines.append(
            f"| {_md(row.host)} | {_md(', '.join(row.plesk_a) or '-')} | "
            f"{_md(', '.join(row.module_a) or '-')} | {_ns_cell(row.authoritative_a)} | "
            f"{_md(', '.join(row.plesk_cname) or '-')} | {_ns_cell(row.authoritative_cname)} | "
            f"{STATUS_LABEL[row.verdict]} |"
        )
    lines += ["", "## Findings", ""]
    if not report.findings:
        lines.append("- Brak wykrytych rozbieżności.")
    for finding in report.findings:
        lines.append(f"### [{STATUS_LABEL[finding.severity]}] `{finding.code}` {finding.title}")
        if finding.host:
            lines.append(f"- Host: `{finding.host}`")
        lines.append(f"- Requires: `{finding.requires}`")
        if finding.detail:
            lines.append("")
            lines.append(finding.detail)
        if finding.evidence:
            lines += ["", "Evidence:", *[f"- {item}" for item in finding.evidence]]
        if finding.remediation:
            lines += ["", "Next steps:", *[f"- {item}" for item in finding.remediation]]
        if finding.docs_refs:
            lines += ["", "Docs:", *[f"- `{ref}`" for ref in finding.docs_refs]]
        lines.append("")
    lines += [
        "## Safety boundary",
        "",
        "Ta analiza jest wyłącznie do odczytu. Nie zmienia Plesk DNS, modułu Cloudflare, "
        "providera ani HTTP. Brak rozpoznania nie jest dowodem zdrowia; brak dowodów jest "
        "raportowany jako brak, nie jako sukces.",
    ]
    return "\n".join(lines).rstrip() + "\n"


def render_text(report: DnsReport) -> str:
    lines = [f"{report.domain}: {STATUS_LABEL[report.status]} — {report.summary}"]
    for finding in report.findings:
        host = f" [{finding.host}]" if finding.host else ""
        lines.append(f"- {STATUS_LABEL[finding.severity]} {finding.code}{host}: {finding.title}")
        if finding.detail:
            lines.append(f"  {finding.detail}")
    lines.append("Read-only: no Plesk/provider mutation was performed.")
    return "\n".join(lines) + "\n"


def render_html(report: DnsReport) -> str:
    e = html_lib.escape
    rows = []
    for row in report.hosts:
        rows.append(
            "<tr>"
            f"<td>{e(row.host)}</td><td>{e(', '.join(row.plesk_a) or '-')}</td>"
            f"<td>{e(', '.join(row.module_a) or '-')}</td><td>{e(str(row.authoritative_a))}</td>"
            f"<td>{e(', '.join(row.plesk_cname) or '-')}</td><td>{e(str(row.authoritative_cname))}</td>"
            f"<td>{e(STATUS_LABEL[row.verdict])}</td></tr>"
        )
    findings = []
    for finding in report.findings:
        findings.append(
            f"<section class='finding {e(finding.severity)}'>"
            f"<h3>{e(STATUS_LABEL[finding.severity])} {e(finding.code)} {e(finding.title)}</h3>"
            f"<p>{e(finding.detail)}</p>"
            f"<p><strong>Requires:</strong> {e(finding.requires)}</p>"
            + ("<ul>" + "".join(f"<li>{e(x)}</li>" for x in finding.remediation) + "</ul>" if finding.remediation else "")
            + "</section>"
        )
    return f"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DNS audit {e(report.domain)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}}
.critical{{border-left:6px solid #b91c1c}}.error{{border-left:6px solid #dc2626}}.warning{{border-left:6px solid #d97706}}.info{{border-left:6px solid #2563eb}}</style></head>
<body><h1>DNS divergence report: {e(report.domain)}</h1>
<p><strong>{e(STATUS_LABEL[report.status])}</strong> — {e(report.summary)}</p>
<p>Read-only: <code>{str(report.read_only).lower()}</code></p>
<h2>Host matrix</h2><table><thead><tr><th>Host</th><th>Plesk A</th><th>Module A</th><th>Authoritative A</th><th>Plesk CNAME</th><th>Authoritative CNAME</th><th>Verdict</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table><h2>Findings</h2>{''.join(findings) or '<p>Brak rozpoznań.</p>'}
<p>Ta analiza nie wykonuje mutacji Plesk, Cloudflare ani HTTP.</p></body></html>
"""
