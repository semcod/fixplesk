"""Self-contained UTF-8 reports; HTML is escaped and has no external assets/scripts."""
from __future__ import annotations

import html
import json
import re
from typing import Any

from .models import DiagnosticReport
from .security import redact


def _md(value: Any) -> str:
    return re.sub(r'([\\`*_[\]<>#|])', r'\\\1', str(redact(value)))


def report_markdown(report: DiagnosticReport) -> str:
    s = report.snapshot
    lines = [f"# fixplesk — {_md(s.domain)}", "", f"Zebrano: {s.collected_at.isoformat()}",
             f"Konto: {_md(s.tenant_id)} · Zdarzenia: {len(s.events)} · Rozpoznania: {len(report.findings)}", "",
             "Brak rozpoznań nie oznacza poprawnego działania. Ten raport nie uruchomił napraw.", "",
             f"SHA-256 planu: `{report.plan.digest}`", ""]
    if s.warnings:
        lines += ["## Niepewność i braki danych", ""] + [f"- {_md(w)}" for w in s.warnings] + [""]
    for finding in report.findings:
        lines += [f"## [{finding.severity}] {_md(finding.title)}", "", _md(finding.description), ""]
        for step in finding.steps:
            if step.suggest:
                lines.append(f"- {_md(step.suggest.text)}")
            elif step.call_tool:
                lines.append(f"- Narzędzie do przeglądu: `{step.call_tool}`; argumenty: {_md(json.dumps(step.args, ensure_ascii=False))}")
            else:
                lines.append(f"- Weryfikacja: `{step.verify.check}`")
        lines.append("")
    if report.offline:
        from .offline import render_triage
        lines += ["", render_triage(report.offline), ""]
    if report.llm:
        advice = report.llm.get("advice", {})
        lines += ["## Opinia LLM — niezweryfikowana propozycja", "", _md(report.llm.get("notice") or advice.get("summary", "")), ""]
        for key, label in (("hypotheses", "Hipoteza"), ("risks", "Ryzyko"), ("questions", "Pytanie")):
            lines += [f"- {label}: {_md(text)}" for text in advice.get(key, [])]
        lines += ["", f"Model: {_md(report.llm.get('model'))}; koszt ostatniej odpowiedzi USD: {_md(report.llm.get('cost_usd'))}.",
                  "None oznacza koszt nieznany. Nie obejmuje nieudanych prób.", ""]
    lines += ["## Źródła", "", "Katalog odsyłaczy nie oznacza pobrania ani potwierdzenia treści dla tej instalacji.", ""]
    for source in report.sources:
        lines.append(f"- {_md(source['id'])} — {_md(source['title'])}: {source['url']}")
    return "\n".join(lines) + "\n"


def report_html(report: DiagnosticReport) -> str:
    escape = lambda value: html.escape(str(redact(value)), quote=True)
    s = report.snapshot
    parts = ['<!doctype html><html lang="pl"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">',
             f'<title>fixplesk · {escape(s.domain)}</title>',
             '<style>body{font:16px/1.65 system-ui,sans-serif;max-width:960px;margin:3rem auto;padding:0 1.5rem;color:#172535;background:#f4f7fa}header,section{background:white;border:1px solid #d9e1e9;border-radius:10px;padding:1.6rem;margin:1rem 0}h1,h2{line-height:1.3}small{color:#53667b}code{overflow-wrap:anywhere}li{margin:.4rem 0}.warning{border-left:5px solid #ad5a13}a{color:#174e82}</style></head><body>',
             f'<header><small>FIXPLESK / RAPORT DIAGNOSTYCZNY</small><h1>{escape(s.domain)}</h1>',
             f'<p>{escape(s.collected_at.isoformat())} · Konto {escape(s.tenant_id)}</p>',
             f'<p>{len(s.events)} typów zdarzeń · {len(report.findings)} rozpoznań</p>',
             '<p>Raport nie wykonał napraw. Brak błędów nie jest dowodem sprawności witryny.</p>',
             f'<small>SHA-256 planu: <code>{report.plan.digest}</code></small></header>']
    if s.warnings:
        parts += ['<section class="warning"><h2>Braki i ograniczenia</h2><ul>']
        parts += [f'<li>{escape(w)}</li>' for w in s.warnings]
        parts += ['</ul></section>']
    for finding in report.findings:
        parts += [f'<section><small>{escape(finding.severity.upper())} · {escape(finding.rule_id)}</small>',
                  f'<h2>{escape(finding.title)}</h2><p>{escape(finding.description)}</p><ul>']
        for step in finding.steps:
            text = step.suggest.text if step.suggest else step.call_tool or f"verify: {step.verify.check}"
            parts.append(f'<li>{escape(text)}</li>')
        parts.append('</ul></section>')
    if report.offline:
        from .offline import render_triage
        parts += ['<section><h2>Procedury bez LLM</h2><details><summary>Rozwiń hipotezy, dowody i rollback</summary>',
                  '<pre style="white-space:pre-wrap;overflow-wrap:anywhere">' + escape(render_triage(report.offline)) + '</pre></details></section>']
    if report.llm:
        parts += ['<section class="warning"><h2>Opinia LLM — propozycja</h2>',
                  f'<p>{escape(report.llm.get("notice") or report.llm.get("advice", {}).get("summary", ""))}</p>',
                  '<p>Pełna opinia, ryzyka i propozycje reguł są dostępne w raporcie JSON/Markdown.</p></section>']
    parts += ['<section><h2>Odsyłacze</h2><p>Obecność odsyłacza nie oznacza pobrania dokumentu.</p><ul>']
    parts += [f'<li><a href="{escape(source["url"])}" rel="noreferrer noopener">{escape(source["title"])}</a> <small>{escape(source["id"])}</small></li>' for source in report.sources]
    return '\n'.join(parts + ['</ul></section></body></html>']) + '\n'


def render_report(report: DiagnosticReport, format: str = "json") -> str:
    if format == "json":
        return report.model_dump_json(indent=2) + "\n"
    if format in {"markdown", "text"}:
        return report_markdown(report)
    if format == "html":
        return report_html(report)
    raise ValueError("Format: json, markdown, text, html")
