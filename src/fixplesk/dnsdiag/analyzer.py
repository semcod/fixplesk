"""Deterministic DNS/Cloudflare divergence analysis.

The analyzer never mutates DNS, Plesk or the provider. It classifies the
difference between the Plesk zone, the Cloudflare module mapping and repeated
authoritative answers. Missing evidence is reported as missing, not healthy.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from ..models import Severity, utcnow
from .models import (
    DnsEvidence,
    DnsFinding,
    DnsRecord,
    DnsReport,
    HostMatrix,
    Requires,
)

SEVERITY_ORDER: dict[Severity, int] = {"info": 0, "warning": 1, "error": 2, "critical": 3}
SUCCESS_STATUS = {"2", "200", "201", "ok", "success", "succeeded"}


def _values(records: Iterable[DnsRecord], host: str, rtype: str) -> list[str]:
    return sorted({r.value for r in records if r.host == host and r.type == rtype})


def _samples(evidence: DnsEvidence, host: str, rtype: str) -> dict[str, list[list[str]]]:
    out: dict[str, list[list[str]]] = {}
    for nameserver in evidence.nameservers:
        rows: list[list[str]] = []
        for sample in nameserver.samples:
            rows.append(sorted({r.value for r in sample if r.host == host and r.type == rtype}))
        out[nameserver.name] = rows
    return out


def _last(samples: dict[str, list[list[str]]]) -> dict[str, list[str]]:
    return {ns: rows[-1] for ns, rows in samples.items() if rows}


def _union(samples: dict[str, list[list[str]]]) -> set[str]:
    return {value for rows in samples.values() for row in rows for value in row}


def _has_rotation(samples: dict[str, list[list[str]]]) -> bool:
    """True when every non-empty sample has one value but the values differ."""
    nonempty = [row for rows in samples.values() for row in rows if row]
    return bool(nonempty) and all(len(row) == 1 for row in nonempty) and len(_union(samples)) > 1


def _has_multi_value(samples: dict[str, list[list[str]]]) -> bool:
    return any(len(row) > 1 for rows in samples.values() for row in rows)


def _ttl(evidence: DnsEvidence, host: str, rtype: str) -> dict[str, int | None]:
    out: dict[str, int | None] = {}
    for ns in evidence.nameservers:
        found: int | None = None
        for sample in ns.samples:
            for record in sample:
                if record.host == host and record.type == rtype and record.ttl is not None:
                    found = record.ttl
        out[ns.name] = found
    return out


class _Findings:
    def __init__(self) -> None:
        self.items: list[DnsFinding] = []
        self._seen: set[tuple[str, str | None, str]] = set()

    def add(
        self,
        code: str,
        severity: Severity,
        title: str,
        detail: str = "",
        *,
        host: str | None = None,
        evidence: list[str] | None = None,
        remediation: list[str] | None = None,
        requires: Requires = "manual-review",
        docs_refs: list[str] | None = None,
    ) -> None:
        key = (code, host, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append(
            DnsFinding(
                code=code,
                severity=severity,
                title=title,
                detail=detail,
                host=host,
                evidence=evidence or [],
                remediation=remediation or [],
                requires=requires,
                docs_refs=docs_refs or [],
            )
        )


def _authoritative_rows(evidence: DnsEvidence, host: str) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    a_last = _last(_samples(evidence, host, "A"))
    cname_last = _last(_samples(evidence, host, "CNAME"))
    return a_last, cname_last


def _module_success(module) -> bool:
    if module is None:
        return False
    name = (module.last_operation_name or "").lower()
    status = str(module.last_operation_status or "").lower()
    return name in {"export", "import"} and status in SUCCESS_STATUS


def analyze(evidence: DnsEvidence) -> DnsReport:
    """Analyze one evidence bundle and return a read-only report."""
    findings = _Findings()
    matrix: list[HostMatrix] = []
    host_level: dict[str, Severity] = defaultdict(lambda: "info")
    module_divergence = False

    if not evidence.nameservers:
        findings.add(
            "dns.evidence.no_nameservers",
            "warning",
            "Brak obserwacji autorytatywnych",
            "Nie dostarczono próbek z serwerów nazw; nie można potwierdzić publicznego DNS.",
            remediation=["Dodaj co najmniej dwa delegowane serwery nazw i powtórzone próbki."],
        )
    if not evidence.plesk_records and evidence.module is None:
        findings.add(
            "dns.evidence.no_plesk",
            "warning",
            "Brak danych Plesk i modułu",
            "Analiza obejmuje wyłącznie publiczne odpowiedzi DNS; nie można porównać strefy Plesk.",
            remediation=["Dostarcz zrzut GET /dns/records i stan domainRecords modułu Cloudflare."],
        )
    if evidence.plesk_records and evidence.module is None:
        findings.add(
            "dns.module.evidence_missing",
            "info",
            "Brak stanu modułu Cloudflare",
            "Rekordy Plesk są dostępne, ale nie ma mapowań CFIdentifier ani statusu operacji.",
            remediation=["Dodaj plik module-state z domainRecords i ostatnią operacją."],
        )

    for host in evidence.hosts:
        plesk_a = _values(evidence.plesk_records, host, "A")
        plesk_cname = _values(evidence.plesk_records, host, "CNAME")
        module_a = _values(evidence.module.records, host, "A") if evidence.module else []
        module_cname = _values(evidence.module.records, host, "CNAME") if evidence.module else []
        a_samples = _samples(evidence, host, "A")
        cname_samples = _samples(evidence, host, "CNAME")
        a_last, cname_last = _authoritative_rows(evidence, host)
        union_a = _union(a_samples)
        union_cname = _union(cname_samples)

        verdict: Severity = "info"

        def host_add(code: str, severity: Severity, title: str, detail: str = "",
                     remediation: list[str] | None = None, requires: Requires = "manual-review",
                     evidence_lines: list[str] | None = None) -> None:
            nonlocal verdict, module_divergence
            findings.add(code, severity, title, detail, host=host, evidence=evidence_lines,
                         remediation=remediation, requires=requires)
            if SEVERITY_ORDER[severity] > SEVERITY_ORDER[verdict]:
                verdict = severity
            if SEVERITY_ORDER[severity] > SEVERITY_ORDER[host_level[host]]:
                host_level[host] = severity
            if code.startswith(("dns.a.", "dns.cname.")) and SEVERITY_ORDER[severity] >= SEVERITY_ORDER["warning"]:
                module_divergence = True

        if plesk_a and not union_a and not union_cname:
            host_add(
                "dns.a.not_published",
                "error",
                "Rekord A z Plesk nie jest publikowany",
                f"Plesk ma A {', '.join(plesk_a)}, ale żaden autorytatywny serwer nie zwraca A ani CNAME.",
                remediation=["Sprawdź eksport modułu, delegację NS i strefę Cloudflare."],
                requires="plesk-dns",
                evidence_lines=[f"plesk A: {', '.join(plesk_a)}"],
            )
        if union_a and not plesk_a:
            host_add(
                "dns.a.not_in_plesk",
                "error",
                "Autorytatywny A nie występuje w Plesk",
                f"Publiczny DNS zwraca {', '.join(sorted(union_a))}, a strefa Plesk nie ma A dla tego hosta.",
                remediation=["Sprawdź, czy rekord nie jest obcym/orphan rekordem providera; nie importuj całej strefy bez snapshotu."],
                requires="manual-review",
                evidence_lines=[f"authoritative A: {', '.join(sorted(union_a))}"],
            )
        stale = union_a - set(plesk_a)
        missing = set(plesk_a) - union_a
        if stale and missing:
            host_add(
                "dns.a.divergence",
                "error",
                "Strefa Plesk i DNS autorytatywny się rozchodzą",
                f"Plesk: {', '.join(plesk_a)}; authoritative: {', '.join(sorted(union_a))}.",
                remediation=["Porównaj CFIdentifier, powtórz pełny answer set i nie pętli eksportów."],
                requires="manual-review",
                evidence_lines=[f"plesk A: {', '.join(plesk_a)}", f"authoritative A: {', '.join(sorted(union_a))}"],
            )
        elif stale:
            host_add(
                "dns.a.stale_value",
                "error",
                "Autorytatywny DNS zawiera wartość spoza Plesk",
                f"Wartości spoza Plesk: {', '.join(sorted(stale))}.",
                remediation=["Sprawdź orphan/provider object; dodanie tej samej wartości do Plesk nie musi jej adoptować."],
                requires="manual-review",
                evidence_lines=[f"stale: {', '.join(sorted(stale))}"],
            )
        elif missing:
            host_add(
                "dns.a.missing_value",
                "error",
                "Autorytatywny DNS nie zawiera wartości z Plesk",
                f"Brakuje: {', '.join(sorted(missing))}.",
                remediation=["Sprawdź eksport modułu i delegację NS."],
                requires="plesk-dns",
                evidence_lines=[f"missing: {', '.join(sorted(missing))}"],
            )

        if _has_multi_value(a_samples) and len(union_a) > 1:
            host_add(
                "dns.a.multiple_values",
                "error",
                "Pełny answer set zawiera wiele wartości A",
                f"Autorytatywne odpowiedzi: {', '.join(sorted(union_a))}.",
                remediation=["Rozstrzygnij duplikat/orphan; sprawdź, czy provider nie zwraca starego i nowego rekordu."],
                requires="manual-review",
                evidence_lines=[f"authoritative A set: {', '.join(sorted(union_a))}"],
            )
        if _has_rotation(a_samples):
            host_add(
                "dns.a.rotating_single",
                "critical" if evidence.expected_origins and not (set(union_a) & set(evidence.expected_origins)) else "warning",
                "Pojedyncza odpowiedź A rotuje między wartościami",
                f"Każda próbka ma jedną wartość, ale zbiór to {', '.join(sorted(union_a))}. To może być anycast, split zone, LB lub obcy obiekt.",
                remediation=["Powtórz próbki na obu NS, porównaj TTL i pełny answer set; nie zakładaj propagacji."],
                requires="manual-review",
                evidence_lines=[f"authoritative A values: {', '.join(sorted(union_a))}"],
            )
        if len(a_last) > 1 and len({tuple(v) for v in a_last.values()}) > 1:
            host_add(
                "dns.ns.disagreement",
                "error",
                "Serwery nazw nie zgadzają się co do A",
                "; ".join(f"{ns}: {', '.join(v) or '(brak)'}" for ns, v in sorted(a_last.items())),
                remediation=["Sprawdź delegację, strefę i propagację; nie uznawaj jednego NS za dowód."],
                requires="manual-review",
            )

        if union_cname:
            if plesk_cname:
                extra_targets = union_cname - set(plesk_cname)
                if extra_targets:
                    host_add(
                        "dns.cname.target_divergence",
                        "error",
                        "Cel CNAME różni się od Plesk",
                        f"Plesk: {', '.join(plesk_cname)}; authoritative: {', '.join(sorted(union_cname))}.",
                        remediation=["Sprawdź starą i nową mapę CNAME; type change mógł zostawić stary cel."],
                        requires="manual-review",
                    )
            else:
                host_add(
                    "dns.cname.shadows_a",
                    "error",
                    "Autorytatywny CNAME przesłania rekord A z Plesk",
                    f"Plesk ma A {', '.join(plesk_a) or '(brak)'}, a DNS zwraca CNAME {', '.join(sorted(union_cname))}.",
                    remediation=["Type change CNAME→A nie jest atomowy; sprawdź stary CNAME u providera."],
                    requires="manual-review",
                    evidence_lines=[f"authoritative CNAME: {', '.join(sorted(union_cname))}"],
                )
            if len(union_cname) > 1:
                host_add(
                    "dns.cname.multiple_targets",
                    "error",
                    "Wiele celów CNAME dla jednego hosta",
                    f"Cele: {', '.join(sorted(union_cname))}.",
                    remediation=["Usuń/orphan stary CNAME; Cloudflare nie powinien zwracać dwóch celów."],
                    requires="manual-review",
                )
            if host in union_cname:
                host_add("dns.cname.loop", "critical", "CNAME wskazuje na ten sam host", "Pętla CNAME uniemożliwia rozwiązanie nazwy.", requires="manual-review")
        elif plesk_cname and not union_a:
            host_add(
                "dns.cname.not_published",
                "error",
                "CNAME z Plesk nie jest publikowany",
                f"Plesk ma CNAME {', '.join(plesk_cname)}, ale DNS nie zwraca CNAME ani A.",
                remediation=["Sprawdź moduł i delegację NS."],
                requires="plesk-dns",
            )

        if evidence.expected_origins:
            targets: dict[str, list[str]] = {}
            if union_a:
                targets[host] = sorted(union_a)
            for target in sorted(union_cname):
                target_a = _values(evidence.plesk_records, target, "A")
                if target_a:
                    targets[target] = target_a
            effective = {value for values in targets.values() for value in values}
            if effective and not (effective & set(evidence.expected_origins)):
                host_add(
                    "dns.http01.not_ready",
                    "critical",
                    "HTTP-01 nie ma publicznej ścieżki do origin",
                    f"Oczekiwany origin: {', '.join(evidence.expected_origins)}; publiczne A: {', '.join(sorted(effective))}.",
                    remediation=["Najpierw cutover DNS albo użyj DNS-01; nie składaj HTTP-01 na stary serwer."],
                    requires="plesk-dns",
                    evidence_lines=[f"expected: {', '.join(evidence.expected_origins)}", f"observed: {', '.join(sorted(effective))}"],
                )
            elif union_cname and not union_a and not effective:
                host_add(
                    "dns.http01.cname_unverified",
                    "info",
                    "HTTP-01 przez CNAME wymaga sprawdzenia celu",
                    f"CNAME: {', '.join(sorted(union_cname))}; brak A dla celu w evidence.",
                    remediation=["Dodaj host celu CNAME do --host, aby potwierdzić A."],
                )

        if evidence.module:
            module = evidence.module
            if plesk_a and module_a and set(plesk_a) != set(module_a):
                host_add(
                    "dns.module.mapping_mismatch",
                    "error",
                    "Mapa modułu różni się od strefy Plesk",
                    f"Plesk: {', '.join(plesk_a)}; module: {', '.join(module_a)}.",
                    remediation=["Odśwież mapę przez import/eksport i sprawdź CFIdentifier."],
                    requires="plesk-module",
                )
            if plesk_a and not module_a:
                host_add("dns.module.missing_mapping", "warning", "Rekord A z Plesk nie ma mapy w module", "Brak A w domainRecords modułu.", requires="plesk-module")
            if module_a and not plesk_a:
                host_add("dns.module.extra_mapping", "warning", "Mapa modułu zawiera A spoza Plesk", f"Module: {', '.join(module_a)}.", requires="plesk-module")
            def mapped(record: DnsRecord) -> bool:
                return any(
                    m.host == record.host and m.type == record.type and m.value == record.value and m.cf_identifier
                    for m in module.records
                )

            unmapped = [
                r for r in evidence.plesk_records
                if r.host == host and r.type in {"A", "AAAA", "CNAME"} and not mapped(r)
            ]
            if unmapped:
                host_add(
                    "dns.module.unmapped_record",
                    "warning",
                    "Rekord Plesk nie ma mapy CFIdentifier w module",
                    f"Rekordy bez mapy: {', '.join(f'{r.type} {r.value}' for r in unmapped)}.",
                    remediation=["Wykonaj jeden test adopcji; jeśli stary obiekt przetrwa, eskaluj (PLS-DNS-004)."],
                    requires="plesk-module",
                )
            cname_unmapped = [r for r in unmapped if r.type == "CNAME"]
            if cname_unmapped:
                findings.add(
                    "dns.module.unmapped_cname",
                    "warning",
                    "CNAME Plesk bez mapy modułu",
                    host=host,
                    detail=f"Bez CFIdentifier: {', '.join(r.value for r in cname_unmapped)}.",
                    requires="plesk-module",
                )

        ttl_a = _ttl(evidence, host, "A")
        plesk_ttl = next((r.ttl for r in evidence.plesk_records if r.host == host and r.type == "A" and r.ttl is not None), None)
        if plesk_ttl is not None and any(v is not None and v != plesk_ttl for v in ttl_a.values()):
            findings.add(
                "dns.ttl.diff",
                "info",
                "TTL autorytatywny różni się od Plesk",
                host=host,
                detail=f"Plesk TTL={plesk_ttl}; authoritative: {', '.join(f'{ns}={v}' for ns, v in sorted(ttl_a.items()))}.",
            )

        matrix.append(
            HostMatrix(
                host=host,
                plesk_a=plesk_a,
                plesk_cname=plesk_cname,
                module_a=module_a,
                module_cname=module_cname,
                authoritative_a=a_last,
                authoritative_cname=cname_last,
                verdict="ok" if verdict == "info" else verdict,
            )
        )

    if evidence.module:
        if evidence.module.is_sync_enabled is False:
            findings.add(
                "dns.module.sync_disabled",
                "warning",
                "Synchronizacja modułu jest wyłączona",
                "isSyncEnabled=false; mapa może nie odzwierciedlać zmian w Plesk.",
                remediation=["Włącz synchronizację lub stosuj świadomy wyjątek z ręcznym exportem."],
                requires="plesk-module",
            )
        if evidence.module.is_imported is False:
            findings.add(
                "dns.module.not_imported",
                "info",
                "Domena nie została zaimportowana do modułu",
                "isImported=false; dla strefy utworzonej w Plesk to normalne, o ile rekordy mają mapy i DNS się zgadza.",
                remediation=["Nie importuj całej strefy bez potrzeby; sprawdź mapy CFIdentifier i eksport."],
                requires="plesk-module",
            )
    if evidence.module and _module_success(evidence.module) and module_divergence:
        findings.add(
            "dns.module.success_not_authoritative",
            "critical",
            "Sukces eksportu/importu nie jest dowodem DNS",
            "Moduł raportuje sukces, ale publiczne odpowiedzi nadal się rozchodzą. Status modułu nie jest dowodem strefy.",
            remediation=[
                "Porównaj pełne answer sety na obu NS.",
                "Sprawdź CFIdentifier i orphan obiekty; nie pętli eksportów.",
                "Jeśli stary obiekt przetrwa, eskaluj do providera z wyjątkiem (PLS-DNS-004).",
            ],
            requires="manual-review",
        )
    if any(f.code == "dns.a.rotating_single" for f in findings.items):
        findings.add(
            "dns.provider.load_balancer_suspected",
            "warning",
            "Możliwy obiekt providera poza modułem DNS",
            "Pojedyncza odpowiedź rotuje między wartościami. To może być anycast, split zone, load balancer lub rekord bez mapy modułu.",
            remediation=["Nie zmieniaj losowo strefy Plesk; zbierz pełne answer sety i eskaluj według PLS-DNS-004."],
            requires="manual-review",
        )

    status: Severity = "info"
    for finding in findings.items:
        if SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[status]:
            status = finding.severity
    if status == "info":
        status = "ok"

    counts = {level: sum(1 for f in findings.items if f.severity == level) for level in ("critical", "error", "warning", "info")}
    if status == "ok" and not findings.items:
        summary = "Brak wykrytych rozbieżności w dostarczonym zakresie."
    elif status == "ok":
        summary = f"Brak błędów; info={counts['info']} (tylko obserwacje, nie blokada)."
    else:
        summary = (
            f"critical={counts['critical']}, error={counts['error']}, warning={counts['warning']}, "
            f"info={counts['info']}; analiza tylko do odczytu."
        )
    return DnsReport(
        domain=evidence.domain,
        status=status,
        summary=summary,
        expected_origins=evidence.expected_origins,
        hosts=matrix,
        findings=sorted(findings.items, key=lambda f: (-SEVERITY_ORDER[f.severity], f.code, f.host or "")),
        evidence=evidence,
        checked_at=utcnow(),
    )
