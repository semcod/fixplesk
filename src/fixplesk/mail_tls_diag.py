"""SMTP/IMAP/DNS/TLS diagnosis with opt-in network probes and warning/failure split (FIX-010)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable, Literal

from pydantic import ConfigDict, Field

from .errors import AuthorizationError
from .models import Model, utcnow
from .security import redact

_MAIL_CRED_RE = re.compile(r"(?i)(AUTH\s+(?:PLAIN|LOGIN)\s+)[^\r\n]+|(PASS\s+)[^\r\n]+")


def redact_mail_transcript(text: str) -> str:
    """Ensure SMTP/IMAP credentials are never logged or retained in diagnostics."""
    cleaned = _MAIL_CRED_RE.sub(lambda m: (m.group(1) or m.group(2)) + "[REDACTED]", text)
    return redact(cleaned)


class MailDiagFinding(Model):
    model_config = ConfigDict(extra="forbid")

    area: Literal["smtp", "imap", "dns_spf", "dns_dkim", "dns_dmarc", "tls"]
    level: Literal["ok", "warning", "failure"]
    message: str


class MailTlsReport(Model):
    model_config = ConfigDict(extra="forbid")

    domain: str
    external_tests_executed: bool = False
    warnings: list[MailDiagFinding] = Field(default_factory=list)
    failures: list[MailDiagFinding] = Field(default_factory=list)
    ok: list[MailDiagFinding] = Field(default_factory=list)


def analyze_mail_dns_records(
    *,
    spf_records: list[str],
    dkim_records: list[str],
    dmarc_records: list[str],
) -> list[MailDiagFinding]:
    """Evaluate SPF/DKIM/DMARC records, separating warnings from hard failures."""
    findings: list[MailDiagFinding] = []

    valid_spf = [r.strip() for r in spf_records if r.strip().lower().startswith("v=spf1")]
    if not valid_spf:
        findings.append(MailDiagFinding(area="dns_spf", level="failure", message="Brak rekordu SPF (v=spf1)"))
    elif len(valid_spf) > 1:
        findings.append(MailDiagFinding(area="dns_spf", level="failure", message="Wykryto wiele rekordów SPF (RFC 7208 naruszenie)"))
    else:
        rec = valid_spf[0].lower()
        if "+all" in rec:
            findings.append(MailDiagFinding(area="dns_spf", level="failure", message="Niebezpieczny mechanizm SPF +all"))
        elif "~all" in rec or "?all" in rec:
            findings.append(MailDiagFinding(area="dns_spf", level="warning", message="SPF używa softfail (~all) zamiast -all"))
        elif "-all" in rec:
            findings.append(MailDiagFinding(area="dns_spf", level="ok", message="SPF poprawny z -all"))
        else:
            findings.append(MailDiagFinding(area="dns_spf", level="warning", message="SPF bez jawnego kwalifikatora all"))

    valid_dkim = [r.strip() for r in dkim_records if "v=dkim1" in r.lower() and "p=" in r.lower()]
    if not valid_dkim:
        findings.append(MailDiagFinding(area="dns_dkim", level="warning", message="Brak rekordu DKIM (v=DKIM1)"))
    elif any(re.search(r"\bp=\s*(?:;|$)", r, re.I) for r in valid_dkim):
        findings.append(MailDiagFinding(area="dns_dkim", level="failure", message="Odwołany klucz DKIM (p= pusty)"))
    else:
        findings.append(MailDiagFinding(area="dns_dkim", level="ok", message="Rekord DKIM obecny i nieodwołany"))

    valid_dmarc = [r.strip() for r in dmarc_records if r.strip().lower().startswith("v=dmarc1")]
    if not valid_dmarc:
        findings.append(MailDiagFinding(area="dns_dmarc", level="failure", message="Brak rekordu DMARC (v=DMARC1)"))
    elif len(valid_dmarc) > 1:
        findings.append(MailDiagFinding(area="dns_dmarc", level="failure", message="Wykryto wiele rekordów DMARC"))
    else:
        rec = valid_dmarc[0].lower()
        if "p=none" in rec:
            findings.append(MailDiagFinding(area="dns_dmarc", level="warning", message="DMARC ma politykę monitorowania p=none"))
        elif "p=quarantine" in rec or "p=reject" in rec:
            findings.append(MailDiagFinding(area="dns_dmarc", level="ok", message="DMARC wymusza quarantine/reject"))
        else:
            findings.append(MailDiagFinding(area="dns_dmarc", level="failure", message="DMARC bez poprawnego tagu p="))

    return findings


def diagnose_mail_chain(
    domain: str,
    *,
    local_config: dict[str, Any] | None = None,
    dns_records: dict[str, list[str]] | None = None,
    cert_not_after: datetime | None = None,
    allow_network: bool = False,
    external_probe_fn: Callable[[str], dict[str, Any]] | None = None,
    now: datetime | None = None,
    expiry_warn_days: int = 30,
) -> MailTlsReport:
    """Diagnose local mail/DNS/TLS state; external connectivity probes require explicit opt-in."""
    findings: list[MailDiagFinding] = []
    cfg = local_config or {}

    if cfg.get("postfix_main_cf_present") is False:
        findings.append(MailDiagFinding(area="smtp", level="failure", message="Brak konfiguracji Postfix main.cf"))
    elif cfg.get("smtp_tls_security_level") == "none":
        findings.append(MailDiagFinding(area="smtp", level="warning", message="Postfix smtp_tls_security_level=none"))
    elif cfg:
        findings.append(MailDiagFinding(area="smtp", level="ok", message="Lokalna konfiguracja SMTP zweryfikowana"))

    if cfg.get("dovecot_ssl") == "no":
        findings.append(MailDiagFinding(area="imap", level="failure", message="Dovecot ma wyłączone SSL/TLS"))
    elif "dovecot_ssl" in cfg:
        findings.append(MailDiagFinding(area="imap", level="ok", message="Lokalna konfiguracja IMAP SSL poprawna"))

    dns = dns_records or {}
    findings.extend(analyze_mail_dns_records(
        spf_records=list(dns.get("spf") or []),
        dkim_records=list(dns.get("dkim") or []),
        dmarc_records=list(dns.get("dmarc") or []),
    ))

    if cert_not_after is not None:
        ref_now = now or utcnow()
        exp = cert_not_after if cert_not_after.tzinfo else cert_not_after.replace(tzinfo=timezone.utc)
        days = (exp - ref_now).total_seconds() / 86400.0
        if days <= 0:
            findings.append(MailDiagFinding(area="tls", level="failure", message="Certyfikat TLS poczty wygasł"))
        elif days < expiry_warn_days:
            findings.append(MailDiagFinding(area="tls", level="warning", message=f"Certyfikat TLS wygasa za {int(days)} dni"))
        else:
            findings.append(MailDiagFinding(area="tls", level="ok", message=f"Certyfikat TLS ważny jeszcze {int(days)} dni"))

    ran_external = False
    if external_probe_fn is not None:
        if not allow_network:
            raise AuthorizationError(
                "Zewnętrzne testy SMTP/IMAP/DNS wymagają jawnego opt-in (--allow-network)",
                error_code="FIXPLESK-NET-001",
            )
        ran_external = True
        probe_res = external_probe_fn(domain)
        transcript = redact_mail_transcript(str(probe_res.get("transcript") or ""))
        if probe_res.get("smtp_ok"):
            findings.append(MailDiagFinding(area="smtp", level="ok", message=f"SMTP OK ({transcript[:80]})"))
        else:
            findings.append(MailDiagFinding(area="smtp", level="failure", message=f"SMTP failed ({transcript[:80]})"))
        if probe_res.get("imap_ok"):
            findings.append(MailDiagFinding(area="imap", level="ok", message="IMAP OK"))
        elif "imap_ok" in probe_res:
            findings.append(MailDiagFinding(area="imap", level="failure", message="IMAP failed"))

    return MailTlsReport(
        domain=domain,
        external_tests_executed=ran_external,
        warnings=[f for f in findings if f.level == "warning"],
        failures=[f for f in findings if f.level == "failure"],
        ok=[f for f in findings if f.level == "ok"],
    )
