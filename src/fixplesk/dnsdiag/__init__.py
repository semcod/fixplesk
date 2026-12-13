"""Read-only DNS/Cloudflare divergence analyzer for Plesk."""
from .analyzer import analyze
from .collect import collect_live, load_evidence, load_module, load_records
from .models import DnsEvidence, DnsFinding, DnsRecord, DnsReport, ModuleState, NameserverEvidence

__all__ = [
    "DnsEvidence",
    "DnsFinding",
    "DnsRecord",
    "DnsReport",
    "ModuleState",
    "NameserverEvidence",
    "analyze",
    "collect_live",
    "load_evidence",
    "load_module",
    "load_records",
]
