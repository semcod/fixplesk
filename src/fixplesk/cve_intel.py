"""CVE intelligence with provenance, normalized version ranges, and offline fallback (FIX-008)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from packaging.version import InvalidVersion, Version
from pydantic import ConfigDict

from .models import Model, utcnow

_NUMERIC_VER_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")


class IntelligenceProvenance(Model):
    model_config = ConfigDict(extra="forbid")

    source: str
    refreshed_at: datetime | None = None
    ttl_seconds: int = 86400
    offline: bool = True
    stale_intelligence: bool = False
    stale_reason: str = ""


class VersionMatch(Model):
    model_config = ConfigDict(extra="forbid")

    component_slug: str
    installed_version: str
    cve_id: str
    affected: bool
    uncertain: bool = False
    reason: str = ""
    auto_update_allowed: Literal[False] = False
    recommended_action: Literal["manual_review", "stage_update_with_backup", "none"] = "none"


def normalize_version(raw: str) -> tuple[Version | None, bool]:
    """Parse version into `packaging.version.Version`; flag suffixes/pre-releases as uncertain."""
    cleaned = raw.strip().lstrip("vV")
    if not cleaned:
        return None, True
    uncertain = not bool(_NUMERIC_VER_RE.match(cleaned))
    try:
        return Version(cleaned), uncertain
    except InvalidVersion:
        return None, True


def version_in_range(
    installed: str,
    *,
    from_version: str = "",
    to_version: str = "",
    from_inclusive: bool = True,
    to_inclusive: bool = False,
) -> tuple[bool, bool, str]:
    """Compare normalized versions against a range; returns `(affected, uncertain, reason)`."""
    ver, inst_uncertain = normalize_version(installed)
    if ver is None:
        return False, True, f"Niejednoznaczna wersja zainstalowana: {installed!r}"

    uncertain = inst_uncertain
    if from_version and from_version != "*":
        lo, lo_uncertain = normalize_version(from_version)
        if lo is None:
            return False, True, f"Niejednoznaczna dolna granica: {from_version!r}"
        uncertain = uncertain or lo_uncertain
        if (ver < lo) if from_inclusive else (ver <= lo):
            return False, uncertain, "Poniżej zakresu podatności"

    if to_version and to_version != "*":
        hi, hi_uncertain = normalize_version(to_version)
        if hi is None:
            return False, True, f"Niejednoznaczna górna granica: {to_version!r}"
        uncertain = uncertain or hi_uncertain
        if (ver > hi) if to_inclusive else (ver >= hi):
            return False, uncertain, "Powyżej lub równa bezpiecznej wersji"

    if uncertain:
        return True, True, "Dopasowanie z sufiksem/niepewną wersją — wymagana weryfikacja człowieka"
    return True, False, "Wersja mieści się w znormalizowanym zakresie podatności"


def evaluate_cve_intelligence(
    components: list[dict[str, str]],
    advisories: list[dict[str, Any]],
    *,
    source: str = "offline-cache",
    refreshed_at: datetime | None = None,
    ttl_seconds: int = 86400,
    offline: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Match installed components against versioned CVE data and clearly flag stale offline feeds."""
    ref_now = now or utcnow()
    stale = False
    stale_reason = ""
    if refreshed_at is None:
        stale = True
        stale_reason = "Brak znacznika czasu odświeżenia bazy podatności"
    else:
        ts = refreshed_at if refreshed_at.tzinfo else refreshed_at.replace(tzinfo=timezone.utc)
        age_sec = (ref_now - ts).total_seconds()
        if age_sec > ttl_seconds or age_sec < -60:
            stale = True
            stale_reason = f"Dane podatności są przeterminowane ({int(age_sec)}s > TTL {ttl_seconds}s)"

    prov = IntelligenceProvenance(
        source=source,
        refreshed_at=refreshed_at,
        ttl_seconds=ttl_seconds,
        offline=offline,
        stale_intelligence=stale,
        stale_reason=stale_reason,
    )

    matches: list[VersionMatch] = []
    for comp in components:
        slug = str(comp.get("slug") or "")
        installed = str(comp.get("version") or "")
        for adv in advisories:
            if str(adv.get("slug") or "") != slug:
                continue
            affected, uncertain, reason = version_in_range(
                installed,
                from_version=str(adv.get("from_version") or ""),
                to_version=str(adv.get("to_version") or ""),
                from_inclusive=bool(adv.get("from_inclusive", True)),
                to_inclusive=bool(adv.get("to_inclusive", False)),
            )
            if affected or uncertain:
                # Never allow automatic plugin update on uncertain matches (or in general without explicit gate).
                action: Literal["manual_review", "stage_update_with_backup", "none"] = (
                    "manual_review" if uncertain else "stage_update_with_backup"
                )
                matches.append(VersionMatch(
                    component_slug=slug,
                    installed_version=installed,
                    cve_id=str(adv.get("cve_id") or "CVE-UNKNOWN"),
                    affected=affected,
                    uncertain=uncertain,
                    reason=reason,
                    auto_update_allowed=False,
                    recommended_action=action,
                ))

    return {
        "provenance": prov.model_dump(mode="json"),
        "matches": [m.model_dump(mode="json") for m in matches],
        "stale_intelligence": prov.stale_intelligence,
        "auto_updates_performed": False,
    }
