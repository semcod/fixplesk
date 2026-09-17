"""Synthetic example, not actual vulnerabilities or records from a real server."""
from datetime import datetime, timedelta, timezone

from .models import Asset, Component, Coverage, Observation, SecurityBundle, Vulnerability


def demo_bundle(now: datetime | None = None) -> SecurityBundle:
    now = now or datetime.now(timezone.utc)
    observed = now - timedelta(seconds=30)
    assets = [Asset(id=id, kind=kind, host_ref="host-demo", tenant_ref="tenant-demo",
                    observed_at=observed, identity_verified=True)
              for id, kind in [("mailbox-demo", "mailbox"), ("database-demo", "database"),
                               ("process-demo", "process"), ("site-demo", "website")]]
    obs = []
    def add(asset: str, fact: str, correlation: str | None = None) -> None:
        obs.append(Observation(id=f"evidence-{len(obs)+1}", asset_ref=asset, fact=fact,
            outcome="present", observed_at=observed, source_ref="synthetic-fixture", correlation_ref=correlation))
    for f in ("mail.smtp_authenticated_origin", "mail.outbound_anomaly", "mail.auth_success_unrecognized"):
        add("mailbox-demo", f, "smtp-session-demo")
    add("database-demo", "db.lock_waits")
    add("process-demo", "process.web_spawned_shell", "process-boot-start-demo")
    add("process-demo", "process.unapproved_outbound", "process-boot-start-demo")
    add("site-demo", "wp.integrity_mismatch")
    component = Component(id="plugin-demo", asset_ref="site-demo", name="synthetic-plugin",
        version="1.2.0", ecosystem="wordpress-plugin", observed_at=observed, identity_verified=True)
    vuln = Vulnerability(id="vulnerability-demo", component_ref=component.id,
        advisory_id="DEMO-ADVISORY-NOT-A-CVE", assessed_version="1.2.0", assessment="affected",
        source_ref="synthetic-vendor", authority="vendor", observed_at=observed,
        feed_updated_at=observed, fixed_versions=["1.2.1"], severity="high", kev=False)
    return SecurityBundle(case_ref="case-demo", host_ref="host-demo", tenant_ref="tenant-demo",
        synthetic=True, assets=assets, components=[component], observations=obs, vulnerabilities=[vuln],
        coverage=[Coverage(area=x, status="partial", observed_at=observed)
                  for x in ["database", "mail", "process", "wordpress", "vulnerability"]])
