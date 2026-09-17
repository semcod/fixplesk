"""Create ONLY synthetic demonstrations; never relabel real observations as fresh."""
from __future__ import annotations

import json
import sys
from pathlib import Path

# The lab is shipped in the source archive, not installed as a production package.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fixplesk.diagnostics import diagnose
from fixplesk.docroot import (
    CapabilityCapture,
    DocrootInvestigation,
    PathObservation,
    propose_docroot,
    render_docroot,
)
from fixplesk.models import Snapshot, utcnow
from fixplesk.offline import (
    EvidenceBundle,
    Fact,
    advisory_plan,
    load_runbooks,
    render_triage,
    triage,
)
from fixplesk.reports import render_report
from lab.docroot_twin import DocrootTwin, ModelSite


def make_investigation(now):
    root = "/var/www/vhosts/example.test"
    candidate = root + "/site/httpdocs"
    return DocrootInvestigation(
        domain="site.example.test", tenant_id="tenant-a", subscription_id="sub-a",
        kind="subdomain", parent_domain="example.test", subdomain_name="site",
        identity_confirmed=True, identity_source="SYNTHETIC INVENTORY — not a server read", observed_at=now,
        subscription_root=root, current_document_root=root + "/obsolete/httpdocs",
        current_value_confirmed=True, mount_healthy=True,
        candidates=[PathObservation(path=candidate,realpath=candidate,is_directory=True,
            readable_by_site_user=True,owner_matches=True,matches_instance=True,
            entries=["index.php","wp-load.php","wp-settings.php","wp-admin","wp-includes/version.php"],
            config_location="parent",observed_at=now,source="SYNTHETIC metadata")],
        capabilities=[CapabilityCapture(utility="subdomain",stdout=(
            "SYNTHETIC abbreviated help, not output collected from Plesk\n"
            "  --update <name>\n  -domain <parent>\n  -www-root <path>\n"),
            captured_at=now,source="SYNTHETIC help definition")])


def main():
    out = ROOT / "examples/offline"
    out.mkdir(parents=True,exist_ok=True)
    def save(name, value):
        if hasattr(value,"model_dump"): value = value.model_dump(mode="json")
        (out/name).write_text(value if isinstance(value,str) else json.dumps(value,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    now = utcnow()
    i = make_investigation(now)
    snap = Snapshot(domain=i.domain,tenant_id=i.tenant_id,subscription_id=i.subscription_id,collected_at=now,
        logs={"synthetic_panel":["Unknown option: --httpdocs", "DocumentRoot /var/www/vhosts/example.test/obsolete/httpdocs does not exist"]},
        warnings=["Dane SYNTHETYCZNE, nie odczyty rzeczywistego serwera."])
    cat = load_runbooks()
    mapping = next(h for b in cat.runbooks if b.id == "document_root" for h in b.hypotheses if h.id == "mapping_wrong")
    facts = [Fact(key=k,value=v,source="SYNTHETIC evidence",observed_at=now) for k,v in mapping.requires.items()]
    facts.append(Fact(key="cli.option_rejected",value=True,source="SYNTHETIC stderr",observed_at=now))
    evidence = EvidenceBundle(domain=i.domain,tenant_id=i.tenant_id,subscription_id=i.subscription_id,facts=facts)
    save("snapshot.json",snap)
    save("evidence.json",evidence)
    save("docroot-input.json",i)
    save("help-capture.json",i.capabilities[0])
    initial = triage(snap,now=now)
    advanced = triage(snap,evidence,now=now)
    save("triage-no-evidence.json",initial)
    save("triage-no-evidence.md",render_triage(initial))
    save("triage-with-evidence.json",advanced)
    save("triage-with-evidence.md",render_triage(advanced))
    save("advisory-plan.json",advisory_plan(snap,advanced))
    proposal = propose_docroot(i,now=now)
    save("docroot-proposal.json",proposal)
    save("docroot-proposal.md",render_docroot(proposal))
    save("report.html",render_report(diagnose(snap),"html"))
    save("metrics.json",{"baseline":[10,11,12,13,12,11,10,12,14,13,11,12],"observations":[12,120],"threshold":3.5})
    faults = []
    for fault in ["none","before_write","after_write","timeout_after_write","unhealthy","foreign_change","rollback_failure"]:
        site = ModelSite(i.domain,i.tenant_id,i.subscription_id,i.subscription_root,i.current_document_root)
        twin = DocrootTwin({i.domain:site})
        result = twin.run(i,now=now,expected_tenant=i.tenant_id,expected_subscription=i.subscription_id,execute=True,fault=fault)
        result["fault"] = fault
        faults.append(result)
    save("docroot-twin-scenarios.json",faults)
    print(f"Created synthetic examples at {out}; timestamps {now.isoformat()}")


if __name__ == "__main__":
    main()
