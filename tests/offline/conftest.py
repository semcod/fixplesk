from datetime import datetime, timezone

import pytest

from fixplesk.docroot import CapabilityCapture, DocrootInvestigation, PathObservation
from fixplesk.models import Event, Snapshot


@pytest.fixture
def clock():
    return datetime(2026, 9, 15, 12, tzinfo=timezone.utc)


@pytest.fixture
def symptom(clock):
    return Snapshot(domain="site.example.test", tenant_id="tenant-a", subscription_id="sub-a",
                    collected_at=clock,
                    events=[Event(id="e1", pattern="DOCROOT_NOT_FOUND", source="fixture",
                                  message="synthetic missing document root")])


@pytest.fixture
def investigation(clock):
    root = "/var/www/vhosts/example.test"
    candidate = root + "/site/httpdocs"
    return DocrootInvestigation(
        domain="site.example.test", tenant_id="tenant-a", subscription_id="sub-a",
        kind="subdomain", parent_domain="example.test", subdomain_name="site",
        identity_confirmed=True, identity_source="synthetic inventory", observed_at=clock,
        subscription_root=root, current_document_root=root + "/obsolete/httpdocs",
        current_value_confirmed=True, mount_healthy=True,
        candidates=[PathObservation(path=candidate, realpath=candidate, is_directory=True,
            readable_by_site_user=True, owner_matches=True, matches_instance=True,
            entries=["index.php", "wp-load.php", "wp-settings.php", "wp-admin", "wp-includes/version.php"],
            config_location="parent", observed_at=clock, source="synthetic metadata")],
        capabilities=[CapabilityCapture(utility="subdomain", stdout=(
            "Usage: subdomain <command>\n  --update <name>\n  -domain <parent>\n  -www-root <path>\n"),
            captured_at=clock, source="synthetic help")])
