from datetime import timedelta

import pytest
from pydantic import ValidationError

from fixplesk.docroot import (
    DocrootInvestigation,
    absolute_posix,
    parse_capabilities,
    propose_docroot,
    relative_root,
    render_docroot,
)


def modify(i, **values):
    data = i.model_dump(mode="json")
    data.update(values)
    return DocrootInvestigation.model_validate(data)


def test_correct_subdomain_argv_and_inverse(investigation, clock):
    result = propose_docroot(investigation, now=clock)
    assert result["status"] == "proposal_only"
    assert result["command_proposal"] == ["plesk","bin","subdomain","--update","site","-domain","example.test","-www-root","site/httpdocs"]
    assert result["rollback"]["inverse_command_proposal"][-1] == "obsolete/httpdocs"
    assert not result["changes_authorized"] and not result["rollback"]["automatic"]
    assert "nie jest wykonywalny Plan" in result["notice"]
    assert "NIE wykonano" in render_docroot(result)


def test_correct_site_argv(investigation, clock):
    i = modify(investigation, kind="site", parent_domain=None, subdomain_name=None)
    i.capabilities[0].utility = "site"
    r = propose_docroot(i, now=clock)
    assert r["command_proposal"] == ["plesk","bin","site","--update","site.example.test","-www-root","site/httpdocs"]


@pytest.mark.parametrize("location", ["root", "parent", "unknown"])
def test_wp_config_location_does_not_define_docroot(investigation, clock, location):
    investigation.candidates[0].config_location = location
    assert "wp-config.php" not in investigation.candidates[0].entries
    assert propose_docroot(investigation, now=clock)["status"] == "proposal_only"


def test_config_without_core_markers_is_insufficient(investigation, clock):
    investigation.candidates[0].entries = ["wp-config.php", "index.php"]
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


@pytest.mark.parametrize("field,value", [("identity_confirmed",False), ("current_value_confirmed",False),
                                            ("mount_healthy",None), ("mount_healthy",False)])
def test_missing_gate_blocks_commands(investigation, clock, field, value):
    r = propose_docroot(modify(investigation, **{field:value}), now=clock)
    assert r["status"] == "blocked" and r["command_proposal"] is None
    assert r["rollback"]["inverse_command_proposal"] is None


def test_failed_domain_info_never_infers_subdomain(investigation, clock):
    i = modify(investigation, kind="unknown", identity_confirmed=False, identity_source="domain --info failed",
               parent_domain=None, subdomain_name=None)
    r = propose_docroot(i, now=clock)
    assert r["status"] == "blocked" and r["command_proposal"] is None


@pytest.mark.parametrize("field", ["is_directory", "readable_by_site_user", "owner_matches", "matches_instance"])
@pytest.mark.parametrize("value", [None,False])
def test_path_assertions_required(investigation, clock, field, value):
    setattr(investigation.candidates[0],field,value)
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


@pytest.mark.parametrize("part", ["identity","path","help"])
@pytest.mark.parametrize("seconds", [-1,901])
def test_stale_and_future_evidence_blocks(investigation, clock, part, seconds):
    time = clock - timedelta(seconds=seconds)
    if part == "identity": investigation.observed_at = time
    elif part == "path": investigation.candidates[0].observed_at = time
    else: investigation.capabilities[0].captured_at = time
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


@pytest.mark.parametrize("path", ["/var/www/vhosts/example.test-other/site", "/etc", "/var/www/vhosts/tenant-b/httpdocs"])
def test_sibling_prefix_and_other_tenant_rejected(investigation, clock, path):
    investigation.candidates[0].path = path
    investigation.candidates[0].realpath = path
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


@pytest.mark.parametrize("real", [None, "/etc", "/var/www/vhosts/example.test/in-scope-link"])
def test_symlinks_require_manual_review(investigation, clock, real):
    investigation.candidates[0].realpath = real
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


def test_two_real_candidates_block_selection(investigation, clock):
    p = investigation.candidates[0].model_copy(deep=True)
    p.path = p.realpath = investigation.subscription_root + "/staging/httpdocs"
    investigation.candidates.append(p)
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


def test_empty_candidates_block(investigation, clock):
    investigation.candidates = []
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


def test_equal_target_is_no_change(investigation, clock):
    investigation.current_document_root = investigation.candidates[0].path
    r = propose_docroot(investigation, now=clock)
    assert r["status"] == "no_change" and r["command_proposal"] is None


def test_prior_root_outside_scope_has_no_inverse(investigation, clock):
    investigation.current_document_root = "/tenant-b/httpdocs"
    assert propose_docroot(investigation, now=clock)["rollback"]["inverse_command_proposal"] is None


@pytest.mark.parametrize("text", [
    "Unknown option: -www-root\n--update <name>\n-domain <name>",
    "Use --update and -www-root and -domain.",
    "--update <name>\n--httpdocs <path>\n-domain <name>",
    "--update <name>\n--docroot <path>\n-domain <name>",
    "--update <name>\n--hgroup <path>\n-domain <name>",
    "--update <name>\n-www-root-path <path>\n-domain <name>",
    "--update <name>\n-www-root <path>",
])
def test_capability_parser_does_not_guess(investigation, clock, text):
    investigation.capabilities[0].stdout = text
    assert not parse_capabilities(investigation.capabilities[0])["docroot_recipe_supported"]
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


def test_failed_help_returncode_overrides_content(investigation, clock):
    investigation.capabilities[0].returncode = 1
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


def test_missing_help(investigation, clock):
    investigation.capabilities = []
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"


@pytest.mark.parametrize("path", ["relative", "//host/path", "/a/../b", "/a\nb", "/a\x00b", "/a\\b"])
def test_unsafe_path_strings(path):
    with pytest.raises(ValueError): absolute_posix(path)


@pytest.mark.parametrize("path", ["/root", "/root/-option", "/root-evil/a", "/a"])
def test_root_not_a_public_docroot(path):
    with pytest.raises(ValueError): relative_root("/root",path)


def test_duplicate_or_forged_scope_is_rejected(investigation):
    data = investigation.model_dump(mode="json")
    data["candidates"] *= 2
    with pytest.raises(ValidationError): DocrootInvestigation.model_validate(data)
    data = investigation.model_dump(mode="json")
    data["parent_domain"] = "other.test"
    with pytest.raises(ValidationError): DocrootInvestigation.model_validate(data)


def test_shlex_display_keeps_spaces_one_argument(investigation, clock):
    import shlex
    investigation.candidates[0].path = investigation.candidates[0].realpath = investigation.subscription_root + "/space name/httpdocs"
    result = propose_docroot(investigation, now=clock)
    assert shlex.split(result["command_display"]) == result["command_proposal"]


def test_short_update_alias_is_not_replaced_by_unseen_long_flag(investigation, clock):
    investigation.capabilities[0].stdout = "-u <name>\n-www-root <path>\n-domain <parent>"
    assert propose_docroot(investigation, now=clock)["command_proposal"][3] == "-u"


def test_unresolved_second_candidate_blocks_even_with_one_good(investigation, clock):
    second = investigation.candidates[0].model_copy(deep=True)
    second.path = second.realpath = investigation.subscription_root + "/unclear"
    second.matches_instance = None
    investigation.candidates.append(second)
    assert propose_docroot(investigation, now=clock)["status"] == "blocked"
    second.matches_instance = False
    assert propose_docroot(investigation, now=clock)["status"] == "proposal_only"
