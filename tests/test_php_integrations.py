"""PHP syntax and isolated permission contracts; NOT live Plesk/WordPress tests."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PHP = shutil.which("php")
pytestmark = pytest.mark.skipif(PHP is None, reason="PHP executable not installed")


@pytest.mark.parametrize("relative", ["wordpress/fixplesk-agent/fixplesk-agent.php", "plesk/htdocs/index.php", "plesk/plib/controllers/IndexController.php", "plesk/plib/views/scripts/index/index.phtml"])
def test_php_syntax(relative):
    result = subprocess.run([PHP, "-l", str(ROOT / "integrations" / relative)], text=True, capture_output=True)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("tls,admin,multisite,network,expected", [(False, True, False, False, False), (True, False, False, False, False), (True, True, False, False, True), (True, True, True, False, False), (True, True, True, True, True)])
def test_agent_permission_contract(tls, admin, multisite, network, expected, tmp_path):
    plugin = json.dumps(str(ROOT / "integrations/wordpress/fixplesk-agent/fixplesk-agent.php"))
    b = lambda x: "true" if x else "false"
    script = f'''<?php
    define('ABSPATH', '/unavailable/');
    class WP_Error {{ public function __construct(...$args) {{}} }}
    function add_action(...$args) {{}}
    function is_ssl() {{ return {b(tls)}; }}
    function is_multisite() {{ return {b(multisite)}; }}
    function current_user_can($cap) {{ return $cap === 'manage_options' ? {b(admin)} : {b(network)}; }}
    require {plugin};
    echo json_encode(fixplesk_agent_permissions() === true);
    '''
    file = tmp_path / "permissions.php"
    file.write_text(script)
    result = subprocess.run([PHP, str(file)], text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) is expected


@pytest.mark.parametrize("can_access,owner,domain,expected", [(True, 5, "example.com", 1), (False, 5, "example.com", 0), (True, 6, "example.com", 0), (True, 5, "other.example", 0)])
def test_plesk_current_owner_and_scope(can_access, owner, domain, expected, tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "1.json").write_text(json.dumps({"schema_version": 1, "domain_id": 1, "owner_id": owner,
                                              "domain": domain, "findings": [], "collected_at": "2026-09-15T00:00:00Z"}))
    controller = json.dumps(str(ROOT / "integrations/plesk/plib/controllers/IndexController.php"))
    script = '''<?php
    class Req { public function getParam($key, $default) { return '1'; } }
    class Resp { public $code = 200; public function setHttpResponseCode($code) { $this->code = $code; } }
    class pm_Controller_Action {
      public $view; public $resp;
      public function __construct() { $this->view = new stdClass(); $this->resp = new Resp(); }
      public function getRequest() { return new Req(); }
      public function getResponse() { return $this->resp; }
    }
    class Client {
      public function hasAccessToDomain($id) { return ACCESS; }
      public function getId() { return 5; }
      public function isAdmin() { return false; }
    }
    class pm_Session { public static function isExist() { return true; } public static function getClient() { return new Client(); } }
    class pm_Domain {
      public static function getByDomainId($id) { return new self(); }
      public function getId() { return 1; }
      public function getName() { return 'example.com'; }
      public function getClient() { return new Client(); }
    }
    class pm_Context { public static function getVarDir() { return DIRECTORY; } }
    require CONTROLLER;
    $c = new IndexController(); $c->indexAction(); echo count($c->view->reports);
    '''.replace("ACCESS", "true" if can_access else "false").replace("DIRECTORY", json.dumps(str(tmp_path))).replace("CONTROLLER", controller)
    file = tmp_path / "plesk.php"
    file.write_text(script)
    result = subprocess.run([PHP, str(file)], text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    assert int(result.stdout) == expected
