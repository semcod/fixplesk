<?php
/** Read-only view; there is no shell, Python invocation or arbitrary file endpoint. */
class IndexController extends pm_Controller_Action
{
    public function indexAction()
    {
        $this->view->pageTitle = 'fixplesk Diagnostics';
        $this->view->reports = array();
        $this->view->domains = array();
        $this->view->notice = '';
        if (!pm_Session::isExist()) {
            $this->getResponse()->setHttpResponseCode(403);
            $this->view->notice = 'Wymagana sesja Plesk.';
            return;
        }
        $client = pm_Session::getClient();
        $requested = $this->getRequest()->getParam('domain_id', '');
        if ($requested !== '' && (!is_scalar($requested) || !preg_match('/^[1-9][0-9]{0,9}$/D', (string) $requested))) {
            $this->getResponse()->setHttpResponseCode(400);
            $this->view->notice = 'Nieprawidłowy identyfikator domeny.';
            return;
        }
        if ($requested !== '') {
            // Check permission BEFORE looking up any domain or reading any report.
            if (!$client->hasAccessToDomain((int) $requested)) {
                $this->getResponse()->setHttpResponseCode(403);
                $this->view->notice = 'Brak dostępu do domeny.';
                return;
            }
            $domains = array(pm_Domain::getByDomainId((int) $requested));
        } else {
            $domains = $client->isAdmin() ? pm_Domain::getAllDomains() : pm_Domain::getDomainsByClient($client);
        }
        $rows = array();
        $names = array();
        $directory = rtrim(pm_Context::getVarDir(), '/') . '/reports';
        foreach ($domains as $domain) {
            $id = (int) $domain->getId();
            if (!$client->hasAccessToDomain($id)) {
                continue;
            }
            $names[$id] = $domain->getName();
            $path = $directory . '/' . $id . '.json';
            if (is_link($directory) || is_link($path) || !is_file($path) || !is_readable($path)) {
                continue;
            }
            $handle = fopen($path, 'rb');
            if ($handle === false) {
                continue;
            }
            $body = stream_get_contents($handle, 1000001);
            fclose($handle);
            if (!is_string($body) || strlen($body) > 1000000) {
                continue;
            }
            $report = json_decode($body, true, 32);
            if (!is_array($report) || ($report['schema_version'] ?? null) !== 1 ||
                (int) ($report['domain_id'] ?? 0) !== $id ||
                (int) ($report['owner_id'] ?? 0) !== (int) $domain->getClient()->getId() ||
                ($report['domain'] ?? '') !== $domain->getName() ||
                !is_array($report['findings'] ?? null)) {
                continue; // Includes stale reports after owner/domain transfer.
            }
            $report['findings'] = array_slice($report['findings'], 0, 200);
            $rows[] = $report;
        }
        $this->view->domains = $names;
        $this->view->reports = $rows;
        $this->view->notice = 'Raporty okresowe, nie monitoring w czasie rzeczywistym. Brak raportu/rozpoznań nie oznacza zdrowej witryny. Operacje wykonuje administrator z CLI.';
    }
}
