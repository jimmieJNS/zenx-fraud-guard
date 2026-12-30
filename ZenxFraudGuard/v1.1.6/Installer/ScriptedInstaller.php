<?php
if (!defined('IS_ADMIN_FLAG') && PHP_SAPI !== 'cli') { die('Illegal Access'); }
use Zencart\PluginSupport\ScriptedInstaller as ScriptedInstallBase;

class ScriptedInstaller extends ScriptedInstallBase
{
    protected function executeInstall()
    {
        global $db;
        $db->Execute("CREATE TABLE IF NOT EXISTS " . (defined('DB_PREFIX') ? DB_PREFIX : '') . "zenx_fraud_alert_snoozes (admin_id int NOT NULL, alert_key int NOT NULL, snooze_until date NOT NULL, date_created datetime NOT NULL, PRIMARY KEY (admin_id, alert_key)) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4");
        if (!defined('IS_ADMIN_FLAG')) define('IS_ADMIN_FLAG', true);
        require_once dirname(__DIR__) . '/catalog/includes/classes/ZenxFraudGuardManager.php';
        ZenxFraudGuardManager::ensureSchema();
        zen_deregister_admin_pages(['toolsZenxFraudGuard']);
        zen_register_admin_page('toolsZenxFraudGuard', 'BOX_TOOLS_ZENX_FRAUD_GUARD',
            'FILENAME_ZENX_FRAUD_GUARD', '', 'tools', 'Y', 21);
        $db->Execute("INSERT IGNORE INTO " . TABLE_ADMIN_PAGES_TO_PROFILES . " (profile_id, page_key)
            VALUES (1, 'toolsZenxFraudGuard')");
        parent::executeInstall();
    }
    protected function executeUpgrade($oldVersion = null)
    {
        $this->executeInstall();
        parent::executeUpgrade($oldVersion);
    }
    protected function executeUninstall()
    {
        // Flag/blocklist/audit data kept on uninstall.
        zen_deregister_admin_pages(['toolsZenxFraudGuard']);
        parent::executeUninstall();
    }
}
