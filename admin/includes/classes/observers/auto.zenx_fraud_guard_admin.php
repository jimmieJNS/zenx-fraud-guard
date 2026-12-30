<?php
if (!defined('IS_ADMIN_FLAG') && PHP_SAPI !== 'cli') { die('Illegal Access'); }
/**
 * zenX Fraud Guard admin: open-flag count badge injected in admin footer
 * on the orders page, linking to the review queue.
 * @license GNU General Public License v2.0
 */
class zcObserverZenxFraudGuardAdmin extends base
{
    public function __construct()
    {
        $this->attach($this, ['NOTIFY_ADMIN_FOOTER_END']);
    }
    public function updateNotifyAdminFooterEnd(&$callingClass, $notifier)
    {
        if (empty($_SESSION['admin_id'])) return;
        $cmd = (string)($_GET['cmd'] ?? '');
        if ($cmd !== 'orders' && basename((string)($_SERVER['SCRIPT_NAME'] ?? '')) !== 'orders.php') return;
        global $db;
        try {
            $p = defined('DB_PREFIX') ? (string)DB_PREFIX : '';
            $r = $db->Execute("SELECT COUNT(*) AS c FROM " . $p . "zenx_fraud_flags WHERE status = 'open'");
            $n = $r->EOF ? 0 : (int)$r->fields['c'];
            if ($n <= 0) return;
            $url = zen_href_link('zenx_fraud_guard', 'tab=queue');
            echo '<div style="position:fixed;right:16px;bottom:68px;z-index:9999;background:#b42318;color:#fff;'
                . 'padding:10px 14px;border-radius:999px;font-weight:700;box-shadow:0 4px 16px rgba(0,0,0,.35)">'
                . '<a href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '" style="color:#fff;text-decoration:none">'
                . 'Fraud Guard: ' . $n . ' open flag' . ($n === 1 ? '' : 's') . ' - review</a></div>';
        } catch (Throwable $e) {
        }
    }
}
