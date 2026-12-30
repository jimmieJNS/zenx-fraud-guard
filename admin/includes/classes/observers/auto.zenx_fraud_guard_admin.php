<?php
if (!defined('IS_ADMIN_FLAG') && PHP_SAPI !== 'cli') { die('Illegal Access'); }
/**
 * zenX Fraud Guard admin: open-flag inline banner at the top of the
 * orders page with an X Remind me next time dismiss (page view only).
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
            $r = $db->Execute("SELECT orders_id FROM " . $p . "zenx_fraud_flags WHERE status = 'open' ORDER BY orders_id");
            $ids = [];
            while (!$r->EOF) {
                $ids[] = (int)$r->fields['orders_id'];
                $r->MoveNext();
            }
            $n = count($ids);
            if ($n <= 0) return;
            $url = zen_href_link('zenx_fraud_guard', 'tab=queue');
            $held = implode(', ', array_map(static function ($id) { return '#' . $id; }, array_slice($ids, 0, 5)));
            if ($n > 5) $held .= ', +' . ($n - 5) . ' more';
            echo '<div id="zenx-fraud-alert" role="alert" style="background:#b42318;color:#fff;'
                . 'padding:10px 14px;border-radius:8px;font-weight:700;margin:10px 0;'
                . 'display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap">'
                . '<a href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '" style="color:#fff;text-decoration:none">'
                . 'Fraud Guard: ' . $n . ' open flag' . ($n === 1 ? '' : 's') . ' (' . htmlspecialchars($held, ENT_QUOTES, 'UTF-8') . ') - review</a>'
                . '<button type="button" title="Remind me next time" aria-label="Dismiss, remind me next time"'
                . ' onclick="document.getElementById(\'zenx-fraud-alert\').style.display=\'none\'"'
                . ' style="background:transparent;border:1px solid rgba(255,255,255,.7);color:#fff;'
                . 'border-radius:999px;padding:4px 10px;font-weight:700;cursor:pointer">'
                . '&times; Remind me next time</button></div>'
                . '<script>(function(){var b=document.getElementById("zenx-fraud-alert");'
                . 'var h=document.querySelector("h1");'
                . 'if(b&&h&&h.parentNode){h.parentNode.insertBefore(b,h);}else if(b&&document.body){document.body.insertBefore(b,document.body.firstChild);}})();</script>';
        } catch (Throwable $e) {
        }
    }
}
