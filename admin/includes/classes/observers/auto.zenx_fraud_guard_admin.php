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
        $this->handleSnooze();
        $this->attach($this, ['NOTIFY_ADMIN_FOOTER_END']);
    }
    public function updateNotifyAdminFooterEnd(&$callingClass, $notifier)
    {
        if (empty($_SESSION['admin_id'])) return;
        $cmd = (string)($_GET['cmd'] ?? '');
        if ($cmd !== 'orders' && basename((string)($_SERVER['SCRIPT_NAME'] ?? '')) !== 'orders.php') return;
        $bs = $this->bannerSettings();
        if (($bs['alert_banner_enabled'] ?? '1') !== '1') return; // banner off in Rules; queue unchanged
        global $db;
        try {
            $p = defined('DB_PREFIX') ? (string)DB_PREFIX : '';
            $this->ensureSnoozeTable();
            // v1.1.6: flags primary key is flag_id (was SELECT id, which
            // fatalled and the banner never rendered).
            $r = $db->Execute("SELECT flag_id AS id, orders_id FROM " . $p . "zenx_fraud_flags WHERE status = 'open' AND NOT EXISTS (SELECT 1 FROM " . $this->snoozeTable() . " sn WHERE sn.admin_id = " . (int)$_SESSION['admin_id'] . " AND sn.alert_key = " . $p . "zenx_fraud_flags.flag_id AND sn.snooze_until >= CURDATE()) ORDER BY orders_id");
            $ids = []; $keys = [];
            while (!$r->EOF) {
                $ids[] = (int)$r->fields['orders_id']; $keys[] = (int)$r->fields['id'];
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
                . $this->snoozeControls('zenx-fraud-alert', $keys)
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


    /** Store settings for the banner (defaults when unset/unreadable). */
    private function bannerSettings() {
        $out = ['alert_banner_enabled' => '1', 'alert_snooze_days' => '5,10,15,20,25', 'alert_days' => '60'];
        global $db;
        try {
            $r = $db->Execute("SELECT setting_key, setting_value FROM "
                . (defined('DB_PREFIX') ? (string)DB_PREFIX : '') . 'zenx_fraud_settings');
            while (!$r->EOF) {
                $out[(string)$r->fields['setting_key']] = (string)$r->fields['setting_value'];
                $r->MoveNext();
            }
        } catch (Throwable $e) {
        }
        return $out;
    }
    /** Custom Remind-me-in day choices: positive whole days, max 365,
     *  de-duplicated, sorted, at most 10; invalid falls back to defaults. */
    private function snoozeDayChoices() {
        $s = $this->bannerSettings();
        $days = [];
        foreach (explode(',', (string)($s['alert_snooze_days'] ?? '')) as $part) {
            $part = trim($part);
            if ($part === '' || !ctype_digit($part)) continue;
            $d = (int)$part;
            if ($d >= 1 && $d <= 365) $days[$d] = $d;
        }
        $days = array_values($days);
        sort($days);
        $days = array_slice($days, 0, 10);
        return $days !== [] ? $days : [5, 10, 15, 20, 25];
    }
    private function snoozeTable() { return (defined('DB_PREFIX') ? (string)DB_PREFIX : '') . 'zenx_fraud_alert_snoozes'; }
    private function ensureSnoozeTable() {
        global $db;
        $db->Execute("CREATE TABLE IF NOT EXISTS " . $this->snoozeTable() . " (admin_id int NOT NULL, alert_key int NOT NULL, snooze_until date NOT NULL, date_created datetime NOT NULL, PRIMARY KEY (admin_id, alert_key)) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4");
    }
    private function handleSnooze() {
        if (($_POST['zenx_snooze_plugin'] ?? '') !== 'fraud') return;
        header('Content-Type: application/json');
        $days = (int)($_POST['zenx_snooze_days'] ?? 0);
        $token = (string)($_POST['securityToken'] ?? '');
        if (empty($_SESSION['admin_id']) || !in_array($days, $this->snoozeDayChoices(), true)
            || empty($_SESSION['securityToken']) || !hash_equals((string)$_SESSION['securityToken'], $token)) {
            echo json_encode(['ok'=>false]); exit;
        }
        global $db;
        try {
            $this->ensureSnoozeTable();
            $keys = array_filter(array_map('intval', explode(',', (string)($_POST['zenx_snooze_keys'] ?? ''))));
            foreach ($keys as $k) {
                $db->Execute("REPLACE INTO " . $this->snoozeTable()
                    . " (admin_id, alert_key, snooze_until, date_created) VALUES ("
                    . (int)$_SESSION['admin_id'] . ", " . $k
                    . ", DATE_ADD(CURDATE(), INTERVAL " . $days . " DAY), NOW())");
            }
            echo json_encode(['ok'=>true,'days'=>$days,'count'=>count($keys)]);
        } catch (Throwable $e) { echo json_encode(['ok'=>false]); }
        exit;
    }
    private function snoozeControls($bannerId, $keys) {
        $opts = '';
        foreach ($this->snoozeDayChoices() as $d) $opts .= '<option value="' . $d . '">' . $d . ' days</option>';
        $token = htmlspecialchars((string)($_SESSION['securityToken'] ?? ''), ENT_QUOTES, 'UTF-8');
        return '<span style="display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap">'
            . '<label style="font-weight:700">Remind me in <select id="' . $bannerId . '-snooze-days" '
            . 'style="border-radius:999px;padding:4px 8px;font-weight:700">' . $opts . '</select></label>'
            . '<button type="button" title="Snooze this alert" aria-label="Snooze this alert" '
            . 'onclick="(function(){var b=document.getElementById(\'' . $bannerId . '\');'
            . 'var d=document.getElementById(\'' . $bannerId . '-snooze-days\').value;'
            . 'var fd=new FormData();fd.append(\'zenx_snooze_plugin\',\'fraud\');'
            . 'fd.append(\'zenx_snooze_days\',d);fd.append(\'zenx_snooze_keys\',\'' . implode(',', $keys) . '\');'
            . 'fd.append(\'securityToken\',\'' . $token . '\');'
            . 'fetch(window.location.href,{method:\'POST\',body:fd,credentials:\'same-origin\'})'
            . '.then(function(r){return r.json();}).then(function(j){if(j&&j.ok){b.style.display=\'none\';}});})()" '
            . 'style="background:transparent;border:1px solid rgba(255,255,255,.7);color:#fff;'
            . 'border-radius:999px;padding:4px 10px;font-weight:700;cursor:pointer">Snooze</button></span>';
    }
}
