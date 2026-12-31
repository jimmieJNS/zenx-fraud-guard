<?php
if (!defined('IS_ADMIN_FLAG') && !is_file('includes/application_top.php')) { die('Illegal Access'); }
/** Tools > zenX Fraud Guard: review queue, rules, blocklist, scan, audit. */
require 'includes/application_top.php';
global $db, $messageStack;
require_once dirname(__DIR__) . '/catalog/includes/classes/ZenxFraudGuardManager.php';
ZenxFraudGuardManager::ensureSchema();

function zfg_e($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
$adminName = 'admin';
$aid = (int)($_SESSION['admin_id'] ?? 0);
if ($aid > 0) {
    $r = $db->Execute("SELECT admin_name FROM " . TABLE_ADMIN . " WHERE admin_id = " . $aid . " LIMIT 1");
    if (!$r->EOF) $adminName = (string)$r->fields['admin_name'];
}
$tab = (string)($_GET['tab'] ?? 'queue');
if (!in_array($tab, ['queue', 'rules', 'blocklist', 'scan', 'audit', 'help'], true)) $tab = 'queue';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['securityToken'])
        || !hash_equals((string)($_SESSION['securityToken'] ?? ''), (string)$_POST['securityToken'])) {
        $messageStack->add_session('Security token mismatch. Please try again.', 'error');
        zen_redirect(zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=' . $tab));
    }
    $action = (string)($_POST['zfg_action'] ?? '');
    $oid = (int)($_POST['orders_id'] ?? 0);
    $note = trim((string)($_POST['note'] ?? ''));
    if ($action === 'clear' && $oid > 0) {
        $rel = ZenxFraudGuardManager::clearFlag($oid, $adminName, $note, !empty($_POST['release']));
        $messageStack->add_session('Order #' . $oid . ' cleared'
            . ($rel ? ' and released to Processing - labels unblocked.' : '.'), 'success');
        $tab = 'queue';
    } elseif ($action === 'confirm' && $oid > 0) {
        $refund = ZenxFraudGuardManager::confirmFlag($oid, $adminName, $note, !empty($_POST['auto_refund']));
        if (!empty($_POST['block_email'])) {
            $o = $db->Execute("SELECT customers_email_address, ip_address FROM " . TABLE_ORDERS
                . " WHERE orders_id = " . $oid);
            if (!$o->EOF) {
                foreach (['email' => strtolower(trim((string)$o->fields['customers_email_address'])),
                          'ip' => trim((string)$o->fields['ip_address'])] as $type => $val) {
                    if ($val !== '') {
                        $db->Execute("INSERT IGNORE INTO " . ZenxFraudGuardManager::tables()['blocklist']
                            . " (block_type, block_value, note, added_by, date_added) VALUES ('" . $type
                            . "', '" . zen_db_input($val) . "', 'Confirmed fraud order #" . $oid . "', '"
                            . zen_db_input($adminName) . "', NOW())");
                    }
                }
            }
        }
        $refundType = in_array($refund['outcome'], ['voided', 'refunded', 'already'], true) ? 'success'
            : (in_array($refund['outcome'], ['manual', 'skipped'], true) ? 'warning' : 'error');
        $messageStack->add_session('Order #' . $oid . ' confirmed fraud - do not ship. '
            . $refund['message'], $refundType);
        $tab = 'queue';
    } elseif ($action === 'retry_refund' && $oid > 0) {
        $refund = ZenxFraudGuardManager::retryRefund($oid, $adminName);
        $refundType = in_array($refund['outcome'], ['voided', 'refunded', 'already'], true) ? 'success'
            : (in_array($refund['outcome'], ['manual', 'skipped'], true) ? 'warning' : 'error');
        $messageStack->add_session('Order #' . $oid . ' void/refund retry: '
            . $refund['message'], $refundType);
        $tab = 'queue';
    } elseif ($action === 'hold' && $oid > 0) {
        $s = ZenxFraudGuardManager::settings();
        $ok = ZenxFraudGuardManager::moveToHeld($oid, $s, 'Fraud Guard: manually held by ' . $adminName . '.');
        ZenxFraudGuardManager::audit($adminName, 'manual_hold', $oid, $ok ? 'held' : 'not held (status)');
        $messageStack->add_session($ok ? 'Order #' . $oid . ' moved to Held for Review.'
            : 'Order #' . $oid . ' could not be held (only Pending/Processing orders move).', $ok ? 'success' : 'error');
        $tab = 'queue';
    } elseif ($action === 'rescore' && $oid > 0) {
        $res = ZenxFraudGuardManager::evaluate($oid, ['who' => $adminName, 'force' => true]);
        $messageStack->add_session($res ? 'Order #' . $oid . ' re-scored: ' . $res['score']
            . ' (' . $res['level'] . ').' : 'Order #' . $oid . ' scored low - no flag.', 'success');
        $tab = 'queue';
    } elseif ($action === 'save_rules') {
        $vals = [];
        foreach (array_keys(ZenxFraudGuardManager::defaults()) as $k) {
            $vals[$k] = (string)($_POST[$k] ?? '');
        }
        foreach (['enabled', 'auto_hold_high', 'alert_email_enabled', 'auto_void_refund', 'alert_banner_enabled'] as $cb) {
            $vals[$cb] = !empty($_POST[$cb]) ? '1' : '0';
        }
        ZenxFraudGuardManager::saveSettings($vals);
        ZenxFraudGuardManager::audit($adminName, 'rules_saved', 0, '');
        $messageStack->add_session('Fraud Guard rules saved.', 'success');
        $tab = 'rules';
    } elseif ($action === 'block_add') {
        $type = (string)($_POST['block_type'] ?? 'email');
        $val = strtolower(trim((string)($_POST['block_value'] ?? '')));
        if ($type === 'phone') $val = preg_replace('/[^0-9]/', '', $val);
        if (in_array($type, ['email', 'ip', 'phone', 'postcode'], true) && $val !== '') {
            $db->Execute("INSERT IGNORE INTO " . ZenxFraudGuardManager::tables()['blocklist']
                . " (block_type, block_value, note, added_by, date_added) VALUES ('" . $type . "', '"
                . zen_db_input($val) . "', '" . zen_db_input($note) . "', '"
                . zen_db_input($adminName) . "', NOW())");
            ZenxFraudGuardManager::audit($adminName, 'blocklist_add', 0, $type . ' ' . $val);
            $messageStack->add_session('Blocklisted ' . $type . ' ' . $val . '.', 'success');
        }
        $tab = 'blocklist';
    } elseif ($action === 'block_delete') {
        $db->Execute("DELETE FROM " . ZenxFraudGuardManager::tables()['blocklist']
            . " WHERE block_id = " . (int)($_POST['block_id'] ?? 0));
        ZenxFraudGuardManager::audit($adminName, 'blocklist_delete', 0, (string)($_POST['block_id'] ?? ''));
        $messageStack->add_session('Blocklist entry removed.', 'success');
        $tab = 'blocklist';
    } elseif ($action === 'scan') {
        $res = ZenxFraudGuardManager::scanRecent((int)($_POST['days'] ?? 30), $adminName);
        $messageStack->add_session('Scanned ' . $res['scanned'] . ' orders: ' . $res['flagged']
            . ' flagged, ' . $res['high'] . ' high. Old orders were flagged only, not moved.', 'success');
        $tab = 'queue';
    }
    zen_redirect(zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=' . $tab));
}

$s = ZenxFraudGuardManager::settings();
$t = ZenxFraudGuardManager::tables();
$counts = ['open' => 0, 'high' => 0, 'medium' => 0, 'cleared' => 0, 'confirmed' => 0, 'blocked' => 0];
$r = $db->Execute("SELECT status, level, COUNT(*) AS c FROM " . $t['flags'] . " GROUP BY status, level");
while (!$r->EOF) {
    if ($r->fields['status'] === 'open') {
        $counts['open'] += (int)$r->fields['c'];
        if ($r->fields['level'] === 'high') $counts['high'] += (int)$r->fields['c'];
        if ($r->fields['level'] === 'medium') $counts['medium'] += (int)$r->fields['c'];
    } elseif (isset($counts[$r->fields['status']])) {
        $counts[$r->fields['status']] += (int)$r->fields['c'];
    }
    $r->MoveNext();
}
$rb = $db->Execute("SELECT COUNT(*) AS c FROM " . $t['blocklist']);
$counts['blocked'] = $rb->EOF ? 0 : (int)$rb->fields['c'];
$counts['archived'] = $counts['cleared'] + $counts['confirmed'];
$counts['all'] = $counts['open'] + $counts['archived'];
$ra = $db->Execute("SELECT COUNT(*) AS c FROM " . $t['audit']);
$counts['audit'] = $ra->EOF ? 0 : (int)$ra->fields['c'];
// List pagination: per-page setting (default 25), 10/25/50/100 override.
$perPageSetting = max(5, min(200, (int)($s['list_per_page'] ?? 25)));
$perPage = in_array((int)($_GET['per_page'] ?? 0), [10, 25, 50, 100], true)
    ? (int)$_GET['per_page'] : $perPageSetting;
$zfgValidDate = static fn($v) => is_string($v) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $v)
    && checkdate((int)substr($v, 5, 2), (int)substr($v, 8, 2), (int)substr($v, 0, 4)) ? $v : '';
$zfgPager = static function (array $params, int $cur, int $total) use ($perPage): string {
    $pages = max(1, (int)ceil($total / $perPage));
    $shown = $total === 0 ? 0 : min($perPage, $total - ($cur - 1) * $perPage);
    $from = $total === 0 ? 0 : ($cur - 1) * $perPage + 1;
    $html = '<nav class="zfg-pager" aria-label="List pages"><span>Showing '
        . $from . '&ndash;' . ($total === 0 ? 0 : $from + $shown - 1)
        . ' of ' . $total . ' &middot; Page ' . $cur . ' of ' . $pages . '</span> ';
    $link = static function (int $p, string $label, bool $current = false) use ($params): string {
        if ($current) return '<strong aria-current="page">' . zfg_e($label) . '</strong> ';
        return '<a href="' . zen_href_link(FILENAME_ZENX_FRAUD_GUARD,
            http_build_query($params + ['page' => $p])) . '">' . zfg_e($label) . '</a> ';
    };
    if ($cur > 1) $html .= $link($cur - 1, '‹ Prev');
    $lo = max(1, min($cur - 2, $pages - 4));
    for ($p = $lo; $p <= min($pages, $lo + 4); $p++) $html .= $link($p, (string)$p, $p === $cur);
    if ($cur < $pages) $html .= $link($cur + 1, 'Next ›');
    return $html . '</nav>';
};
$zfgPerPageOptions = static function () use ($perPage, $perPageSetting): string {
    $html = '';
    foreach (array_unique([$perPageSetting, 10, 25, 50, 100]) as $n) {
        $html .= '<option value="' . (int)$n . '"'
            . ($perPage === (int)$n ? ' selected' : '') . '>' . (int)$n . '</option>';
    }
    return $html;
};
$token = htmlspecialchars((string)($_SESSION['securityToken'] ?? ''), ENT_QUOTES, 'UTF-8');
?>
<?php require DIR_WS_INCLUDES . 'admin_html_head.php'; ?>
<style>
/* zenX Fraud Guard v1.1.0 admin layout (Quote-to-Order style): pill tabs,
   stat cards, label-left setting rows, sticky save bar, explicit dark mode. */
.zenx-fg{--fg-card:#fff;--fg-text:#1c2733;--fg-muted:#5b6b7d;--fg-border:#dbe3ec;
 --fg-soft:#f4f6f9;--fg-input:#fff;--fg-accent:#b42318;--fg-accent-text:#b42318;
 --fg-link:#175cd3;--fg-note:#fff4e5;--fg-note-text:#7a2e0e;--fg-note-border:#f0c36d;
 max-width:1400px;padding:18px 22px 90px;color:var(--fg-text)}
body.zenx-admin-skin.zenx-dark .zenx-fg,body.zenx-dark .zenx-fg,
[data-bs-theme="dark"] .zenx-fg,body.dark .zenx-fg{
 --fg-card:#1e242e;--fg-text:#e8edf3;--fg-muted:#9aa7b5;--fg-border:#39424f;
 --fg-soft:#161b22;--fg-input:#161b22;--fg-accent-text:#f0a49c;--fg-link:#8fc1f0;
 --fg-note:#3a2f14;--fg-note-text:#fcd34d;--fg-note-border:#8a6d1f}
.zenx-fg *{box-sizing:border-box}
.zenx-fg h1{font-weight:700;margin:0 0 4px;color:var(--fg-text)}
.zenx-fg h2,.zenx-fg h3{color:var(--fg-text)}
.zenx-fg a{color:var(--fg-link)}
.zenx-fg .zfg-ver{display:inline-block;vertical-align:4px;margin-left:10px;padding:2px 11px;
 border-radius:999px;background:#e8eef5;color:#1b3a5c;font-size:13px;font-weight:700}
body.zenx-admin-skin.zenx-dark .zenx-fg .zfg-ver,body.zenx-dark .zenx-fg .zfg-ver,
[data-bs-theme="dark"] .zenx-fg .zfg-ver,body.dark .zenx-fg .zfg-ver{background:#2c3846;color:#c7d5e4}
.zenx-fg .zfg-sub{color:var(--fg-muted);margin:0 0 12px;max-width:980px}
.zenx-fg .zfg-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:14px 0 4px}
.zenx-fg .zfg-stat{display:block;background:var(--fg-card);border:1px solid var(--fg-border);
 border-top:4px solid #667085;border-radius:12px;padding:12px 16px;text-decoration:none;color:var(--fg-text)}
.zenx-fg .zfg-stat:hover{text-decoration:none;border-color:var(--fg-accent-text)}
.zenx-fg .zfg-stat .n{display:block;font-size:30px;font-weight:800;line-height:1.1;color:var(--fg-text)}
.zenx-fg .zfg-stat .l{display:block;color:var(--fg-muted);font-weight:700;font-size:13px;text-transform:uppercase;letter-spacing:.04em}
.zenx-fg .zfg-stat.s-open{border-top-color:#b42318}.zenx-fg .zfg-stat.s-high{border-top-color:#7a271a}
.zenx-fg .zfg-stat.s-medium{border-top-color:#b54708}.zenx-fg .zfg-stat.s-cleared{border-top-color:#027a48}
.zenx-fg .zfg-stat.s-confirmed{border-top-color:#363f72}.zenx-fg .zfg-stat.s-blocked{border-top-color:#363f72}
.zenx-fg .zfg-tabs{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0;position:sticky;top:0;z-index:30;
 padding:10px 0;background:var(--fg-soft)}
.zenx-fg .zfg-tabs a{padding:11px 26px;font-size:16px;font-weight:700;border-radius:999px;
 border:2px solid var(--fg-accent-text);color:var(--fg-accent-text);background:var(--fg-card);text-decoration:none}
.zenx-fg .zfg-tabs a:hover{text-decoration:none;filter:brightness(.97)}
.zenx-fg .zfg-tabs a.active{background:var(--fg-accent);border-color:var(--fg-accent);color:#fff}
.zenx-fg .zfg-tabs a:focus-visible,.zenx-fg button:focus-visible,.zenx-fg .zfg-chip:focus-visible{
 outline:3px solid var(--fg-link);outline-offset:2px}
.zenx-fg .zfg-card{background:var(--fg-card);border:1px solid var(--fg-border);border-radius:12px;
 padding:16px 18px;margin:14px 0;color:var(--fg-text);box-shadow:0 1px 4px rgba(0,0,0,.06)}
.zenx-fg .zfg-card h2{margin-top:0}
.zenx-fg .zfg-note{background:var(--fg-note);color:var(--fg-note-text);border:1px solid var(--fg-note-border);
 border-radius:10px;padding:11px 14px;margin:12px 0;font-weight:600}
.zenx-fg .zfg-chips{display:flex;gap:8px;flex-wrap:wrap;margin:4px 0 14px}
.zenx-fg .zfg-chip{display:inline-flex;gap:7px;align-items:center;padding:7px 16px;border-radius:999px;
 border:2px solid var(--fg-accent-text);color:var(--fg-accent-text);background:var(--fg-card);
 font-weight:700;text-decoration:none;font-size:14px}
.zenx-fg .zfg-chip:hover{text-decoration:none}
.zenx-fg .zfg-chip.active{background:var(--fg-accent);border-color:var(--fg-accent);color:#fff}
.zenx-fg .zfg-chip .c{background:rgba(127,127,127,.22);border-radius:999px;padding:0 8px;font-size:12px}
.zenx-fg .zfg-pager{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;margin:.75rem 0}
.zenx-fg .zfg-pager a{padding:.35rem .7rem;border:1px solid var(--fg-border);border-radius:.5rem;text-decoration:none}
.zenx-fg .zfg-toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:end;margin:0 0 12px}
.zenx-fg .zfg-toolbar .grow{flex:1 1 260px}
.zenx-fg .zfg-toolbar label{margin-top:0}
.zenx-fg .zfg-table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
.zenx-fg table{width:100%;border-collapse:collapse;min-width:860px}
.zenx-fg th,.zenx-fg td{padding:9px 8px;border-bottom:1px solid var(--fg-border);
 text-align:left;vertical-align:top;color:var(--fg-text)}
.zenx-fg th{color:var(--fg-muted);font-size:13px;text-transform:uppercase;letter-spacing:.03em}
.zenx-fg .badge{display:inline-block;padding:2px 11px;border-radius:999px;font-weight:700;color:#fff;white-space:nowrap;margin:1px 0}
.zenx-fg .b-high{background:#b42318}.zenx-fg .b-medium{background:#b54708}.zenx-fg .b-low{background:#027a48}
.zenx-fg .b-open{background:#b42318}.zenx-fg .b-cleared{background:#027a48}.zenx-fg .b-confirmed{background:#363f72}
.zenx-fg .b-type{background:#e8eef5;color:#1b3a5c}
body.zenx-admin-skin.zenx-dark .zenx-fg .b-type,body.zenx-dark .zenx-fg .b-type,
[data-bs-theme="dark"] .zenx-fg .b-type,body.dark .zenx-fg .b-type{background:#2c3846;color:#c7d5e4}
.zenx-fg input[type="text"],.zenx-fg input[type="search"],.zenx-fg input[type="number"],
.zenx-fg input[type="email"],.zenx-fg select,.zenx-fg textarea{padding:8px 10px;border-radius:8px;
 border:1px solid var(--fg-border);background:var(--fg-input);color:var(--fg-text);max-width:100%}
.zenx-fg input[type="checkbox"]{width:18px;height:18px;vertical-align:-3px;cursor:pointer}
.zenx-fg button{padding:9px 18px;border-radius:999px;border:0;font-weight:700;cursor:pointer;
 background:#2b6cb0;color:#fff;margin:2px 0}
.zenx-fg button:hover{filter:brightness(1.08)}
.zenx-fg button.danger{background:#b42318}.zenx-fg button.good{background:#027a48}
.zenx-fg button.grey{background:#667085}.zenx-fg button.pill-outline{background:var(--fg-card);
 color:var(--fg-accent-text);border:2px solid var(--fg-accent-text);padding:7px 16px}
.zenx-fg label{display:block;font-weight:600;margin:8px 0 3px;color:var(--fg-text)}
.zenx-fg label.zfg-check{font-weight:600;cursor:pointer}
.zenx-fg .hint{color:var(--fg-muted);font-size:13px}
.zenx-fg .zfg-count{color:var(--fg-muted);font-weight:600;margin:8px 0}
.zenx-fg .zfg-empty{color:var(--fg-muted);padding:14px 8px;font-weight:600}
.zenx-fg .zfg-actions form{margin-bottom:10px;padding-bottom:10px;border-bottom:1px dashed var(--fg-border)}
.zenx-fg .zfg-actions form:last-child{border-bottom:0;margin-bottom:0;padding-bottom:0}
.zenx-fg .zfg-actions input[type="text"]{width:230px}
.zenx-fg .zfg-reasons{margin:0;padding-left:18px}
.zenx-fg .zfg-two{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}
.zenx-fg .zfg-two>.zfg-card{margin:0}
/* Rules: Quote-style sections + label-left rows */
.zenx-fg .zfg-set-section{border:1px solid var(--fg-border);border-radius:12px;margin:12px 0;background:var(--fg-card)}
.zenx-fg .zfg-set-section>summary{cursor:pointer;padding:14px 16px;list-style:none;color:var(--fg-text)}
.zenx-fg .zfg-set-section>summary::-webkit-details-marker{display:none}
.zenx-fg .zfg-set-section>summary:before{content:"▸";display:inline-block;margin-right:8px;
 color:var(--fg-accent-text);font-weight:700}
.zenx-fg .zfg-set-section[open]>summary:before{content:"▾"}
.zenx-fg .zfg-set-title{font-size:17px;font-weight:700;color:var(--fg-text)}
.zenx-fg .zfg-set-badge{display:inline-block;margin-left:10px;padding:1px 10px;border-radius:999px;
 background:#e8eef5;color:#1b3a5c;font-size:12px;font-weight:700;vertical-align:2px}
body.zenx-admin-skin.zenx-dark .zenx-fg .zfg-set-badge,body.zenx-dark .zenx-fg .zfg-set-badge,
[data-bs-theme="dark"] .zenx-fg .zfg-set-badge,body.dark .zenx-fg .zfg-set-badge{background:#2c3846;color:#c7d5e4}
.zenx-fg .zfg-set-help{display:block;margin:4px 0 0 22px;color:var(--fg-muted);font-size:13px}
.zenx-fg .zfg-set-body{padding:2px 16px 14px}
.zenx-fg .zfg-set-row{display:grid;grid-template-columns:minmax(220px,360px) 1fr;gap:8px 22px;
 padding:11px 0;border-bottom:1px solid var(--fg-border);align-items:start}
.zenx-fg .zfg-set-row:last-child{border-bottom:0}
.zenx-fg .zfg-set-label label{margin:6px 0 2px}
.zenx-fg .zfg-set-label .help{display:block;color:var(--fg-muted);font-size:13px;font-weight:400}
.zenx-fg .zfg-set-key{display:block;color:var(--fg-muted);font-size:11px;font-family:monospace;margin-top:2px;word-break:break-all}
.zenx-fg .zfg-set-default{display:block;color:var(--fg-muted);font-size:12px;margin-top:4px}
.zenx-fg .zfg-set-field input[type="text"]{width:100%;max-width:460px}
.zenx-fg .zfg-savebar{position:sticky;bottom:0;z-index:20;display:flex;gap:14px;align-items:center;
 justify-content:space-between;flex-wrap:wrap;background:var(--fg-card);
 border-top:2px solid var(--fg-border);padding:12px 4px;margin-top:14px}
.zenx-fg .zfg-dirty{color:var(--fg-muted);font-weight:600}
.zenx-fg .zfg-savebar.dirty-on{border-top-color:#d97706}
.zenx-fg .zfg-savebar.dirty-on .zfg-dirty{color:#b45309}
body.zenx-admin-skin.zenx-dark .zenx-fg .zfg-savebar.dirty-on .zfg-dirty,
body.zenx-dark .zenx-fg .zfg-savebar.dirty-on .zfg-dirty,
[data-bs-theme="dark"] .zenx-fg .zfg-savebar.dirty-on .zfg-dirty,
body.dark .zenx-fg .zfg-savebar.dirty-on .zfg-dirty{color:#fbbf24}
@media (max-width:760px){
 .zenx-fg{padding:12px 10px 70px}
 .zenx-fg .zfg-tabs a{padding:9px 16px;font-size:15px}
 .zenx-fg .zfg-set-row{grid-template-columns:1fr;gap:2px}
 .zenx-fg .zfg-set-help{margin-left:0}
 .zenx-fg .zfg-set-body{padding:2px 10px 12px}
 .zenx-fg .zfg-actions input[type="text"]{width:100%}
}
@media print{
 .zenx-fg .zfg-tabs,.zenx-fg button,.zenx-fg .zfg-toolbar{display:none!important}
 .zenx-fg .zfg-card{background:#fff!important;color:#000!important}
}
</style>
</head>
<body>
<?php require DIR_WS_INCLUDES . 'header.php'; ?>
<div class="zenx-fg">
<h1>zenX Fraud Guard<span class="zfg-ver">v1.1.7</span></h1>
<p class="zfg-sub">Every new checkout order is risk-scored. High-risk orders
<?php echo ($s['auto_hold_high'] === '1') ? 'move to <strong>Held for Review</strong> automatically' : 'are flagged (auto-hold is off)'; ?>.
<strong>Shipping labels are blocked on Held for Review orders and open HIGH flags until cleared and released to Processing.</strong></p>
<div class="zfg-stats">
<a class="zfg-stat s-open" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=queue&status=open'); ?>"><span class="n"><?php echo $counts['open']; ?></span><span class="l">Open flags</span></a>
<a class="zfg-stat s-high" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=queue&status=open'); ?>"><span class="n"><?php echo $counts['high']; ?></span><span class="l">Open high</span></a>
<a class="zfg-stat s-medium" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=queue&status=open'); ?>"><span class="n"><?php echo $counts['medium']; ?></span><span class="l">Open medium</span></a>
<a class="zfg-stat s-cleared" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=queue&status=cleared'); ?>"><span class="n"><?php echo $counts['cleared']; ?></span><span class="l">Cleared legit</span></a>
<a class="zfg-stat s-confirmed" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=queue&status=confirmed'); ?>"><span class="n"><?php echo $counts['confirmed']; ?></span><span class="l">Confirmed fraud</span></a>
<a class="zfg-stat s-cleared" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=queue&status=archived'); ?>"><span class="n"><?php echo $counts['archived']; ?></span><span class="l">Archived (reviewed)</span></a>
<a class="zfg-stat s-blocked" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=blocklist'); ?>"><span class="n"><?php echo $counts['blocked']; ?></span><span class="l">Blocklisted</span></a>
</div>
<nav class="zfg-tabs">
<?php foreach (['queue' => 'Review Queue (' . $counts['open'] . ' open)', 'rules' => 'Rules', 'blocklist' => 'Blocklist (' . $counts['blocked'] . ')', 'scan' => 'Scan Orders', 'audit' => 'Audit Log (' . $counts['audit'] . ')', 'help' => 'Help'] as $k => $label) { ?>
<a class="<?php echo $tab === $k ? 'active' : ''; ?>" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=' . $k); ?>"><?php echo zfg_e($label); ?></a>
<?php } ?>
</nav>

<?php if ($tab === 'queue') {
    // Working list = open flags, highest risk first. Reviewed flags
    // (cleared / confirmed) are the Archived list; nothing is deleted.
    $filter = (string)($_GET['status'] ?? 'open');
    if (!in_array($filter, ['open', 'cleared', 'confirmed', 'archived', 'all'], true)) $filter = 'open';
    $q = trim((string)($_GET['q'] ?? ''));
    $level = (string)($_GET['level'] ?? '');
    if (!in_array($level, ['high', 'medium', 'low'], true)) $level = '';
    $fromDate = $zfgValidDate($_GET['from'] ?? '');
    $toDate = $zfgValidDate($_GET['to'] ?? '');
    $where = $filter === 'all' ? '1=1'
        : ($filter === 'archived' ? "f.status IN ('cleared','confirmed')"
        : "f.status = '" . $filter . "'");
    if ($level !== '') $where .= " AND f.level = '" . $level . "'";
    if ($fromDate !== '') $where .= " AND f.date_added >= '" . $fromDate . " 00:00:00'";
    if ($toDate !== '') $where .= " AND f.date_added <= '" . $toDate . " 23:59:59'";
    if ($q !== '') {
        $where .= " AND (" . (preg_match('/\d/', $q) ? "f.orders_id = " . (int)preg_replace('/\D+/', '', $q) . " OR " : '') . "f.customers_email LIKE '%"
            . zen_db_input($q) . "%' OR o.customers_name LIKE '%" . zen_db_input($q) . "%'"
            . " OR f.reviewed_by LIKE '%" . zen_db_input($q) . "%')";
    }
    $queueFrom = " FROM " . $t['flags'] . " f LEFT JOIN " . TABLE_ORDERS
        . " o ON o.orders_id = f.orders_id WHERE " . $where;
    $rc = $db->Execute("SELECT COUNT(*) AS c" . $queueFrom);
    $totalFlags = $rc->EOF ? 0 : (int)$rc->fields['c'];
    $page = min(max(1, (int)($_GET['page'] ?? 1)),
        max(1, (int)ceil($totalFlags / $perPage)));
    $orderBy = $filter === 'open'
        ? "FIELD(f.level,'high','medium','low'), f.score DESC, f.orders_id DESC"
        : "COALESCE(f.reviewed_at, f.date_added) DESC, f.orders_id DESC";
    $rows = $db->Execute("SELECT f.*, o.customers_name, o.orders_status, o.date_purchased, o.payment_method"
        . $queueFrom . " ORDER BY " . $orderBy
        . " LIMIT " . $perPage . " OFFSET " . (($page - 1) * $perPage));
    $queueParams = ['tab' => 'queue', 'status' => $filter];
    if ($q !== '') $queueParams['q'] = $q;
    if ($level !== '') $queueParams['level'] = $level;
    if ($fromDate !== '') $queueParams['from'] = $fromDate;
    if ($toDate !== '') $queueParams['to'] = $toDate;
    if (isset($_GET['per_page'])) $queueParams['per_page'] = $perPage;
    $chipCounts = ['open' => $counts['open'], 'cleared' => $counts['cleared'],
        'confirmed' => $counts['confirmed'], 'archived' => $counts['archived'],
        'all' => $counts['all']];
?>
<div class="zfg-chips">
<?php foreach (['open' => 'Open', 'cleared' => 'Cleared', 'confirmed' => 'Confirmed fraud', 'archived' => 'Archived (reviewed)', 'all' => 'All'] as $st => $stLabel) { ?>
<a class="zfg-chip<?php echo $filter === $st ? ' active' : ''; ?>"
 href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD,
    http_build_query(['status' => $st] + $queueParams)); ?>"><?php echo $stLabel; ?> <span class="c"><?php echo $chipCounts[$st]; ?></span></a>
<?php } ?>
</div>
<div class="zfg-card">
<form method="get" class="zfg-toolbar">
<input type="hidden" name="cmd" value="zenx_fraud_guard"><input type="hidden" name="tab" value="queue">
<input type="hidden" name="status" value="<?php echo zfg_e($filter); ?>">
<div class="grow"><label for="zfgQ">Search queue</label>
<input type="search" id="zfgQ" name="q" value="<?php echo zfg_e($q); ?>" placeholder="Order #, name, email or reviewer" style="width:100%"></div>
<div><label for="zfgLevel">Risk level</label>
<select id="zfgLevel" name="level"><option value="">All levels</option>
<?php foreach (['high', 'medium', 'low'] as $lv) { ?>
<option value="<?php echo $lv; ?>"<?php echo $level === $lv ? ' selected' : ''; ?>><?php echo ucfirst($lv); ?></option>
<?php } ?></select></div>
<div><label for="zfgFrom">Flagged from</label>
<input type="date" id="zfgFrom" name="from" value="<?php echo zfg_e($fromDate); ?>"></div>
<div><label for="zfgTo">to</label>
<input type="date" id="zfgTo" name="to" value="<?php echo zfg_e($toDate); ?>"></div>
<div><label for="zfgPer">Per page</label>
<select id="zfgPer" name="per_page"><?php echo $zfgPerPageOptions(); ?></select></div>
<button type="submit">Search</button>
<?php if ($q !== '' || $level !== '' || $fromDate !== '' || $toDate !== '') { ?><a class="zfg-chip" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=queue&status=' . $filter); ?>">Clear search</a><?php } ?>
</form>
<?php echo $zfgPager($queueParams, $page, $totalFlags); ?>
<div class="zfg-table-wrap"><table><thead><tr><th>Order</th><th>Risk</th><th>Customer</th><th>Reasons</th><th>Review</th></tr></thead><tbody>
<?php if ($rows->EOF) { ?><tr><td colspan="5" class="zfg-empty">No flags match this list<?php echo $q !== '' || $level !== '' || $fromDate !== '' || $toDate !== '' ? ' and filter' : ''; ?>. Clean.</td></tr><?php }
while (!$rows->EOF) {
    $f = $rows->fields;
    $reasons = json_decode((string)$f['reasons'], true) ?: [];
    $pay = ZenxFraudGuardManager::paymentPreview((int)$f['orders_id']);
    $payLine = $pay['label'] . ' $' . number_format((float)$pay['amount'], 2)
        . ($pay['last4'] !== '' ? ' \u2022' . $pay['last4'] : '')
        . ($pay['ref_trans_id'] !== '' ? ' TransID ' . $pay['ref_trans_id'] : '')
        . ($pay['detail'] !== '' ? ' (' . $pay['detail'] . ')' : '');
    $lastRefund = ZenxFraudGuardManager::latestRefund((int)$f['orders_id']);
    $confirmText = 'Confirm order #' . (int)$f['orders_id'] . ' as fraud? It must not ship. '
        . (in_array($pay['gateway'], ['authorizenet', 'paypal'], true)
            ? 'This will automatically VOID (unsettled) or REFUND (settled) the '
                . $pay['label'] . ' charge of $' . number_format((float)$pay['amount'], 2) . '.'
            : 'No automatic refund is possible for this payment - you will get manual instructions.');
?>
<tr data-zfg-row data-level="<?php echo zfg_e($f['level']); ?>">
<td><strong>#<?php echo (int)$f['orders_id']; ?></strong><br><?php echo zfg_e($f['date_purchased']); ?><br>
$<?php echo number_format((float)$f['order_total'], 2); ?><br><?php echo zfg_e($f['payment_method']); ?><br>
<span class="hint"><?php echo zfg_e($payLine); ?></span><br>
<?php if ($lastRefund) { ?><span class="hint">Void/refund: <?php echo zfg_e($lastRefund['status']); ?>
<?php echo zfg_e($lastRefund['action']); ?> <?php echo zfg_e($lastRefund['detail']); ?></span><br><?php } ?>
<a href="<?php echo zen_href_link(FILENAME_ORDERS, 'oID=' . (int)$f['orders_id'] . '&action=edit'); ?>">Open order</a></td>
<td><span class="badge b-<?php echo zfg_e($f['level']); ?>"><?php echo strtoupper(zfg_e($f['level'])); ?> <?php echo (int)$f['score']; ?></span><br>
<span class="badge b-<?php echo zfg_e($f['status']); ?>"><?php echo zfg_e($f['status']); ?></span></td>
<td><?php echo zfg_e($f['customers_name']); ?><br><?php echo zfg_e($f['customers_email']); ?><br><?php echo zfg_e($f['ip_address']); ?></td>
<td><ul class="zfg-reasons">
<?php foreach ($reasons as $x) { ?><li><?php echo zfg_e($x['label']); ?> (+<?php echo (int)$x['points']; ?>)</li><?php } ?>
</ul>
<?php if ($f['reviewed_by'] !== '') { ?><div class="hint">Reviewed by <?php echo zfg_e($f['reviewed_by']); ?>
<?php echo zfg_e($f['reviewed_at']); ?> <?php echo zfg_e($f['review_note']); ?></div><?php } ?></td>
<td class="zfg-actions">
<?php if ($f['status'] === 'open') { ?>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<input type="text" name="note" placeholder="Note (e.g. called customer, OK)"><br>
<label class="zfg-check"><input type="checkbox" name="release" value="1" checked> Release Held → Processing</label>
<button class="good" name="zfg_action" value="clear">Clear - it's legit</button>
</form>
<form method="post" data-confirm="<?php echo zfg_e($confirmText); ?>">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<input type="text" name="note" placeholder="Note"><br>
<label class="zfg-check"><input type="checkbox" name="block_email" value="1" checked> Blocklist email + IP</label>
<label class="zfg-check"><input type="checkbox" name="auto_refund" value="1" <?php echo ($s['auto_void_refund'] ?? '1') === '1' ? 'checked' : ''; ?>>
Void/refund payment automatically<?php echo in_array($pay['gateway'], ['authorizenet', 'paypal'], true)
    ? ' (' . zfg_e($pay['label']) . ' $' . number_format((float)$pay['amount'], 2) . ')' : ''; ?></label>
<button class="danger" name="zfg_action" value="confirm">Confirm fraud - do not ship</button>
</form>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<button class="grey" name="zfg_action" value="hold">Hold order</button>
<button class="grey" name="zfg_action" value="rescore">Re-score</button>
</form>
<?php } else { ?>
<form method="post" data-confirm="Retry the automatic void/refund for order #<?php echo (int)$f['orders_id']; ?>? The gateway status is checked first, so it cannot credit twice.">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<?php if ($f['status'] === 'confirmed') { ?>
<button class="danger" name="zfg_action" value="retry_refund">Retry void/refund</button>
<?php } ?>
<button class="grey" name="zfg_action" value="rescore">Re-score</button>
</form>
<?php } ?>
</td></tr>
<?php $rows->MoveNext(); } ?>
</tbody></table></div>
<?php echo $zfgPager($queueParams, $page, $totalFlags); ?>
</div>

<?php } elseif ($tab === 'rules') {
    $defaults = ZenxFraudGuardManager::defaults();
    // key => [label, help]  (labels/help left, field right, Quote style)
    $fields = [
        'medium_threshold' => ['Medium risk at score', 'Score at or above this is flagged medium.'],
        'high_threshold' => ['High risk at score', 'Score at or above this is high: auto-held (if on) and labels blocked.'],
        'held_status_id' => ['Held status ID', '0 = find the held status name below.'],
        'held_status_name' => ['Held status name', 'Order status name for held orders.'],
        'release_status_id' => ['Release status ID', '0 = find the release status name below.'],
        'release_status_name' => ['Release status name', 'Order status name a cleared order is released to.'],
        'alert_email' => ['Alert email', 'Blank = store owner email.'],
        'alert_min_level' => ['Alert at level', 'Email alerts start at this risk level.'],
        'alert_subject_template' => ['Alert email subject', 'Placeholders: {order_id}, {level}, {score}.'],
        'alert_body_template' => ['Alert email body', 'Placeholders: {order_id}, {customer_name}, {customer_email}, {total}, {score}, {level}, {level_lower}, {reasons}, {held_status_name}, {release_status_name}.'],
        'label_block_held_message' => ['Label-block message (held order)', 'Shown when labels are blocked on a held order. Placeholders: {order_id}, {held_status_name}, {release_status_name}.'],
        'label_block_flag_message' => ['Label-block message (open HIGH flag)', 'Shown when labels are blocked by an open HIGH flag. Placeholders: {order_id}, {held_status_name}, {release_status_name}.'],
        'pts_gateway_held' => ['Gateway held for review points', 'Payment gateway held the charge for review.'],
        'gateway_held_history_phrase' => ['Gateway-held history phrase', 'Order-history text that means the gateway held the charge. Blank = skip the history match.'],
        'pts_avs_mismatch' => ['AVS mismatch points', 'Billing ZIP/address did not match the card.'],
        'pts_avs_partial' => ['AVS partial points', 'Only part of the AVS check matched.'],
        'pts_cvv_mismatch' => ['CVV mismatch points', 'Card security code did not match.'],
        'pts_same_card_diff_email' => ['Same card, other email points', 'Same card last-4 seen under a different email.'],
        'pts_blocklist' => ['Blocklist match points', 'Email, IP, phone or ZIP is on the Blocklist tab.'],
        'pts_bill_ship_postcode' => ['Billing/delivery ZIP differ points', 'Often a gift or job site - verify, do not assume fraud.'],
        'pts_bill_ship_state' => ['Billing/delivery state differ points', ''],
        'pts_bill_ship_name' => ['Billing/delivery name differ points', ''],
        'pts_disposable_email' => ['Disposable email points', 'Throwaway email domain.'],
        'disposable_email_domains' => ['Disposable email domains', 'Comma list of throwaway email domains.'],
        'pts_free_email_high' => ['Free email + high value points', 'Free email provider on a high-value order.'],
        'free_email_domains' => ['Free email domains', 'Comma list of free email provider domains.'],
        'free_email_min_amount' => ['Free email minimum amount ($)', 'Order total at or above this counts. Blank = reuse the first-order amount.'],
        'postcode_compare_length' => ['Postcode compare length', 'Digits compared for billing/delivery ZIP and postcode blocklist checks.'],
        'pts_guest' => ['Guest checkout points', 'No account was created.'],
        'pts_new_account' => ['New account points', 'Account created inside the window below.'],
        'new_account_hours' => ['New account window (hours)', ''],
        'pts_first_order_high' => ['First order high-value points', 'First order at or above the amount below.'],
        'first_order_amount' => ['First order amount ($)', ''],
        'pts_high_value' => ['High-value order points', 'Order at or above the amount below.'],
        'high_value_amount' => ['High-value amount ($)', ''],
        'pts_velocity' => ['Velocity points', 'Many orders from one email/IP inside the window.'],
        'velocity_count' => ['Velocity order count', 'Orders inside the window that trigger velocity.'],
        'velocity_hours' => ['Velocity window (hours)', ''],
        'pts_duplicate' => ['Duplicate total points', 'Same total seen again recently (possible card testing).'],
        'duplicate_hours' => ['Duplicate window (hours)', ''],
        'scan_days_default' => ['Default scan days', 'Pre-filled days on the Scan Orders tab.'],
        'list_per_page' => ['List rows per page', 'Review Queue and Audit Log rows per page (5-200). Both lists page through everything; no cap hides older flags.'],
        'scan_limit' => ['Scan order limit', 'Most orders scored in one scan.'],
        'refunded_status_id' => ['Refunded status ID', 'Order moves here after a successful void/refund. 0 = find the refunded status name below.'],
        'refunded_status_name' => ['Refunded status name', 'Order status name after a successful void/refund.'],
        'exempt_payment_codes' => ['Exempt payment module codes', 'Comma list. POS / in-store methods are exempt by default and never scored.'],
        'alert_snooze_days' => ['Remind-me-in day choices', 'Your own snooze choices for the Orders banner, comma list of days (1-365, up to 10).'],
    ];
    $sections = [
        ['general', 'General & thresholds', 'On/off, auto-hold, and where the medium/high lines sit.', true,
            ['medium_threshold', 'high_threshold', 'held_status_id', 'held_status_name',
             'release_status_id', 'release_status_name']],
        ['alerts', 'Email alerts', 'Who gets told, and at what risk level.', true,
            ['alert_email', 'alert_min_level', 'alert_subject_template', 'alert_body_template',
             'label_block_held_message', 'label_block_flag_message']],
        ['banner', 'Orders banner', 'The open-flag banner at the top of the Orders page.', true,
            ['alert_snooze_days']],
        ['gateway', 'Gateway & card checks', 'Signals from the payment gateway itself - usually the strongest.', true,
            ['pts_gateway_held', 'gateway_held_history_phrase', 'pts_avs_mismatch', 'pts_avs_partial', 'pts_cvv_mismatch', 'pts_same_card_diff_email']],
        ['identity', 'Address & identity', 'Billing vs delivery and email signals. Mismatches are often legit - verify by phone.', false,
            ['pts_blocklist', 'pts_bill_ship_postcode', 'pts_bill_ship_state', 'pts_bill_ship_name',
             'pts_disposable_email', 'disposable_email_domains', 'pts_free_email_high',
             'free_email_domains', 'free_email_min_amount', 'postcode_compare_length', 'pts_guest']],
        ['value', 'Account & order value', 'New accounts, first orders, and big tickets.', false,
            ['pts_new_account', 'new_account_hours', 'pts_first_order_high', 'first_order_amount',
             'pts_high_value', 'high_value_amount']],
        ['velocity', 'Velocity & duplicates', 'Repeat attempts in a short window.', false,
            ['pts_velocity', 'velocity_count', 'velocity_hours', 'pts_duplicate', 'duplicate_hours']],
        ['scan', 'Scan, lists & exemptions', 'Scan defaults, admin list paging, and payment methods that are never scored.', false,
            ['scan_days_default', 'list_per_page', 'scan_limit', 'exempt_payment_codes']],
        ['refunds', 'Confirm fraud: void / refund', 'When you confirm fraud, automatically void (unsettled) or refund (settled) the Authorize.Net / PayPal charge. The gateway status is checked first, so a retry can never credit twice. Other payment methods get manual instructions.', true,
            ['refunded_status_id', 'refunded_status_name']],
    ];
?>
<div class="zfg-card">
<h2>Rules</h2>
<p>Set any rule's points to <strong>0</strong> to turn that rule off. Changes apply to new orders
and re-scores - nothing changes until you press <strong>Save rules</strong> in the bar at the bottom.</p>
<div class="zfg-toolbar">
<div class="grow"><label for="zfgRulesSearch">Search settings</label>
<input type="search" id="zfgRulesSearch" placeholder="Try: AVS, velocity, threshold, email…" autocomplete="off" style="width:100%"></div>
<div><label>&nbsp;</label>
<button type="button" class="pill-outline" id="zfgExpand">Expand all</button>
<button type="button" class="pill-outline" id="zfgCollapse">Collapse all</button></div>
</div>
<p class="zfg-count" id="zfgRulesCount" aria-live="polite"></p>
<p class="zfg-note" id="zfgRulesNoResults" hidden>No settings match that search. Clear the search box to see everything again.</p>
<form method="post" id="zfgRulesForm">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<?php foreach ($sections as $sec) { [$secId, $secTitle, $secHelp, $secOpen, $secKeys] = $sec; ?>
<details class="zfg-set-section" id="zfg-sec-<?php echo $secId; ?>"<?php echo $secOpen ? ' open' : ''; ?>>
<summary><span class="zfg-set-title"><?php echo zfg_e($secTitle); ?></span><span class="zfg-set-badge"><?php echo count($secKeys) + ($secId === 'general' ? 2 : (($secId === 'alerts' || $secId === 'refunds' || $secId === 'banner') ? 1 : 0)); ?> settings</span>
<span class="zfg-set-help"><?php echo zfg_e($secHelp); ?></span></summary>
<div class="zfg-set-body">
<?php if ($secId === 'general') { ?>
<div class="zfg-set-row" data-search="enabled fraud guard on off">
<div class="zfg-set-label"><label for="zfg-enabled">Fraud Guard enabled</label>
<span class="help">Score every new checkout order.</span><span class="zfg-set-key">enabled</span></div>
<div class="zfg-set-field"><input type="checkbox" id="zfg-enabled" name="enabled" value="1" <?php echo $s['enabled'] === '1' ? 'checked' : ''; ?>></div></div>
<div class="zfg-set-row" data-search="auto-hold high risk held for review">
<div class="zfg-set-label"><label for="zfg-auto_hold_high">Auto-hold high-risk orders</label>
<span class="help">Pending/Processing → Held for Review. Labels stay blocked until released.</span>
<span class="zfg-set-key">auto_hold_high</span></div>
<div class="zfg-set-field"><input type="checkbox" id="zfg-auto_hold_high" name="auto_hold_high" value="1" <?php echo $s['auto_hold_high'] === '1' ? 'checked' : ''; ?>></div></div>
<?php } if ($secId === 'refunds') { ?>
<div class="zfg-set-row" data-search="auto void refund confirm fraud authorizenet paypal">
<div class="zfg-set-label"><label for="zfg-auto_void_refund">Auto void/refund on confirm fraud</label>
<span class="help">Pre-checks the void/refund box in the Review Queue. You can still uncheck it per order.</span>
<span class="zfg-set-key">auto_void_refund</span></div>
<div class="zfg-set-field"><input type="checkbox" id="zfg-auto_void_refund" name="auto_void_refund" value="1" <?php echo ($s['auto_void_refund'] ?? '1') === '1' ? 'checked' : ''; ?>></div></div>
<?php } if ($secId === 'alerts') { ?>
<div class="zfg-set-row" data-search="email alert new flag">
<div class="zfg-set-label"><label for="zfg-alert_email_enabled">Email alert on new flag</label>
<span class="help">Send an email when an order is flagged at or above the alert level.</span>
<span class="zfg-set-key">alert_email_enabled</span></div>
<div class="zfg-set-field"><input type="checkbox" id="zfg-alert_email_enabled" name="alert_email_enabled" value="1" <?php echo $s['alert_email_enabled'] === '1' ? 'checked' : ''; ?>></div></div>
<?php } if ($secId === 'banner') { ?>
<div class="zfg-set-row" data-search="show banner orders alert on off dont show">
<div class="zfg-set-label"><label for="zfg-alert_banner_enabled">Show open-flag banner</label>
<span class="help">Off = don't show the banner at all. The Review Queue still works. Default: on.</span>
<span class="zfg-set-key">alert_banner_enabled</span></div>
<div class="zfg-set-field"><input type="checkbox" id="zfg-alert_banner_enabled" name="alert_banner_enabled" value="1" <?php echo ($s['alert_banner_enabled'] ?? '1') === '1' ? 'checked' : ''; ?>>
<span class="zfg-set-default">Default: on</span></div></div>
<?php } ?>
<?php foreach ($secKeys as $k) { [$label, $help] = $fields[$k]; ?>
<div class="zfg-set-row" data-search="<?php echo zfg_e(strtolower($label . ' ' . $k . ' ' . $help)); ?>">
<div class="zfg-set-label"><label for="zfg-<?php echo $k; ?>"><?php echo zfg_e($label); ?></label>
<?php if ($help !== '') { ?><span class="help"><?php echo zfg_e($help); ?></span><?php } ?>
<span class="zfg-set-key"><?php echo $k; ?></span></div>
<div class="zfg-set-field">
<?php if ($k === 'alert_min_level') { ?>
<select id="zfg-<?php echo $k; ?>" name="<?php echo $k; ?>">
<option value="medium"<?php echo ($s[$k] ?? '') === 'medium' ? ' selected' : ''; ?>>medium</option>
<option value="high"<?php echo ($s[$k] ?? '') === 'high' ? ' selected' : ''; ?>>high</option>
</select>
<?php } elseif (in_array($k, ['alert_body_template', 'label_block_held_message',
    'label_block_flag_message', 'disposable_email_domains', 'free_email_domains'], true)) { ?>
<textarea id="zfg-<?php echo $k; ?>" name="<?php echo $k; ?>" rows="4" style="width:100%"><?php echo zfg_e($s[$k] ?? ''); ?></textarea>
<?php } else { ?>
<input type="text" id="zfg-<?php echo $k; ?>" name="<?php echo $k; ?>" value="<?php echo zfg_e($s[$k] ?? ''); ?>"<?php echo is_numeric($defaults[$k] ?? '') ? ' inputmode="numeric"' : ''; ?>>
<?php } ?>
<span class="zfg-set-default">Default: <?php echo zfg_e(($defaults[$k] ?? '') === '' ? '(blank)' : $defaults[$k]); ?></span>
</div></div>
<?php } ?>
</div></details>
<?php } ?>
<div class="zfg-savebar" id="zfgSaveBar">
<span class="zfg-dirty" id="zfgDirty">No unsaved changes</span>
<button name="zfg_action" value="save_rules">Save rules</button>
</div>
</form></div>

<?php } elseif ($tab === 'blocklist') {
    $rows = $db->Execute("SELECT * FROM " . $t['blocklist'] . " ORDER BY block_type, block_value");
?>
<div class="zfg-two">
<div class="zfg-card"><h2>Add to blocklist</h2>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<label for="zfgBlockType">Type</label>
<select id="zfgBlockType" name="block_type"><option>email</option><option>ip</option><option>phone</option><option>postcode</option></select>
<label for="zfgBlockValue">Value to block</label>
<input type="text" id="zfgBlockValue" name="block_value" placeholder="Value to block" required style="width:100%">
<label for="zfgBlockNote">Note</label>
<input type="text" id="zfgBlockNote" name="note" placeholder="Note" style="width:100%">
<p><button class="danger" name="zfg_action" value="block_add">Add to blocklist</button></p>
</form>
<p class="hint">A blocklist match scores <?php echo (int)$s['pts_blocklist']; ?> points (high risk, auto-held).</p>
</div>
<div class="zfg-card"><h2>How it works</h2>
<p>Confirming fraud in the Review Queue can add that customer's email + IP here automatically.
The next order matching any entry scores maximum and is held before labels can print.</p>
<p class="hint">Removing an entry only stops future matches - it does not clear flags already in the queue.</p>
</div></div>
<div class="zfg-card">
<div class="zfg-toolbar"><div class="grow"><label for="zfgBlockSearch">Search blocklist</label>
<input type="search" id="zfgBlockSearch" data-zfg-filter placeholder="Type, value, note or who added it…" style="width:100%"></div></div>
<p class="zfg-count" data-zfg-count aria-live="polite"></p>
<div class="zfg-table-wrap"><table><thead><tr><th>Type</th><th>Value</th><th>Note</th><th>Added</th><th></th></tr></thead><tbody>
<?php if ($rows->EOF) { ?><tr><td colspan="5" class="zfg-empty">Blocklist is empty.</td></tr><?php }
while (!$rows->EOF) { $b = $rows->fields; ?>
<tr data-zfg-row><td><span class="badge b-type"><?php echo zfg_e($b['block_type']); ?></span></td>
<td><?php echo zfg_e($b['block_value']); ?></td>
<td><?php echo zfg_e($b['note']); ?></td><td><?php echo zfg_e($b['added_by']); ?> <?php echo zfg_e($b['date_added']); ?></td>
<td><form method="post" data-confirm="Remove <?php echo zfg_e($b['block_type']); ?> <?php echo zfg_e($b['block_value']); ?> from the blocklist?">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="block_id" value="<?php echo (int)$b['block_id']; ?>">
<button class="grey" name="zfg_action" value="block_delete">Remove</button></form></td></tr>
<?php $rows->MoveNext(); } ?>
</tbody></table></div>
<p class="zfg-empty" data-zfg-noresults hidden>No blocklist entries match that search.</p>
</div>

<?php } elseif ($tab === 'scan') { ?>
<div class="zfg-note">A scan only adds flags to the Review Queue. Old orders are never moved,
no alert emails are sent, and labels are not touched.</div>
<div class="zfg-two">
<div class="zfg-card"><h2>Scan recent orders</h2>
<p>Scores orders from the last N days and adds flags to the queue.</p>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<label for="zfgScanDays">Days back</label>
<input type="number" id="zfgScanDays" name="days" value="<?php echo (int)$s['scan_days_default']; ?>" min="1" max="365">
<p><button name="zfg_action" value="scan">Scan now</button></p>
</form></div>
<div class="zfg-card"><h2>Score one order</h2>
<p>Re-score a single order with the current rules (same as Re-score in the queue).</p>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<label for="zfgScanOrder">Order #</label>
<input type="number" id="zfgScanOrder" name="orders_id" required>
<p><button name="zfg_action" value="rescore">Score it</button></p>
</form></div>
</div>

<?php } elseif ($tab === 'audit') {
    $q = trim((string)($_GET['q'] ?? ''));
    $fromDate = $zfgValidDate($_GET['from'] ?? '');
    $toDate = $zfgValidDate($_GET['to'] ?? '');
    $where = ['1=1'];
    if ($q !== '') {
        $like = "'%" . zen_db_input($q) . "%'";
        $where[] = "(admin_name LIKE $like OR action LIKE $like OR detail LIKE $like"
            . (preg_match('/\d/', $q) ? " OR orders_id = " . (int)preg_replace('/\D+/', '', $q) : '') . ")";
    }
    if ($fromDate !== '') $where[] = "date_added >= '" . $fromDate . " 00:00:00'";
    if ($toDate !== '') $where[] = "date_added <= '" . $toDate . " 23:59:59'";
    $auditFrom = " FROM " . $t['audit'] . " WHERE " . implode(' AND ', $where);
    $rc = $db->Execute("SELECT COUNT(*) AS c" . $auditFrom);
    $totalAudit = $rc->EOF ? 0 : (int)$rc->fields['c'];
    $page = min(max(1, (int)($_GET['page'] ?? 1)),
        max(1, (int)ceil($totalAudit / $perPage)));
    $rows = $db->Execute("SELECT *" . $auditFrom . " ORDER BY audit_id DESC"
        . " LIMIT " . $perPage . " OFFSET " . (($page - 1) * $perPage));
    $auditParams = ['tab' => 'audit'];
    if ($q !== '') $auditParams['q'] = $q;
    if ($fromDate !== '') $auditParams['from'] = $fromDate;
    if ($toDate !== '') $auditParams['to'] = $toDate;
    if (isset($_GET['per_page'])) $auditParams['per_page'] = $perPage;
?>
<div class="zfg-card">
<form method="get" class="zfg-toolbar">
<input type="hidden" name="cmd" value="zenx_fraud_guard"><input type="hidden" name="tab" value="audit">
<div class="grow"><label for="zfgAuditSearch">Search audit log</label>
<input type="search" id="zfgAuditSearch" name="q" value="<?php echo zfg_e($q); ?>" placeholder="Who, action, order # or detail…" style="width:100%"></div>
<div><label for="zfgAuditFrom">From</label>
<input type="date" id="zfgAuditFrom" name="from" value="<?php echo zfg_e($fromDate); ?>"></div>
<div><label for="zfgAuditTo">to</label>
<input type="date" id="zfgAuditTo" name="to" value="<?php echo zfg_e($toDate); ?>"></div>
<div><label for="zfgAuditPer">Per page</label>
<select id="zfgAuditPer" name="per_page"><?php echo $zfgPerPageOptions(); ?></select></div>
<button type="submit">Search</button>
<?php if ($q !== '' || $fromDate !== '' || $toDate !== '') { ?><a class="zfg-chip" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=audit'); ?>">Clear search</a><?php } ?>
</form>
<?php echo $zfgPager($auditParams, $page, $totalAudit); ?>
<div class="zfg-table-wrap"><table><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Order</th><th>Detail</th></tr></thead><tbody>
<?php if ($rows->EOF) { ?><tr><td colspan="5" class="zfg-empty">Nothing logged<?php echo $q !== '' || $fromDate !== '' || $toDate !== '' ? ' matches that search' : ' yet'; ?>.</td></tr><?php }
while (!$rows->EOF) { $a = $rows->fields; ?>
<tr data-zfg-row><td><?php echo zfg_e($a['date_added']); ?></td><td><?php echo zfg_e($a['admin_name']); ?></td>
<td><span class="badge b-type"><?php echo zfg_e($a['action']); ?></span></td>
<td><?php echo (int)$a['orders_id'] ? '#' . (int)$a['orders_id'] : ''; ?></td>
<td><?php echo zfg_e($a['detail']); ?></td></tr>
<?php $rows->MoveNext(); } ?>
</tbody></table></div>
<?php echo $zfgPager($auditParams, $page, $totalAudit); ?>
</div>

<?php } else { ?>
<div class="zfg-card"><h2>How Fraud Guard works</h2>
<details class="zfg-set-section" open><summary><span class="zfg-set-title">Scoring &amp; holding</span></summary>
<div class="zfg-set-body"><ol>
<li>Every new checkout order is scored. Points add up from the rules on the Rules tab.</li>
<li>Score <?php echo (int)$s['medium_threshold']; ?>+ = medium, <?php echo (int)$s['high_threshold']; ?>+ = high.
High-risk Pending/Processing orders move to <strong>Held for Review</strong> automatically (if auto-hold is on).</li>
<li><strong>Shipping labels and freight are blocked</strong> on Held for Review orders and on orders with an
open high flag, until you clear the flag and release the order to Processing.</li>
</ol></div></details>
<details class="zfg-set-section" open><summary><span class="zfg-set-title">Reviewing a flag</span></summary>
<div class="zfg-set-body"><ol>
<li>Call/email the customer if unsure. <strong>Clear - it's legit</strong> releases the order.
<strong>Confirm fraud</strong> keeps it held and can blocklist their email + IP.</li>
<li>If the gateway held the charge, also approve or void it in your payment gateway panel -
clearing here does not release gateway funds.</li>
<li><strong>Confirm fraud</strong> automatically voids (unsettled) or refunds (settled) the
Authorize.Net / PayPal charge when the void/refund box is checked - the gateway status is read
first, so pressing <strong>Retry void/refund</strong> on a confirmed flag can never credit twice.
If anything is unclear it stops, credits nothing, and tells you exactly what to do manually.
After a successful void/refund the order moves to Refunded; otherwise it stays Held for Review.</li>
<li>POS / in-store payment methods are exempt by default (Rules tab).</li>
</ol></div></details>
<p class="zfg-note">Fraud Guard is a warning system, not proof of fraud. A billing/delivery mismatch is
often a gift or a job site. When in doubt, verify by phone before shipping - and never ship a
held order just because the customer is in a hurry.</p>
</div>
<?php } ?>
</div>
<script>
(function () {
  // Confirm before destructive submits (confirm fraud / blocklist remove).
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
    });
  });
  // Client-side search/filter for the blocklist tab (queue/audit search server-side).
  var filter = document.querySelector('[data-zfg-filter]');
  var level = document.querySelector('[data-zfg-level]');
  var rows = Array.prototype.slice.call(document.querySelectorAll('[data-zfg-row]'));
  var count = document.querySelector('[data-zfg-count]');
  var noRes = document.querySelector('[data-zfg-noresults]');
  function applyFilter() {
    var q = filter ? (filter.value || '').trim().toLowerCase() : '';
    var terms = q === '' ? [] : q.split(/\s+/);
    var lv = level ? level.value : '';
    var shown = 0;
    rows.forEach(function (row) {
      var hay = (row.textContent || '').toLowerCase();
      var show = terms.every(function (t) { return hay.indexOf(t) !== -1; })
        && (lv === '' || row.getAttribute('data-level') === lv);
      row.style.display = show ? '' : 'none';
      if (show) shown++;
    });
    if (count) count.textContent = rows.length === 0 ? '' :
      'Showing ' + shown + ' of ' + rows.length;
    if (noRes) noRes.hidden = !(rows.length > 0 && shown === 0);
  }
  if (filter) filter.addEventListener('input', applyFilter);
  if (level) level.addEventListener('change', applyFilter);
  if (rows.length) applyFilter();

  // Rules tab: search settings, expand/collapse, unsaved-changes warning.
  var form = document.getElementById('zfgRulesForm');
  if (!form) return;
  var search = document.getElementById('zfgRulesSearch');
  var rCount = document.getElementById('zfgRulesCount');
  var rNo = document.getElementById('zfgRulesNoResults');
  var sections = Array.prototype.slice.call(form.querySelectorAll('.zfg-set-section'));
  var initialOpen = sections.map(function (s) { return s.open; });
  function applySearch() {
    var q = (search.value || '').trim().toLowerCase();
    var terms = q === '' ? [] : q.split(/\s+/);
    var matches = 0;
    sections.forEach(function (section, i) {
      var secMatches = 0;
      section.querySelectorAll('.zfg-set-row').forEach(function (row) {
        var hay = row.getAttribute('data-search') || '';
        var show = terms.every(function (t) { return hay.indexOf(t) !== -1; });
        row.style.display = show ? '' : 'none';
        if (show) { secMatches++; matches++; }
      });
      section.style.display = secMatches > 0 ? '' : 'none';
      section.open = terms.length > 0 ? secMatches > 0 : initialOpen[i];
    });
    rCount.textContent = terms.length === 0 ? '' :
      matches + (matches === 1 ? ' setting matches' : ' settings match');
    rNo.hidden = !(terms.length > 0 && matches === 0);
  }
  if (search) {
    search.addEventListener('input', applySearch);
    search.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') e.preventDefault();
    });
  }
  var expand = document.getElementById('zfgExpand');
  var collapse = document.getElementById('zfgCollapse');
  if (expand) expand.addEventListener('click', function () {
    sections.forEach(function (s) { s.open = true; });
  });
  if (collapse) collapse.addEventListener('click', function () {
    sections.forEach(function (s) { s.open = false; });
  });
  var inputs = Array.prototype.slice.call(
    form.querySelectorAll('input[name], select[name]'));
  function val(el) { return el.type === 'checkbox' ? (el.checked ? '1' : '0') : el.value; }
  var initial = inputs.map(val);
  var submitting = false;
  var dirtyLabel = document.getElementById('zfgDirty');
  var saveBar = document.getElementById('zfgSaveBar');
  function isDirty() {
    return inputs.some(function (el, i) { return val(el) !== initial[i]; });
  }
  function refreshDirty() {
    var dirty = isDirty();
    dirtyLabel.textContent = dirty ? 'Unsaved changes — press Save rules' : 'No unsaved changes';
    saveBar.classList.toggle('dirty-on', dirty);
  }
  inputs.forEach(function (el) {
    el.addEventListener('input', refreshDirty);
    el.addEventListener('change', refreshDirty);
  });
  form.addEventListener('submit', function () { submitting = true; });
  window.addEventListener('beforeunload', function (e) {
    if (!submitting && isDirty()) { e.preventDefault(); e.returnValue = ''; }
  });
  refreshDirty();
})();
</script>
<?php require DIR_WS_INCLUDES . 'footer.php'; ?>
</body></html>
<?php require DIR_WS_INCLUDES . 'application_bottom.php'; ?>
