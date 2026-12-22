<?php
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
        ZenxFraudGuardManager::confirmFlag($oid, $adminName, $note);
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
        $messageStack->add_session('Order #' . $oid . ' confirmed fraud and held. Do not ship.', 'success');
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
        foreach (['enabled', 'auto_hold_high', 'alert_email_enabled'] as $cb) {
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
$counts = ['open' => 0, 'high' => 0, 'cleared' => 0, 'confirmed' => 0];
$r = $db->Execute("SELECT status, level, COUNT(*) AS c FROM " . $t['flags'] . " GROUP BY status, level");
while (!$r->EOF) {
    if ($r->fields['status'] === 'open') {
        $counts['open'] += (int)$r->fields['c'];
        if ($r->fields['level'] === 'high') $counts['high'] += (int)$r->fields['c'];
    } elseif (isset($counts[$r->fields['status']])) {
        $counts[$r->fields['status']] += (int)$r->fields['c'];
    }
    $r->MoveNext();
}
$token = htmlspecialchars((string)($_SESSION['securityToken'] ?? ''), ENT_QUOTES, 'UTF-8');
?>
<?php require DIR_WS_INCLUDES . 'admin_html_head.php'; ?>
<style>
.zenx-fg{max-width:1400px;padding:18px 22px 90px}
.zenx-fg h1{font-weight:700;margin-top:0}
.zenx-fg .zfg-sub{opacity:.8;margin:0 0 10px;max-width:980px}
.zenx-fg .zfg-tabs{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0;position:sticky;top:0;z-index:30;padding:10px 0;background:#f4f6f9}
body.zenx-admin-skin.zenx-dark .zenx-fg .zfg-tabs{background:#161b22}
.zenx-fg .zfg-tabs a{padding:11px 26px;font-size:16px;font-weight:700;border-radius:999px;border:2px solid #b42318;color:#b42318;background:#fff;text-decoration:none}
.zenx-fg .zfg-tabs a.active{background:#b42318;color:#fff}
body.zenx-admin-skin.zenx-dark .zenx-fg .zfg-tabs a{background:#1e242e;color:#f0a49c;border-color:#f0a49c}
body.zenx-admin-skin.zenx-dark .zenx-fg .zfg-tabs a.active{background:#b42318;color:#fff}
.zenx-fg .zfg-card{background:#fff;border:1px solid #dbe3ec;border-radius:12px;padding:16px 18px;margin:14px 0;color:#1c2733}
body.zenx-admin-skin.zenx-dark .zenx-fg .zfg-card{background:#1e242e;border-color:#39424f;color:#e8edf3}
.zenx-fg table{width:100%;border-collapse:collapse}
.zenx-fg th,.zenx-fg td{padding:8px;border-bottom:1px solid #dbe3ec;text-align:left;vertical-align:top}
body.zenx-admin-skin.zenx-dark .zenx-fg th,body.zenx-admin-skin.zenx-dark .zenx-fg td{border-color:#39424f}
.zenx-fg .badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:700;color:#fff}
.zenx-fg .b-high{background:#b42318}.zenx-fg .b-medium{background:#b54708}.zenx-fg .b-low{background:#027a48}
.zenx-fg .b-open{background:#b42318}.zenx-fg .b-cleared{background:#027a48}.zenx-fg .b-confirmed{background:#363f72}
.zenx-fg input,.zenx-fg select{padding:7px;border-radius:8px;border:1px solid #b9c4d0}
body.zenx-admin-skin.zenx-dark .zenx-fg input,body.zenx-admin-skin.zenx-dark .zenx-fg select{background:#161b22;color:#e8edf3;border-color:#39424f}
.zenx-fg button{padding:8px 16px;border-radius:999px;border:0;font-weight:700;cursor:pointer;background:#2b6cb0;color:#fff}
.zenx-fg button.danger{background:#b42318}.zenx-fg button.good{background:#027a48}.zenx-fg button.grey{background:#667085}
.zenx-fg .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:12px}
.zenx-fg label{display:block;font-weight:600;margin:8px 0 3px}
.zenx-fg .hint{opacity:.75;font-size:13px}
</style>
</head>
<body>
<?php require DIR_WS_INCLUDES . 'header.php'; ?>
<div class="zenx-fg">
<h1>zenX Fraud Guard</h1>
<p class="zfg-sub">Every new checkout order is risk-scored. High-risk orders
<?php echo ($s['auto_hold_high'] === '1') ? 'move to <strong>Held for Review</strong> automatically' : 'are flagged (auto-hold is off)'; ?>.
<strong>Shipping labels are blocked on Held for Review orders until released to Processing.</strong>
Open flags: <strong><?php echo $counts['open']; ?></strong> (<?php echo $counts['high']; ?> high) ·
Cleared: <?php echo $counts['cleared']; ?> · Confirmed fraud: <?php echo $counts['confirmed']; ?></p>
<div class="zfg-tabs">
<?php foreach (['queue' => 'Review Queue (' . $counts['open'] . ')', 'rules' => 'Rules', 'blocklist' => 'Blocklist', 'scan' => 'Scan Orders', 'audit' => 'Audit Log', 'help' => 'Help'] as $k => $label) { ?>
<a class="<?php echo $tab === $k ? 'active' : ''; ?>" href="<?php echo zen_href_link(FILENAME_ZENX_FRAUD_GUARD, 'tab=' . $k); ?>"><?php echo zfg_e($label); ?></a>
<?php } ?>
</div>

<?php if ($tab === 'queue') {
    $filter = (string)($_GET['status'] ?? 'open');
    if (!in_array($filter, ['open', 'cleared', 'confirmed', 'all'], true)) $filter = 'open';
    $q = trim((string)($_GET['q'] ?? ''));
    $where = $filter === 'all' ? '1=1' : "f.status = '" . $filter . "'";
    if ($q !== '') {
        $where .= " AND (f.orders_id = " . (int)$q . " OR f.customers_email LIKE '%"
            . zen_db_input($q) . "%' OR o.customers_name LIKE '%" . zen_db_input($q) . "%')";
    }
    $rows = $db->Execute("SELECT f.*, o.customers_name, o.orders_status, o.date_purchased, o.payment_method"
        . " FROM " . $t['flags'] . " f LEFT JOIN " . TABLE_ORDERS . " o ON o.orders_id = f.orders_id"
        . " WHERE " . $where . " ORDER BY FIELD(f.level,'high','medium','low'), f.score DESC, f.orders_id DESC LIMIT 200");
?>
<div class="zfg-card">
<form method="get">
<input type="hidden" name="cmd" value="zenx_fraud_guard"><input type="hidden" name="tab" value="queue">
<select name="status">
<?php foreach (['open', 'cleared', 'confirmed', 'all'] as $st) { ?>
<option value="<?php echo $st; ?>" <?php echo $filter === $st ? 'selected' : ''; ?>><?php echo ucfirst($st); ?></option>
<?php } ?></select>
<input type="search" name="q" value="<?php echo zfg_e($q); ?>" placeholder="Order #, name or email">
<button type="submit">Search</button>
</form>
<table><tr><th>Order</th><th>Risk</th><th>Customer</th><th>Reasons</th><th>Review</th></tr>
<?php if ($rows->EOF) { ?><tr><td colspan="5">No flags here. Clean.</td></tr><?php }
while (!$rows->EOF) {
    $f = $rows->fields;
    $reasons = json_decode((string)$f['reasons'], true) ?: [];
?>
<tr>
<td><strong>#<?php echo (int)$f['orders_id']; ?></strong><br><?php echo zfg_e($f['date_purchased']); ?><br>
$<?php echo number_format((float)$f['order_total'], 2); ?><br><?php echo zfg_e($f['payment_method']); ?><br>
<a href="<?php echo zen_href_link(FILENAME_ORDERS, 'oID=' . (int)$f['orders_id'] . '&action=edit'); ?>">Open order</a></td>
<td><span class="badge b-<?php echo zfg_e($f['level']); ?>"><?php echo strtoupper(zfg_e($f['level'])); ?> <?php echo (int)$f['score']; ?></span><br>
<span class="badge b-<?php echo zfg_e($f['status']); ?>"><?php echo zfg_e($f['status']); ?></span></td>
<td><?php echo zfg_e($f['customers_name']); ?><br><?php echo zfg_e($f['customers_email']); ?><br><?php echo zfg_e($f['ip_address']); ?></td>
<td><ul style="margin:0;padding-left:18px">
<?php foreach ($reasons as $x) { ?><li><?php echo zfg_e($x['label']); ?> (+<?php echo (int)$x['points']; ?>)</li><?php } ?>
</ul>
<?php if ($f['reviewed_by'] !== '') { ?><div class="hint">Reviewed by <?php echo zfg_e($f['reviewed_by']); ?>
<?php echo zfg_e($f['reviewed_at']); ?> <?php echo zfg_e($f['review_note']); ?></div><?php } ?></td>
<td>
<?php if ($f['status'] === 'open') { ?>
<form method="post" style="margin-bottom:8px">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<input type="text" name="note" placeholder="Note (e.g. called customer, OK)" style="width:220px"><br>
<label style="font-weight:400"><input type="checkbox" name="release" value="1" checked> Release Held → Processing</label>
<button class="good" name="zfg_action" value="clear">Clear - it's legit</button>
</form>
<form method="post" style="margin-bottom:8px">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<input type="text" name="note" placeholder="Note" style="width:220px"><br>
<label style="font-weight:400"><input type="checkbox" name="block_email" value="1" checked> Blocklist email + IP</label>
<button class="danger" name="zfg_action" value="confirm">Confirm fraud - do not ship</button>
</form>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<button class="grey" name="zfg_action" value="hold">Hold order</button>
<button class="grey" name="zfg_action" value="rescore">Re-score</button>
</form>
<?php } else { ?>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="orders_id" value="<?php echo (int)$f['orders_id']; ?>">
<button class="grey" name="zfg_action" value="rescore">Re-score</button>
</form>
<?php } ?>
</td></tr>
<?php $rows->MoveNext(); } ?>
</table></div>

<?php } elseif ($tab === 'rules') {
    $labels = [
        'medium_threshold' => 'Medium risk at score', 'high_threshold' => 'High risk at score',
        'held_status_id' => 'Held status ID (0 = find "Held for Review")',
        'release_status_id' => 'Release status ID (0 = find "Processing")',
        'alert_email' => 'Alert email (blank = store owner)',
        'alert_min_level' => 'Alert at level (medium/high)',
        'pts_gateway_held' => 'Gateway held for review points',
        'pts_avs_mismatch' => 'AVS mismatch points', 'pts_avs_partial' => 'AVS partial points',
        'pts_cvv_mismatch' => 'CVV mismatch points', 'pts_blocklist' => 'Blocklist match points',
        'pts_bill_ship_postcode' => 'Billing/delivery ZIP differ points',
        'pts_bill_ship_state' => 'Billing/delivery state differ points',
        'pts_bill_ship_name' => 'Billing/delivery name differ points',
        'pts_new_account' => 'New account points', 'new_account_hours' => 'New account window (hours)',
        'pts_first_order_high' => 'First order high-value points',
        'first_order_amount' => 'First order amount ($)',
        'pts_high_value' => 'High-value order points', 'high_value_amount' => 'High-value amount ($)',
        'pts_guest' => 'Guest checkout points',
        'pts_velocity' => 'Velocity points', 'velocity_count' => 'Velocity order count',
        'velocity_hours' => 'Velocity window (hours)',
        'pts_duplicate' => 'Duplicate total points', 'duplicate_hours' => 'Duplicate window (hours)',
        'pts_same_card_diff_email' => 'Same card, other email points',
        'pts_disposable_email' => 'Disposable email points',
        'pts_free_email_high' => 'Free email + high value points',
        'scan_days_default' => 'Default scan days',
        'exempt_payment_codes' => 'Exempt payment module codes (comma list)',
    ];
?>
<div class="zfg-card"><form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<label><input type="checkbox" name="enabled" value="1" <?php echo $s['enabled'] === '1' ? 'checked' : ''; ?>> Fraud Guard enabled</label>
<label><input type="checkbox" name="auto_hold_high" value="1" <?php echo $s['auto_hold_high'] === '1' ? 'checked' : ''; ?>>
Auto-hold high-risk orders (Pending/Processing → Held for Review)</label>
<label><input type="checkbox" name="alert_email_enabled" value="1" <?php echo $s['alert_email_enabled'] === '1' ? 'checked' : ''; ?>> Email alert on new flag</label>
<p class="hint">Set any rule's points to 0 to turn that rule off. Changes apply to new orders and re-scores.</p>
<div class="grid">
<?php foreach ($labels as $k => $label) { ?>
<div><label><?php echo zfg_e($label); ?></label>
<input type="text" name="<?php echo $k; ?>" value="<?php echo zfg_e($s[$k] ?? ''); ?>" style="width:100%"></div>
<?php } ?>
</div>
<p><button name="zfg_action" value="save_rules">Save rules</button></p>
</form></div>

<?php } elseif ($tab === 'blocklist') {
    $rows = $db->Execute("SELECT * FROM " . $t['blocklist'] . " ORDER BY block_type, block_value");
?>
<div class="zfg-card">
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<select name="block_type"><option>email</option><option>ip</option><option>phone</option><option>postcode</option></select>
<input type="text" name="block_value" placeholder="Value to block" required>
<input type="text" name="note" placeholder="Note">
<button class="danger" name="zfg_action" value="block_add">Add to blocklist</button>
</form>
<p class="hint">A blocklist match scores <?php echo (int)$s['pts_blocklist']; ?> points (high risk, auto-held).</p>
<table><tr><th>Type</th><th>Value</th><th>Note</th><th>Added</th><th></th></tr>
<?php if ($rows->EOF) { ?><tr><td colspan="5">Blocklist is empty.</td></tr><?php }
while (!$rows->EOF) { $b = $rows->fields; ?>
<tr><td><?php echo zfg_e($b['block_type']); ?></td><td><?php echo zfg_e($b['block_value']); ?></td>
<td><?php echo zfg_e($b['note']); ?></td><td><?php echo zfg_e($b['added_by']); ?> <?php echo zfg_e($b['date_added']); ?></td>
<td><form method="post"><input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<input type="hidden" name="block_id" value="<?php echo (int)$b['block_id']; ?>">
<button class="grey" name="zfg_action" value="block_delete">Remove</button></form></td></tr>
<?php $rows->MoveNext(); } ?>
</table></div>

<?php } elseif ($tab === 'scan') { ?>
<div class="zfg-card">
<h2>Scan recent orders</h2>
<p>Scores orders from the last N days and adds flags to the queue. Old orders are
<strong>flagged only</strong> - their status is never changed by a scan, and no alert emails are sent.</p>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<label>Days back <input type="number" name="days" value="<?php echo (int)$s['scan_days_default']; ?>" min="1" max="365"></label>
<button name="zfg_action" value="scan">Scan now</button>
</form>
<h2>Score one order</h2>
<form method="post">
<input type="hidden" name="securityToken" value="<?php echo $token; ?>">
<label>Order # <input type="number" name="orders_id" required></label>
<button name="zfg_action" value="rescore">Score it</button>
</form></div>

<?php } elseif ($tab === 'audit') {
    $rows = $db->Execute("SELECT * FROM " . $t['audit'] . " ORDER BY audit_id DESC LIMIT 200");
?>
<div class="zfg-card"><table><tr><th>When</th><th>Who</th><th>Action</th><th>Order</th><th>Detail</th></tr>
<?php while (!$rows->EOF) { $a = $rows->fields; ?>
<tr><td><?php echo zfg_e($a['date_added']); ?></td><td><?php echo zfg_e($a['admin_name']); ?></td>
<td><?php echo zfg_e($a['action']); ?></td><td><?php echo (int)$a['orders_id'] ?: ''; ?></td>
<td><?php echo zfg_e($a['detail']); ?></td></tr>
<?php $rows->MoveNext(); } ?>
</table></div>

<?php } else { ?>
<div class="zfg-card">
<h2>How Fraud Guard works</h2>
<ol>
<li>Every new checkout order is scored. Points add up from the rules on the Rules tab.</li>
<li>Score <?php echo (int)$s['medium_threshold']; ?>+ = medium, <?php echo (int)$s['high_threshold']; ?>+ = high.
High-risk Pending/Processing orders move to <strong>Held for Review</strong> automatically (if auto-hold is on).</li>
<li><strong>Shipping labels and freight are blocked</strong> on Held for Review orders and on orders with an
open high flag, until you clear the flag and release the order to Processing.</li>
<li>Review: call/email the customer if unsure. <strong>Clear - it's legit</strong> releases the order.
<strong>Confirm fraud</strong> keeps it held and can blocklist their email + IP.</li>
<li>If the gateway held the charge, also approve or void it in your payment gateway panel -
clearing here does not release gateway funds.</li>
<li>POS / in-store payment methods are exempt by default (Rules tab).</li>
</ol>
<p class="hint">Fraud Guard is a warning system, not proof of fraud. A billing/delivery mismatch is
often a gift or a job site. When in doubt, verify by phone before shipping - and never ship a
held order just because the customer is in a hurry.</p>
</div>
<?php } ?>
</div>
<?php require DIR_WS_INCLUDES . 'footer.php'; ?>
</body></html>
<?php require DIR_WS_INCLUDES . 'application_bottom.php'; ?>
