<?php
/**
 * zenX Fraud Guard manager: order risk scoring, review queue data,
 * blocklist, settings and audit. Catalog + admin shared.
 * @license GNU General Public License v2.0
 */
class ZenxFraudGuardManager
{
    public static function tables(): array
    {
        $p = defined('DB_PREFIX') ? (string)DB_PREFIX : '';
        return [
            'flags' => $p . 'zenx_fraud_flags',
            'settings' => $p . 'zenx_fraud_settings',
            'blocklist' => $p . 'zenx_fraud_blocklist',
            'audit' => $p . 'zenx_fraud_audit',
        ];
    }

    public static function defaults(): array
    {
        return [
            'enabled' => '1',
            'auto_hold_high' => '1',          // move high-risk Pending -> Held status
            'held_status_id' => '0',          // 0 = find "Held for Review" by name
            'release_status_id' => '0',       // 0 = find "Processing" by name
            'medium_threshold' => '30',
            'high_threshold' => '60',
            'alert_email_enabled' => '1',
            'alert_email' => '',              // blank = store owner email
            'alert_min_level' => 'high',
            // rule points (0 disables a rule)
            'pts_gateway_held' => '50',
            'pts_avs_mismatch' => '25',
            'pts_avs_partial' => '10',
            'pts_cvv_mismatch' => '40',
            'pts_blocklist' => '100',
            'pts_bill_ship_postcode' => '15',
            'pts_bill_ship_state' => '15',
            'pts_bill_ship_name' => '10',
            'pts_new_account' => '15',
            'new_account_hours' => '24',
            'pts_first_order_high' => '15',
            'first_order_amount' => '500',
            'pts_high_value' => '10',
            'high_value_amount' => '1000',
            'pts_guest' => '10',
            'pts_velocity' => '25',
            'velocity_count' => '3',
            'velocity_hours' => '24',
            'pts_duplicate' => '30',
            'duplicate_hours' => '72',
            'pts_same_card_diff_email' => '30',
            'pts_disposable_email' => '20',
            'pts_free_email_high' => '5',
            'scan_days_default' => '30',
            'exempt_payment_codes' => 'posinstorecash,posinstorecard,posinstorepayment,zenx_pos,moneyorder,zenx_check',
        ];
    }

    public static function ensureSchema(): void
    {
        global $db;
        $t = self::tables();
        $db->Execute("CREATE TABLE IF NOT EXISTS " . $t['flags'] . " (
            flag_id INT(11) NOT NULL AUTO_INCREMENT,
            orders_id INT(11) NOT NULL,
            customers_id INT(11) NOT NULL DEFAULT 0,
            score INT(11) NOT NULL DEFAULT 0,
            level VARCHAR(10) NOT NULL DEFAULT 'low',
            status VARCHAR(12) NOT NULL DEFAULT 'open',
            reasons TEXT,
            order_total DECIMAL(15,4) NOT NULL DEFAULT 0,
            customers_email VARCHAR(96) NOT NULL DEFAULT '',
            ip_address VARCHAR(191) NOT NULL DEFAULT '',
            reviewed_by VARCHAR(100) NOT NULL DEFAULT '',
            reviewed_at DATETIME DEFAULT NULL,
            review_note VARCHAR(255) NOT NULL DEFAULT '',
            date_added DATETIME NOT NULL,
            last_modified DATETIME DEFAULT NULL,
            PRIMARY KEY (flag_id),
            UNIQUE KEY orders_id (orders_id),
            KEY status_level (status, level),
            KEY customers_id (customers_id)
        ) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4");
        $db->Execute("CREATE TABLE IF NOT EXISTS " . $t['settings'] . " (
            setting_key VARCHAR(100) NOT NULL,
            setting_value TEXT,
            PRIMARY KEY (setting_key)
        ) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4");
        $db->Execute("CREATE TABLE IF NOT EXISTS " . $t['blocklist'] . " (
            block_id INT(11) NOT NULL AUTO_INCREMENT,
            block_type VARCHAR(12) NOT NULL,
            block_value VARCHAR(191) NOT NULL,
            note VARCHAR(255) NOT NULL DEFAULT '',
            added_by VARCHAR(100) NOT NULL DEFAULT '',
            date_added DATETIME NOT NULL,
            PRIMARY KEY (block_id),
            UNIQUE KEY type_value (block_type, block_value)
        ) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4");
        $db->Execute("CREATE TABLE IF NOT EXISTS " . $t['audit'] . " (
            audit_id INT(11) NOT NULL AUTO_INCREMENT,
            admin_name VARCHAR(100) NOT NULL DEFAULT '',
            action VARCHAR(50) NOT NULL,
            orders_id INT(11) NOT NULL DEFAULT 0,
            detail TEXT,
            date_added DATETIME NOT NULL,
            PRIMARY KEY (audit_id),
            KEY orders_id (orders_id),
            KEY date_added (date_added)
        ) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4");
        // orders.ip_address can hold "ip - ip" pairs; widen older installs.
        try { $db->Execute("ALTER TABLE " . $t['flags'] . " MODIFY ip_address VARCHAR(191) NOT NULL DEFAULT ''"); } catch (Throwable $e) {}
        foreach (self::defaults() as $k => $v) {
            $db->Execute("INSERT IGNORE INTO " . $t['settings']
                . " (setting_key, setting_value) VALUES ('" . zen_db_input($k) . "', '"
                . zen_db_input($v) . "')");
        }
    }

    public static function settings(): array
    {
        global $db;
        $out = self::defaults();
        try {
            $r = $db->Execute("SELECT setting_key, setting_value FROM " . self::tables()['settings']);
            while (!$r->EOF) {
                $out[(string)$r->fields['setting_key']] = (string)$r->fields['setting_value'];
                $r->MoveNext();
            }
        } catch (Throwable $e) {
        }
        return $out;
    }

    public static function saveSettings(array $values): void
    {
        global $db;
        self::ensureSchema();
        foreach (self::defaults() as $k => $def) {
            if (!array_key_exists($k, $values)) continue;
            $v = trim((string)$values[$k]);
            if (is_numeric($def) && $k !== 'alert_email') $v = (string)max(0, (float)$v);
            $db->Execute("INSERT INTO " . self::tables()['settings']
                . " (setting_key, setting_value) VALUES ('" . zen_db_input($k) . "', '"
                . zen_db_input($v) . "') ON DUPLICATE KEY UPDATE setting_value = '"
                . zen_db_input($v) . "'");
        }
    }

    public static function audit(string $who, string $action, int $ordersId, string $detail): void
    {
        global $db;
        try {
            $db->Execute("INSERT INTO " . self::tables()['audit']
                . " (admin_name, action, orders_id, detail, date_added) VALUES ('"
                . zen_db_input($who) . "', '" . zen_db_input($action) . "', " . $ordersId
                . ", '" . zen_db_input($detail) . "', NOW())");
        } catch (Throwable $e) {
        }
    }

    public static function statusIdByName(string $name, int $configured): int
    {
        global $db;
        if ($configured > 0) return $configured;
        $r = $db->Execute("SELECT orders_status_id FROM " . TABLE_ORDERS_STATUS
            . " WHERE orders_status_name = '" . zen_db_input($name) . "' ORDER BY language_id LIMIT 1");
        return $r->EOF ? 0 : (int)$r->fields['orders_status_id'];
    }

    public static function heldStatusId(array $s): int
    {
        return self::statusIdByName('Held for Review', (int)($s['held_status_id'] ?? 0));
    }

    public static function releaseStatusId(array $s): int
    {
        return self::statusIdByName('Processing', (int)($s['release_status_id'] ?? 0));
    }

    private static function norm(string $v): string
    {
        return strtolower(trim(preg_replace('/\s+/', ' ', $v)));
    }

    private static function zip5(string $v): string
    {
        return substr(preg_replace('/[^0-9]/', '', $v), 0, 5);
    }

    /**
     * Score one order. Returns [score, level, reasons[], orderRow] or null.
     * Pure read: no writes. $s = settings.
     */
    public static function scoreOrder(int $ordersId, array $s): ?array
    {
        global $db;
        $r = $db->Execute("SELECT * FROM " . TABLE_ORDERS . " WHERE orders_id = " . $ordersId . " LIMIT 1");
        if ($r->EOF) return null;
        $o = $r->fields;
        $score = 0;
        $reasons = [];
        $add = function (string $key, string $label) use (&$score, &$reasons, $s) {
            $pts = (int)($s[$key] ?? 0);
            if ($pts > 0) {
                $score += $pts;
                $reasons[] = ['label' => $label, 'points' => $pts];
            }
        };

        $heldId = self::heldStatusId($s);
        // Gateway held: status, history note, or Authorize.Net accept row.
        $gatewayHeld = ($heldId > 0 && (int)$o['orders_status'] === $heldId);
        $avs = ''; $cvv = '';
        try {
            $a = $db->Execute("SELECT response_code, reason_code, avs_code, cvv_code FROM "
                . DB_PREFIX . "authorizenet_accept WHERE orders_id = " . $ordersId
                . " ORDER BY id DESC LIMIT 1");
            if (!$a->EOF) {
                if ((string)$a->fields['response_code'] === '4') $gatewayHeld = true;
                $avs = strtoupper(trim((string)$a->fields['avs_code']));
                $cvv = strtoupper(trim((string)$a->fields['cvv_code']));
            }
        } catch (Throwable $e) {
        }
        if (!$gatewayHeld) {
            $h = $db->Execute("SELECT COUNT(*) AS c FROM " . TABLE_ORDERS_STATUS_HISTORY
                . " WHERE orders_id = " . $ordersId
                . " AND comments LIKE '%Held for review%'");
            $gatewayHeld = (int)$h->fields['c'] > 0;
        }
        if ($gatewayHeld) $add('pts_gateway_held', 'Payment gateway held this charge for review');
        if (in_array($avs, ['N', 'E', 'R', 'G', 'U', 'S'], true)) {
            $add('pts_avs_mismatch', 'AVS address mismatch (code ' . $avs . ')');
        } elseif (in_array($avs, ['A', 'Z', 'W', 'P', 'B', 'C', 'I', 'D', 'M'], true)) {
            $add('pts_avs_partial', 'AVS partial match only (code ' . $avs . ')');
        }
        if (in_array($cvv, ['N', 'P', 'S', 'U'], true)) {
            $add('pts_cvv_mismatch', 'CVV did not match (code ' . $cvv . ')');
        }

        // Blocklist
        $email = self::norm((string)$o['customers_email_address']);
        $ip = trim((string)($o['ip_address'] ?? ''));
        $phone = preg_replace('/[^0-9]/', '', (string)($o['customers_telephone'] ?? ''));
        $checks = ['email' => $email, 'ip' => $ip, 'phone' => $phone,
                   'postcode' => self::zip5((string)$o['delivery_postcode'])];
        foreach ($checks as $type => $val) {
            if ($val === '') continue;
            $b = $db->Execute("SELECT COUNT(*) AS c FROM " . self::tables()['blocklist']
                . " WHERE block_type = '" . $type . "' AND block_value = '" . zen_db_input($val) . "'");
            if ((int)$b->fields['c'] > 0) {
                $add('pts_blocklist', 'On blocklist: ' . $type . ' ' . $val);
                break;
            }
        }

        // Billing vs delivery mismatch (only when both present)
        $bZip = self::zip5((string)$o['billing_postcode']);
        $dZip = self::zip5((string)$o['delivery_postcode']);
        if ($bZip !== '' && $dZip !== '' && $bZip !== $dZip) {
            $add('pts_bill_ship_postcode', 'Billing ZIP ' . $bZip . ' differs from delivery ZIP ' . $dZip);
        }
        if (self::norm((string)$o['billing_state']) !== ''
            && self::norm((string)$o['delivery_state']) !== ''
            && self::norm((string)$o['billing_state']) !== self::norm((string)$o['delivery_state'])) {
            $add('pts_bill_ship_state', 'Billing state differs from delivery state');
        }
        if (self::norm((string)$o['billing_name']) !== ''
            && self::norm((string)$o['delivery_name']) !== ''
            && self::norm((string)$o['billing_name']) !== self::norm((string)$o['delivery_name'])) {
            $add('pts_bill_ship_name', 'Billing name differs from delivery name');
        }

        $total = (float)$o['order_total'];
        $custId = (int)$o['customers_id'];
        // Account age + first order
        if ($custId > 0) {
            $ci = $db->Execute("SELECT customers_info_date_account_created AS created FROM "
                . TABLE_CUSTOMERS_INFO . " WHERE customers_info_id = " . $custId . " LIMIT 1");
            if (!$ci->EOF && !empty($ci->fields['created'])) {
                $ageHrs = (strtotime((string)$o['date_purchased']) - strtotime((string)$ci->fields['created'])) / 3600;
                if ($ageHrs >= 0 && $ageHrs < (float)$s['new_account_hours']) {
                    $add('pts_new_account', 'Account created ' . round($ageHrs, 1) . 'h before ordering');
                }
            }
            $prior = $db->Execute("SELECT COUNT(*) AS c FROM " . TABLE_ORDERS
                . " WHERE customers_id = " . $custId . " AND orders_id < " . $ordersId);
            if ((int)$prior->fields['c'] === 0 && $total >= (float)$s['first_order_amount']) {
                $add('pts_first_order_high', 'First order and total $' . number_format($total, 2));
            }
        }
        if ($total >= (float)$s['high_value_amount']) {
            $add('pts_high_value', 'High-value order $' . number_format($total, 2));
        }
        if (!empty($o['is_guest_order'])) $add('pts_guest', 'Guest checkout');

        // Velocity: orders from same email or IP inside window ending at this order
        $vHrs = max(1, (int)$s['velocity_hours']);
        $when = zen_db_input((string)$o['date_purchased']);
        $vel = $db->Execute("SELECT COUNT(*) AS c FROM " . TABLE_ORDERS
            . " WHERE orders_id <= " . $ordersId
            . " AND date_purchased >= DATE_SUB('" . $when . "', INTERVAL " . $vHrs . " HOUR)"
            . " AND date_purchased <= '" . $when . "'"
            . " AND (LOWER(customers_email_address) = '" . zen_db_input($email) . "'"
            . ($ip !== '' ? " OR ip_address = '" . zen_db_input($ip) . "'" : '') . ")");
        if ((int)$vel->fields['c'] >= max(2, (int)$s['velocity_count'])) {
            $add('pts_velocity', (int)$vel->fields['c'] . ' orders from this email/IP in ' . $vHrs . 'h');
        }

        // Duplicate: same email + same total, or same delivery ZIP + total, recent
        $dHrs = max(1, (int)$s['duplicate_hours']);
        $dup = $db->Execute("SELECT COUNT(*) AS c FROM " . TABLE_ORDERS
            . " WHERE orders_id < " . $ordersId
            . " AND date_purchased >= DATE_SUB('" . $when . "', INTERVAL " . $dHrs . " HOUR)"
            . " AND ABS(order_total - " . $total . ") < 0.01"
            . " AND (LOWER(customers_email_address) = '" . zen_db_input($email) . "'"
            . ($dZip !== '' ? " OR LEFT(delivery_postcode,5) = '" . $dZip . "'" : '') . ")");
        if ((int)$dup->fields['c'] > 0) {
            $add('pts_duplicate', 'Same total as a recent order (possible duplicate / card testing)');
        }

        // Same card last-4 under a different email
        $cc = preg_replace('/[^0-9]/', '', (string)($o['cc_number'] ?? ''));
        if (strlen($cc) >= 4) {
            $last4 = substr($cc, -4);
            $sc = $db->Execute("SELECT COUNT(*) AS c FROM " . TABLE_ORDERS
                . " WHERE orders_id < " . $ordersId
                . " AND RIGHT(cc_number,4) = '" . $last4 . "'"
                . " AND LOWER(customers_email_address) <> '" . zen_db_input($email) . "'");
            if ((int)$sc->fields['c'] > 0) {
                $add('pts_same_card_diff_email', 'Card ending ' . $last4 . ' used under another email before');
            }
        }

        // Email signals
        $domain = (strpos($email, '@') !== false) ? substr($email, strpos($email, '@') + 1) : '';
        $disposable = ['mailinator.com','tempmail.com','10minutemail.com','guerrillamail.com',
            'yopmail.com','throwaway.email','getnada.com','sharklasers.com','trashmail.com','fakeinbox.com'];
        if (in_array($domain, $disposable, true)) {
            $add('pts_disposable_email', 'Disposable email domain ' . $domain);
        } elseif (in_array($domain, ['gmail.com','yahoo.com','hotmail.com','outlook.com','aol.com','icloud.com'], true)
            && $total >= (float)$s['first_order_amount']) {
            $add('pts_free_email_high', 'Free email domain on a $' . number_format($total, 2) . ' order');
        }

        $level = $score >= (int)$s['high_threshold'] ? 'high'
            : ($score >= (int)$s['medium_threshold'] ? 'medium' : 'low');
        return [$score, $level, $reasons, $o];
    }

    /**
     * Evaluate + store flag. Options: auto_hold (bool, default from settings),
     * alert (bool), who (string). Returns flag summary or null if exempt/low
     * with no existing flag. Never touches Completed/Shipped/Cancelled etc.
     */
    public static function evaluate(int $ordersId, array $opts = []): ?array
    {
        global $db;
        self::ensureSchema();
        $s = self::settings();
        if (($s['enabled'] ?? '1') !== '1' && empty($opts['force'])) return null;
        $scored = self::scoreOrder($ordersId, $s);
        if ($scored === null) return null;
        [$score, $level, $reasons, $o] = $scored;

        $exempt = array_filter(array_map('trim', explode(',', strtolower((string)$s['exempt_payment_codes']))));
        if (in_array(strtolower((string)($o['payment_module_code'] ?? '')), $exempt, true)
            && empty($opts['force'])) {
            return null;
        }

        $t = self::tables();
        $existing = $db->Execute("SELECT * FROM " . $t['flags'] . " WHERE orders_id = " . $ordersId . " LIMIT 1");
        if ($level === 'low' && $existing->EOF) return null;

        $status = $existing->EOF ? 'open' : (string)$existing->fields['status'];
        // A cleared flag stays cleared unless score jumped to high.
        if ($status === 'cleared' && $level !== 'high') $status = 'cleared';
        elseif ($status === 'cleared' && $level === 'high') $status = 'open';

        $db->Execute("INSERT INTO " . $t['flags']
            . " (orders_id, customers_id, score, level, status, reasons, order_total,"
            . " customers_email, ip_address, date_added, last_modified) VALUES ("
            . $ordersId . ", " . (int)$o['customers_id'] . ", " . $score . ", '" . $level
            . "', '" . $status . "', '" . zen_db_input(json_encode($reasons)) . "', "
            . (float)$o['order_total'] . ", '" . zen_db_input(substr((string)$o['customers_email_address'], 0, 96))
            . "', '" . zen_db_input(substr((string)($o['ip_address'] ?? ''), 0, 191)) . "', NOW(), NOW())"
            . " ON DUPLICATE KEY UPDATE score = " . $score . ", level = '" . $level
            . "', status = '" . $status . "', reasons = '" . zen_db_input(json_encode($reasons))
            . "', order_total = " . (float)$o['order_total'] . ", last_modified = NOW()");

        $held = false;
        $autoHold = $opts['auto_hold'] ?? (($s['auto_hold_high'] ?? '1') === '1');
        if ($autoHold && $level === 'high' && $status === 'open') {
            $held = self::moveToHeld($ordersId, $s, 'Fraud Guard: high risk score ' . $score
                . ' - held for review. ' . self::reasonText($reasons));
        }
        if (($opts['alert'] ?? true) && $status === 'open') {
            self::maybeAlert($ordersId, $score, $level, $reasons, $o, $s);
        }
        self::audit((string)($opts['who'] ?? 'system'), 'evaluated', $ordersId,
            'score ' . $score . ' ' . $level . ($held ? ' auto-held' : ''));
        return ['orders_id' => $ordersId, 'score' => $score, 'level' => $level,
                'status' => $status, 'reasons' => $reasons, 'held' => $held];
    }

    public static function reasonText(array $reasons): string
    {
        return implode('; ', array_map(fn($r) => $r['label'] . ' (+' . $r['points'] . ')', $reasons));
    }

    /** Move Pending/Processing order to Held status. True if moved/already held. */
    public static function moveToHeld(int $ordersId, array $s, string $comment): bool
    {
        global $db;
        $heldId = self::heldStatusId($s);
        if ($heldId <= 0) return false;
        $r = $db->Execute("SELECT orders_status FROM " . TABLE_ORDERS . " WHERE orders_id = " . $ordersId);
        if ($r->EOF) return false;
        $cur = (int)$r->fields['orders_status'];
        if ($cur === $heldId) return true;
        // Only early statuses: Pending(1) / Processing(2) by name check too.
        $name = '';
        $n = $db->Execute("SELECT orders_status_name FROM " . TABLE_ORDERS_STATUS
            . " WHERE orders_status_id = " . $cur . " ORDER BY language_id LIMIT 1");
        if (!$n->EOF) $name = (string)$n->fields['orders_status_name'];
        if (!in_array($cur, [1, 2], true) && !preg_match('/^(pending|processing)$/i', $name)) return false;
        $db->Execute("UPDATE " . TABLE_ORDERS . " SET orders_status = " . $heldId
            . ", last_modified = NOW() WHERE orders_id = " . $ordersId);
        $db->Execute("INSERT INTO " . TABLE_ORDERS_STATUS_HISTORY
            . " (orders_id, orders_status_id, date_added, customer_notified, comments) VALUES ("
            . $ordersId . ", " . $heldId . ", NOW(), 0, '" . zen_db_input($comment) . "')");
        return true;
    }

    /** Clear flag; optionally release Held -> Processing. */
    public static function clearFlag(int $ordersId, string $who, string $note, bool $release): bool
    {
        global $db;
        self::ensureSchema();
        $s = self::settings();
        $db->Execute("UPDATE " . self::tables()['flags'] . " SET status = 'cleared', reviewed_by = '"
            . zen_db_input($who) . "', reviewed_at = NOW(), review_note = '" . zen_db_input($note)
            . "', last_modified = NOW() WHERE orders_id = " . $ordersId);
        $released = false;
        if ($release) {
            $heldId = self::heldStatusId($s);
            $relId = self::releaseStatusId($s);
            if ($heldId > 0 && $relId > 0) {
                $r = $db->Execute("SELECT orders_status FROM " . TABLE_ORDERS . " WHERE orders_id = " . $ordersId);
                if (!$r->EOF && (int)$r->fields['orders_status'] === $heldId) {
                    $db->Execute("UPDATE " . TABLE_ORDERS . " SET orders_status = " . $relId
                        . ", last_modified = NOW() WHERE orders_id = " . $ordersId);
                    $db->Execute("INSERT INTO " . TABLE_ORDERS_STATUS_HISTORY
                        . " (orders_id, orders_status_id, date_added, customer_notified, comments) VALUES ("
                        . $ordersId . ", " . $relId . ", NOW(), 0, '"
                        . zen_db_input('Fraud Guard: reviewed and cleared by ' . $who
                            . ($note !== '' ? ' - ' . $note : '') . '. Released to Processing.') . "')");
                    $released = true;
                }
            }
        }
        self::audit($who, 'cleared', $ordersId, $note . ($released ? ' [released to Processing]' : ''));
        return $released;
    }

    public static function confirmFlag(int $ordersId, string $who, string $note): void
    {
        global $db;
        self::ensureSchema();
        $s = self::settings();
        $db->Execute("UPDATE " . self::tables()['flags'] . " SET status = 'confirmed', reviewed_by = '"
            . zen_db_input($who) . "', reviewed_at = NOW(), review_note = '" . zen_db_input($note)
            . "', last_modified = NOW() WHERE orders_id = " . $ordersId);
        self::moveToHeld($ordersId, $s, 'Fraud Guard: confirmed fraud by ' . $who
            . ($note !== '' ? ' - ' . $note : '') . '. Do not ship.');
        self::audit($who, 'confirmed_fraud', $ordersId, $note);
    }

    /** Scan recent orders, flag only (no auto-hold on old orders). */
    public static function scanRecent(int $days, string $who): array
    {
        global $db;
        self::ensureSchema();
        $days = max(1, min(365, $days));
        // Skip finished/in-house orders: flagging shipped history is noise.
        $r = $db->Execute("SELECT o.orders_id FROM " . TABLE_ORDERS . " o"
            . " LEFT JOIN " . TABLE_ORDERS_STATUS . " os ON os.orders_status_id = o.orders_status"
            . " AND os.language_id = 1"
            . " WHERE o.date_purchased >= DATE_SUB(NOW(), INTERVAL " . $days . " DAY)"
            . " AND (os.orders_status_name IS NULL OR os.orders_status_name NOT REGEXP"
            . " 'shipped|completed|delivered|cancelled|refunded|in-house')"
            . " ORDER BY o.orders_id DESC LIMIT 2000");
        $scanned = 0; $flagged = 0; $high = 0;
        while (!$r->EOF) {
            $scanned++;
            $res = self::evaluate((int)$r->fields['orders_id'],
                ['auto_hold' => false, 'alert' => false, 'who' => $who]);
            if ($res !== null) {
                $flagged++;
                if ($res['level'] === 'high') $high++;
            }
            $r->MoveNext();
        }
        self::audit($who, 'scan', 0, $days . 'd scanned ' . $scanned . ' flagged ' . $flagged . ' high ' . $high);
        return ['scanned' => $scanned, 'flagged' => $flagged, 'high' => $high];
    }

    public static function maybeAlert(int $ordersId, int $score, string $level, array $reasons, array $o, array $s): void
    {
        if (($s['alert_email_enabled'] ?? '1') !== '1') return;
        $min = (string)($s['alert_min_level'] ?? 'high');
        $rank = ['low' => 0, 'medium' => 1, 'high' => 2];
        if (($rank[$level] ?? 0) < ($rank[$min] ?? 2)) return;
        // One alert per order: audit marker check.
        global $db;
        $sent = $db->Execute("SELECT COUNT(*) AS c FROM " . self::tables()['audit']
            . " WHERE orders_id = " . $ordersId . " AND action = 'alert_sent'");
        if ((int)$sent->fields['c'] > 0) return;
        $to = trim((string)($s['alert_email'] ?? ''));
        if ($to === '' && defined('STORE_OWNER_EMAIL_ADDRESS')) $to = STORE_OWNER_EMAIL_ADDRESS;
        if ($to === '' || !function_exists('zen_mail')) return;
        $subject = 'Fraud Guard: order #' . $ordersId . ' flagged ' . strtoupper($level)
            . ' (score ' . $score . ')';
        $body = "Order #" . $ordersId . " was flagged by zenX Fraud Guard.\n\n"
            . "Customer: " . ($o['customers_name'] ?? '') . " <" . ($o['customers_email_address'] ?? '') . ">\n"
            . "Total: $" . number_format((float)($o['order_total'] ?? 0), 2) . "\n"
            . "Score: " . $score . " (" . $level . ")\n\nReasons:\n- "
            . implode("\n- ", array_map(fn($x) => $x['label'] . ' (+' . $x['points'] . ')', $reasons))
            . "\n\nReview it in Admin > Tools > zenX Fraud Guard before shipping.\n"
            . "Held for Review orders cannot get shipping labels until released to Processing.\n";
        try {
            zen_mail('', $to, $subject, $body, defined('STORE_NAME') ? STORE_NAME : 'Store',
                defined('EMAIL_FROM') ? EMAIL_FROM : $to, [], 'fraud_guard');
            self::audit('system', 'alert_sent', $ordersId, $to);
        } catch (Throwable $e) {
        }
    }

    /** Shipping block reason for an order, or '' if it may ship. */
    public static function shippingBlockReason(int $ordersId): string
    {
        global $db;
        try {
            self::ensureSchema();
            $s = self::settings();
            $heldId = self::heldStatusId($s);
            $r = $db->Execute("SELECT orders_status FROM " . TABLE_ORDERS . " WHERE orders_id = " . $ordersId);
            if (!$r->EOF && $heldId > 0 && (int)$r->fields['orders_status'] === $heldId) {
                return 'DO NOT SHIP - order is Held for Review (Fraud Guard / gateway hold). '
                    . 'Review it in Tools > zenX Fraud Guard and release it to Processing before creating labels.';
            }
            $f = $db->Execute("SELECT level FROM " . self::tables()['flags']
                . " WHERE orders_id = " . $ordersId . " AND status IN ('open','confirmed') LIMIT 1");
            if (!$f->EOF && (string)$f->fields['level'] === 'high') {
                return 'DO NOT SHIP - open HIGH Fraud Guard flag on this order. '
                    . 'Clear it in Tools > zenX Fraud Guard before creating labels.';
            }
        } catch (Throwable $e) {
        }
        return '';
    }
}
