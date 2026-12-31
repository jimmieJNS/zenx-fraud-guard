<?php
if (!defined('IS_ADMIN_FLAG') && PHP_SAPI !== 'cli') { die('Illegal Access'); }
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
            'refunds' => $p . 'zenx_fraud_refunds',
        ];
    }

    public static function defaults(): array
    {
        return [
            'enabled' => '1',
            'auto_hold_high' => '1',          // move high-risk Pending -> Held status
            'held_status_id' => '0',          // 0 = find held_status_name
            'held_status_name' => 'Held for Review',
            'release_status_id' => '0',       // 0 = find release_status_name
            'release_status_name' => 'Processing',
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
            'auto_void_refund' => '1',        // confirm fraud also voids/refunds the gateway charge
            'refunded_status_id' => '0',      // 0 = find refunded_status_name
            'refunded_status_name' => 'Refunded',
            'disposable_email_domains' => 'mailinator.com,tempmail.com,10minutemail.com,guerrillamail.com,yopmail.com,throwaway.email,getnada.com,sharklasers.com,trashmail.com,fakeinbox.com',
            'free_email_domains' => 'gmail.com,yahoo.com,hotmail.com,outlook.com,aol.com,icloud.com',
            'free_email_min_amount' => '',    // blank = reuse first_order_amount
            'gateway_held_history_phrase' => 'Held for review', // blank = skip history match
            'list_per_page' => '25',          // queue / audit rows per admin page
            'scan_limit' => '2000',           // most orders per scan
            'postcode_compare_length' => '5', // digits compared for ZIP/postcode
            'alert_subject_template' => 'Fraud Guard: order #{order_id} flagged {level} (score {score})',
            'alert_body_template' => "Order #{order_id} was flagged by zenX Fraud Guard.\n\n"
                . "Customer: {customer_name} <{customer_email}>\n"
                . "Total: \${total}\n"
                . "Score: {score} ({level_lower})\n\nReasons:\n- {reasons}"
                . "\n\nReview it in Admin > Tools > zenX Fraud Guard before shipping.\n"
                . "{held_status_name} orders cannot get shipping labels until released to {release_status_name}.\n",
            'label_block_held_message' => 'DO NOT SHIP - order is {held_status_name} (Fraud Guard / gateway hold). Review it in Tools > zenX Fraud Guard and release it to {release_status_name} before creating labels.',
            'label_block_flag_message' => 'DO NOT SHIP - open HIGH Fraud Guard flag on this order. Clear it in Tools > zenX Fraud Guard before creating labels.',
            'exempt_payment_codes' => 'posinstorecash,posinstorecard,posinstorepayment,zenx_pos,moneyorder,zenx_check',
            'alert_banner_enabled' => '1',    // open-flag banner on Orders page
            'alert_snooze_days' => '5,10,15,20,25', // Remind-me-in choices (days)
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
        $db->Execute("CREATE TABLE IF NOT EXISTS " . $t['refunds'] . " (
            refund_id INT(11) NOT NULL AUTO_INCREMENT,
            orders_id INT(11) NOT NULL,
            gateway VARCHAR(20) NOT NULL DEFAULT '',
            action VARCHAR(10) NOT NULL DEFAULT '',
            status VARCHAR(12) NOT NULL DEFAULT 'pending',
            amount DECIMAL(15,4) NOT NULL DEFAULT 0,
            currency VARCHAR(3) NOT NULL DEFAULT 'USD',
            ref_trans_id VARCHAR(64) NOT NULL DEFAULT '',
            trans_id VARCHAR(64) NOT NULL DEFAULT '',
            detail VARCHAR(255) NOT NULL DEFAULT '',
            idempotency_key VARCHAR(120) NOT NULL DEFAULT '',
            claim_token VARCHAR(40) NOT NULL DEFAULT '',
            admin_name VARCHAR(100) NOT NULL DEFAULT '',
            date_added DATETIME NOT NULL,
            last_modified DATETIME DEFAULT NULL,
            PRIMARY KEY (refund_id),
            UNIQUE KEY idempotency_key (idempotency_key),
            KEY orders_id (orders_id)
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
            if ($k === 'alert_banner_enabled') $v = ($v === '1') ? '1' : '0';
            elseif ($k === 'alert_snooze_days') $v = implode(',', self::snoozeDayChoices($v));
            elseif ($k === 'list_per_page') {
                $v = (string)max(5, min(200, (int)$v));
            } elseif ($k === 'scan_limit') {
                $v = (string)max(1, min(10000, (int)$v));
            } elseif ($k === 'postcode_compare_length') {
                $v = (string)max(1, min(10, (int)$v));
            } elseif ($k === 'free_email_min_amount') {
                $v = ($v === '' || !is_numeric($v)) ? '' : (string)max(0, (float)$v);
            } elseif ($k === 'disposable_email_domains' || $k === 'free_email_domains') {
                $v = implode(',', self::domainList($v));
            } elseif (in_array($k, ['held_status_name', 'release_status_name',
                'refunded_status_name', 'alert_subject_template', 'alert_body_template',
                'label_block_held_message', 'label_block_flag_message'], true)) {
                if ($v === '') $v = $def;
            } elseif (is_numeric($def) && $k !== 'alert_email') $v = (string)max(0, (float)$v);
            $db->Execute("INSERT INTO " . self::tables()['settings']
                . " (setting_key, setting_value) VALUES ('" . zen_db_input($k) . "', '"
                . zen_db_input($v) . "') ON DUPLICATE KEY UPDATE setting_value = '"
                . zen_db_input($v) . "'");
        }
    }

    /** Parse a comma list of snooze day choices: positive whole days,
     *  capped at 365, de-duplicated, sorted, at most 10 choices.
     *  Empty/invalid input falls back to the default 5,10,15,20,25. */
    public static function snoozeDayChoices($raw = null): array
    {
        if ($raw === null) {
            $s = self::settings();
            $raw = (string)($s['alert_snooze_days'] ?? '');
        }
        $days = [];
        foreach (explode(',', (string)$raw) as $part) {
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

    /** Email domain list from a comma setting (lowercase, de-duplicated). */
    public static function domainList($raw): array
    {
        $out = [];
        foreach (explode(',', (string)$raw) as $part) {
            $part = strtolower(trim($part));
            $part = ltrim($part, '@');
            if ($part !== '' && !in_array($part, $out, true)) $out[] = $part;
        }
        return $out;
    }

    /** Status name from settings, falling back to the general default. */
    public static function statusName(array $s, string $key): string
    {
        $v = trim((string)($s[$key] ?? ''));
        if ($v !== '') return $v;
        $d = self::defaults();
        return (string)($d[$key] ?? '');
    }

    /** Fill {placeholders} in a wording template. */
    public static function fillTemplate(string $tpl, array $vars): string
    {
        $map = [];
        foreach ($vars as $k => $v) $map['{' . $k . '}'] = (string)$v;
        return strtr($tpl, $map);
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
        return self::statusIdByName(self::statusName($s, 'held_status_name'),
            (int)($s['held_status_id'] ?? 0));
    }

    public static function releaseStatusId(array $s): int
    {
        return self::statusIdByName(self::statusName($s, 'release_status_name'),
            (int)($s['release_status_id'] ?? 0));
    }

    private static function norm(string $v): string
    {
        return strtolower(trim(preg_replace('/\s+/', ' ', $v)));
    }

    private static function zipCompare(string $v, array $s): string
    {
        $len = max(1, min(10, (int)($s['postcode_compare_length'] ?? 5)));
        return substr(preg_replace('/[^0-9]/', '', $v), 0, $len);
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
        $heldPhrase = trim((string)($s['gateway_held_history_phrase'] ?? 'Held for review'));
        if (!$gatewayHeld && $heldPhrase !== '') {
            $h = $db->Execute("SELECT COUNT(*) AS c FROM " . TABLE_ORDERS_STATUS_HISTORY
                . " WHERE orders_id = " . $ordersId
                . " AND comments LIKE '%" . zen_db_input($heldPhrase) . "%'");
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
                   'postcode' => self::zipCompare((string)$o['delivery_postcode'], $s)];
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
        $bZip = self::zipCompare((string)$o['billing_postcode'], $s);
        $dZip = self::zipCompare((string)$o['delivery_postcode'], $s);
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
            . ($dZip !== '' ? " OR LEFT(delivery_postcode,"
                . max(1, min(10, (int)($s['postcode_compare_length'] ?? 5)))
                . ") = '" . $dZip . "'" : '') . ")");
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
        $disposable = self::domainList((string)($s['disposable_email_domains'] ?? ''));
        $freeMin = trim((string)($s['free_email_min_amount'] ?? '')) !== ''
            ? (float)$s['free_email_min_amount'] : (float)$s['first_order_amount'];
        if (in_array($domain, $disposable, true)) {
            $add('pts_disposable_email', 'Disposable email domain ' . $domain);
        } elseif (in_array($domain, self::domainList((string)($s['free_email_domains'] ?? '')), true)
            && $total >= $freeMin) {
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
        $early = ['pending', strtolower(self::statusName($s, 'release_status_name'))];
        if (!in_array($cur, [1, 2], true) && !in_array(strtolower($name), $early, true)) return false;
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
                            . ($note !== '' ? ' - ' . $note : '') . '. Released to '
                            . self::statusName($s, 'release_status_name') . '.') . "')");
                    $released = true;
                }
            }
        }
        self::audit($who, 'cleared', $ordersId, $note . ($released ? ' [released to Processing]' : ''));
        return $released;
    }

    /**
     * Confirm fraud: flag confirmed + order held, then (unless turned
     * off) automatically void/refund the gateway charge - void when
     * unsettled, refund when settled (Authorize.Net and PayPal).
     * Returns the void/refund result:
     * [outcome => voided|refunded|already|manual|failed|unknown|skipped,
     *  gateway, amount, message]
     */
    public static function confirmFlag(int $ordersId, string $who, string $note, bool $autoRefund = true): array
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
        if (!$autoRefund) {
            $msg = 'Auto void/refund was off for this confirm - refund the payment manually if money was taken.';
            self::audit($who, 'refund_skipped', $ordersId, $msg);
            self::orderHistory($ordersId, 'Fraud Guard: ' . $msg);
            return ['outcome' => 'skipped', 'gateway' => '', 'amount' => 0.0, 'message' => $msg];
        }
        return self::voidRefundPayment($ordersId, $who);
    }

    /** Retry the void/refund on an already-confirmed flag. Safe to repeat:
     *  the gateway status is checked first, so a charge already voided or
     *  refunded is never credited twice. */
    public static function retryRefund(int $ordersId, string $who): array
    {
        global $db;
        self::ensureSchema();
        $f = $db->Execute("SELECT status FROM " . self::tables()['flags']
            . " WHERE orders_id = " . $ordersId . " LIMIT 1");
        if ($f->EOF || (string)$f->fields['status'] !== 'confirmed') {
            return ['outcome' => 'manual', 'gateway' => '', 'amount' => 0.0,
                'message' => 'Order #' . $ordersId . ' is not a confirmed-fraud flag - nothing refunded.'];
        }
        self::audit($who, 'refund_retry', $ordersId, '');
        return self::voidRefundPayment($ordersId, $who);
    }

    private static function configValue(string $key): string
    {
        global $db;
        if (defined($key)) return trim((string)constant($key));
        try {
            $r = $db->Execute("SELECT configuration_value FROM " . TABLE_CONFIGURATION
                . " WHERE configuration_key = '" . zen_db_input($key) . "' LIMIT 1");
            return $r->EOF ? '' : trim((string)$r->fields['configuration_value']);
        } catch (Throwable $e) {
            return '';
        }
    }

    private static function tableExists(string $name): bool
    {
        global $db;
        try {
            $r = $db->Execute("SHOW TABLES LIKE '" . zen_db_input($name) . "'");
            return !$r->EOF;
        } catch (Throwable $e) {
            return false;
        }
    }

    /**
     * What gateway charge (if any) sits on this order - used for the
     * confirm dialog and by the void/refund itself. Pure read.
     * gateway: authorizenet | paypal | manual | none
     */
    public static function paymentPreview(int $ordersId): array
    {
        global $db;
        $out = ['gateway' => 'none', 'label' => 'No gateway charge found',
            'amount' => 0.0, 'currency' => 'USD', 'ref_trans_id' => '', 'last4' => '',
            'detail' => ''];
        $o = $db->Execute("SELECT payment_module_code, payment_method, order_total, currency FROM "
            . TABLE_ORDERS . " WHERE orders_id = " . $ordersId . " LIMIT 1");
        if ($o->EOF) return $out;
        $code = strtolower((string)$o->fields['payment_module_code']);
        $out['amount'] = round((float)$o->fields['order_total'], 2);
        $out['currency'] = strtoupper((string)($o->fields['currency'] ?: 'USD'));

        // 1) Authorize.Net Accept checkout charge.
        $ana = (defined('DB_PREFIX') ? DB_PREFIX : '') . 'authorizenet_accept';
        if (self::tableExists($ana)) {
            try {
                $r = $db->Execute("SELECT * FROM " . $ana . " WHERE orders_id = " . $ordersId
                    . " AND transaction_type IN ('authCaptureTransaction','authOnlyTransaction')"
                    . " AND response_code IN (1,4) AND trans_id <> '' AND trans_id <> '0'"
                    . " ORDER BY id DESC LIMIT 1");
                if (!$r->EOF) {
                    $last4 = substr(preg_replace('/\D+/', '', (string)$r->fields['account_number']), -4);
                    return ['gateway' => 'authorizenet', 'label' => 'Authorize.Net',
                        'amount' => round((float)$r->fields['amount'], 2),
                        'currency' => strtoupper((string)($r->fields['currency'] ?: 'USD')),
                        'ref_trans_id' => (string)$r->fields['trans_id'], 'last4' => $last4,
                        'detail' => ((int)$r->fields['response_code'] === 4 ? 'held for review at gateway' : 'approved')];
                }
            } catch (Throwable $e) {
            }
        }
        // 2) POS Authorize.Net card charge attached to the order.
        $pos = (defined('DB_PREFIX') ? DB_PREFIX : '') . 'zenx_pos_card_attempts';
        if (self::tableExists($pos)) {
            try {
                $r = $db->Execute("SELECT * FROM " . $pos . " WHERE orders_id = " . $ordersId
                    . " AND action = 'charge' AND status IN ('approved','voided','refunded')"
                    . " AND trans_id <> '' AND trans_id <> '0' ORDER BY attempt_id DESC LIMIT 1");
                if (!$r->EOF) {
                    return ['gateway' => 'authorizenet', 'label' => 'Authorize.Net (POS)',
                        'amount' => round((float)$r->fields['amount'], 2),
                        'currency' => strtoupper((string)($r->fields['currency'] ?: 'USD')),
                        'ref_trans_id' => (string)$r->fields['trans_id'],
                        'last4' => (string)$r->fields['last4'],
                        'detail' => 'POS charge ' . (string)$r->fields['status']];
                }
            } catch (Throwable $e) {
            }
        }
        // 3) PayPal Restful capture / authorization.
        $pp = defined('TABLE_PAYPAL') ? TABLE_PAYPAL : ((defined('DB_PREFIX') ? DB_PREFIX : '') . 'paypal');
        if (self::tableExists($pp)) {
            try {
                $r = $db->Execute("SELECT * FROM " . $pp . " WHERE order_id = " . $ordersId
                    . " AND txn_type IN ('CAPTURE','AUTHORIZE') AND txn_id <> ''"
                    . " ORDER BY CASE txn_type WHEN 'CAPTURE' THEN 0 ELSE 1 END, paypal_ipn_id DESC LIMIT 1");
                if (!$r->EOF) {
                    $isCapture = (string)$r->fields['txn_type'] === 'CAPTURE';
                    return ['gateway' => 'paypal', 'label' => 'PayPal',
                        'amount' => round(abs((float)$r->fields['mc_gross']), 2),
                        'currency' => strtoupper((string)($r->fields['mc_currency'] ?: 'USD')),
                        'ref_trans_id' => (string)$r->fields['txn_id'], 'last4' => '',
                        'detail' => ($isCapture ? 'capture ' : 'authorization ')
                            . (string)$r->fields['payment_status'],
                        'paypal_kind' => $isCapture ? 'capture' : 'authorize',
                        'invoice' => (string)($r->fields['invoice'] ?? '')];
                }
            } catch (Throwable $e) {
            }
        }
        // 4) Known gateway but no API record we can act on.
        if (strpos($code, 'paypal') !== false) {
            $out['gateway'] = 'manual';
            $out['label'] = 'PayPal (no capture record)';
            $out['detail'] = 'Refund it in PayPal: Activity > find this order/payment > Refund.';
            return $out;
        }
        if (strpos($code, 'authorizenet') !== false) {
            $out['gateway'] = 'manual';
            $out['label'] = 'Authorize.Net (no charge record)';
            $out['detail'] = 'Void/refund it in the Authorize.Net merchant interface (Transaction Search by order/amount).';
            return $out;
        }
        $out['detail'] = 'Paid by ' . ((string)$o->fields['payment_method'] ?: $code ?: 'unknown')
            . ' - no gateway charge to void/refund. Refund manually if money was taken.';
        return $out;
    }

    /** Latest void/refund attempt row for an order, or null. */
    public static function latestRefund(int $ordersId): ?array
    {
        global $db;
        try {
            self::ensureSchema();
            $r = $db->Execute("SELECT * FROM " . self::tables()['refunds']
                . " WHERE orders_id = " . $ordersId . " ORDER BY refund_id DESC LIMIT 1");
            return $r->EOF ? null : $r->fields;
        } catch (Throwable $e) {
            return null;
        }
    }

    private static function orderHistory(int $ordersId, string $comment): void
    {
        global $db;
        try {
            $r = $db->Execute("SELECT orders_status FROM " . TABLE_ORDERS
                . " WHERE orders_id = " . $ordersId . " LIMIT 1");
            $status = $r->EOF ? 1 : (int)$r->fields['orders_status'];
            try {
                $db->Execute("INSERT INTO " . TABLE_ORDERS_STATUS_HISTORY
                    . " (orders_id, orders_status_id, date_added, customer_notified, updated_by, comments)"
                    . " VALUES (" . $ordersId . ", " . $status . ", NOW(), 0, 'zenX Fraud Guard', '"
                    . zen_db_input($comment) . "')");
            } catch (Throwable $e) {
                $db->Execute("INSERT INTO " . TABLE_ORDERS_STATUS_HISTORY
                    . " (orders_id, orders_status_id, date_added, customer_notified, comments)"
                    . " VALUES (" . $ordersId . ", " . $status . ", NOW(), 0, '"
                    . zen_db_input($comment) . "')");
            }
        } catch (Throwable $e) {
        }
    }

    /** After a successful void/refund: Held/Pending/Processing -> Refunded. */
    private static function moveToRefunded(int $ordersId, array $s, string $comment): bool
    {
        global $db;
        $refId = self::statusIdByName(self::statusName($s, 'refunded_status_name'),
            (int)($s['refunded_status_id'] ?? 0));
        if ($refId <= 0) return false;
        $r = $db->Execute("SELECT orders_status FROM " . TABLE_ORDERS . " WHERE orders_id = " . $ordersId);
        if ($r->EOF) return false;
        $cur = (int)$r->fields['orders_status'];
        if ($cur === $refId) return true;
        $allowed = array_filter([1, 2, self::heldStatusId($s)]);
        if (!in_array($cur, $allowed, true)) return false;
        $db->Execute("UPDATE " . TABLE_ORDERS . " SET orders_status = " . $refId
            . ", last_modified = NOW() WHERE orders_id = " . $ordersId);
        try {
            $db->Execute("INSERT INTO " . TABLE_ORDERS_STATUS_HISTORY
                . " (orders_id, orders_status_id, date_added, customer_notified, updated_by, comments)"
                . " VALUES (" . $ordersId . ", " . $refId . ", NOW(), 0, 'zenX Fraud Guard', '"
                . zen_db_input($comment) . "')");
        } catch (Throwable $e) {
            $db->Execute("INSERT INTO " . TABLE_ORDERS_STATUS_HISTORY
                . " (orders_id, orders_status_id, date_added, customer_notified, comments)"
                . " VALUES (" . $ordersId . ", " . $refId . ", NOW(), 0, '"
                . zen_db_input($comment) . "')");
        }
        return true;
    }

    /**
     * Claim the one void/refund slot for this charge so two admins (or a
     * double-click) can never credit twice. Returns the claim row, or
     * null when another attempt is in flight / already done (the caller
     * re-reads the row to explain). A failed/unknown attempt may be
     * re-claimed for a retry - the gateway status check that follows is
     * what makes the retry safe.
     */
    private static function claimRefund(array $preview, int $ordersId, string $who): ?array
    {
        global $db;
        $t = self::tables()['refunds'];
        $key = substr('fg-' . $ordersId . '-' . $preview['gateway'] . '-' . $preview['ref_trans_id'], 0, 120);
        $token = bin2hex(random_bytes(16));
        $db->Execute("INSERT IGNORE INTO " . $t
            . " (orders_id, gateway, action, status, amount, currency, ref_trans_id,"
            . " idempotency_key, claim_token, admin_name, date_added, last_modified) VALUES ("
            . $ordersId . ", '" . zen_db_input($preview['gateway']) . "', '', 'pending', "
            . (float)$preview['amount'] . ", '" . zen_db_input($preview['currency']) . "', '"
            . zen_db_input($preview['ref_trans_id']) . "', '" . zen_db_input($key) . "', '"
            . $token . "', '" . zen_db_input($who) . "', NOW(), NOW())");
        $r = $db->Execute("SELECT * FROM " . $t . " WHERE idempotency_key = '"
            . zen_db_input($key) . "' LIMIT 1");
        if ($r->EOF) return null;
        $row = $r->fields;
        if ((string)$row['claim_token'] === $token) return $row;
        // Existing claim: re-claim only a finished failure, or a pending
        // claim old enough that its request must have died.
        $stale = strtotime((string)$row['last_modified']) < time() - 900;
        if (in_array((string)$row['status'], ['error', 'unknown', 'manual'], true)
            || ((string)$row['status'] === 'pending' && $stale)) {
            $db->Execute("UPDATE " . $t . " SET status = 'pending', claim_token = '" . $token
                . "', admin_name = '" . zen_db_input($who) . "', last_modified = NOW()"
                . " WHERE refund_id = " . (int)$row['refund_id']
                . " AND claim_token = '" . zen_db_input((string)$row['claim_token']) . "'");
            $r2 = $db->Execute("SELECT * FROM " . $t . " WHERE refund_id = " . (int)$row['refund_id']);
            if (!$r2->EOF && (string)$r2->fields['claim_token'] === $token) return $r2->fields;
        }
        return null;
    }

    private static function finishClaim(int $refundId, string $status, string $action,
        string $transId, string $detail): void
    {
        global $db;
        $db->Execute("UPDATE " . self::tables()['refunds'] . " SET status = '" . zen_db_input($status)
            . "', action = '" . zen_db_input($action) . "', trans_id = '" . zen_db_input($transId)
            . "', detail = '" . zen_db_input(substr($detail, 0, 255)) . "', last_modified = NOW()"
            . " WHERE refund_id = " . $refundId);
    }

    /**
     * Void (unsettled) or refund (settled) the gateway charge on a
     * confirmed-fraud order. Fail-safe: the gateway status is read
     * first; anything unclear stops with a manual instruction and
     * credits nothing.
     */
    public static function voidRefundPayment(int $ordersId, string $who): array
    {
        self::ensureSchema();
        $s = self::settings();
        $preview = self::paymentPreview($ordersId);
        $money = '$' . number_format((float)$preview['amount'], 2);
        if ($preview['gateway'] === 'none' || $preview['gateway'] === 'manual') {
            $msg = 'No automatic refund: ' . $preview['detail'];
            self::audit($who, 'refund_manual', $ordersId, $preview['label'] . ' ' . $money);
            self::orderHistory($ordersId, 'Fraud Guard confirmed fraud. ' . $msg . ' Do not ship.');
            return ['outcome' => 'manual', 'gateway' => $preview['gateway'],
                'amount' => (float)$preview['amount'], 'message' => $msg];
        }
        $claim = self::claimRefund($preview, $ordersId, $who);
        if ($claim === null) {
            $prior = self::latestRefund($ordersId);
            if ($prior && (string)$prior['status'] === 'approved') {
                $msg = $preview['label'] . ' charge already '
                    . ((string)$prior['action'] === 'void' ? 'voided' : 'refunded')
                    . ' ' . $money . ' - nothing sent again.';
                self::audit($who, 'refund_duplicate', $ordersId, $msg);
                return ['outcome' => 'already', 'gateway' => $preview['gateway'],
                    'amount' => (float)$preview['amount'], 'message' => $msg];
            }
            $msg = 'A void/refund for this order is already in progress - wait a minute, '
                . 'then use Retry void/refund. Nothing was sent twice.';
            self::audit($who, 'refund_in_progress', $ordersId, $msg);
            return ['outcome' => 'unknown', 'gateway' => $preview['gateway'],
                'amount' => (float)$preview['amount'], 'message' => $msg];
        }
        $result = $preview['gateway'] === 'authorizenet'
            ? self::authnetVoidRefund($preview, $ordersId, $who)
            : self::paypalVoidRefund($preview, $ordersId, $who);
        $statusMap = ['voided' => 'approved', 'refunded' => 'approved', 'already' => 'approved',
            'manual' => 'manual', 'failed' => 'error', 'unknown' => 'unknown'];
        self::finishClaim((int)$claim['refund_id'], $statusMap[$result['outcome']] ?? 'error',
            (string)($result['action'] ?? ''), (string)($result['trans_id'] ?? ''), $result['message']);
        self::audit($who, 'refund_' . $result['outcome'], $ordersId,
            $preview['label'] . ' ' . $money . ' ref ' . $preview['ref_trans_id']
            . ' - ' . $result['message']);
        if (in_array($result['outcome'], ['voided', 'refunded', 'already'], true)) {
            $moved = self::moveToRefunded($ordersId, $s,
                'Fraud Guard: confirmed fraud, ' . $result['message']);
            if (!$moved) self::orderHistory($ordersId, 'Fraud Guard: ' . $result['message']);
        } else {
            self::orderHistory($ordersId, 'Fraud Guard confirmed fraud - DO NOT SHIP. '
                . $result['message']);
        }
        return ['outcome' => $result['outcome'], 'gateway' => $preview['gateway'],
            'amount' => (float)$preview['amount'], 'message' => $result['message']];
    }

    /** Test hook: when set (code/CLI only, never from the admin UI), all
     *  gateway HTTP goes through this callable:
     *  fn(method, url, headers[], body) => [http_code, decoded_array|null, comm_error] */
    public static $httpTransport = null;

    private static function http(string $method, string $url, array $headers, string $body): array
    {
        if (is_callable(self::$httpTransport)) {
            return call_user_func(self::$httpTransport, $method, $url, $headers, $body);
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $raw = curl_exec($ch);
        $err = curl_error($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($raw === false || $err !== '') return [$code, null, $err !== '' ? $err : 'connection failed'];
        $decoded = json_decode(preg_replace('/^\xEF\xBB\xBF/', '', trim((string)$raw)), true);
        return [$code, is_array($decoded) ? $decoded : null, ''];
    }

    private static function authnetCall(string $requestName, array $body): array
    {
        $login = self::configValue('MODULE_PAYMENT_AUTHORIZENET_ACCEPT_LOGIN');
        $key = self::configValue('MODULE_PAYMENT_AUTHORIZENET_ACCEPT_TXNKEY');
        $mode = self::configValue('MODULE_PAYMENT_AUTHORIZENET_ACCEPT_TESTMODE');
        if ($login === '' || $key === '') {
            return ['ok' => false, 'comm' => false, 'message' => 'Authorize.Net is not set up in Modules > Payment.'];
        }
        $endpoint = ($mode === 'Sandbox')
            ? 'https://apitest.authorize.net/xml/v1/request.api'
            : 'https://api.authorize.net/xml/v1/request.api';
        $payload = [$requestName => array_merge(
            ['merchantAuthentication' => ['name' => $login, 'transactionKey' => $key]], $body)];
        [$code, $decoded, $err] = self::http('POST', $endpoint,
            ['Content-Type: application/json', 'Accept: application/json'],
            json_encode($payload, JSON_UNESCAPED_SLASHES));
        if ($err !== '' || $decoded === null) {
            return ['ok' => false, 'comm' => true,
                'message' => 'Could not reach Authorize.Net' . ($code > 0 ? ' (HTTP ' . $code . ')' : '') . '.'];
        }
        return ['ok' => true, 'comm' => false, 'mode' => $mode, 'response' => $decoded,
            'message' => (string)($decoded['messages']['message'][0]['text'] ?? '')];
    }

    private static function authnetVoidRefund(array $preview, int $ordersId, string $who): array
    {
        $refId = (string)$preview['ref_trans_id'];
        $amount = round((float)$preview['amount'], 2);
        $money = '$' . number_format($amount, 2);
        // 1) Read the gateway status first - this decides void vs refund
        //    and stops a double credit on retry.
        $d = self::authnetCall('getTransactionDetailsRequest', ['transId' => $refId]);
        if (!$d['ok']) {
            return ['outcome' => $d['comm'] ? 'unknown' : 'manual', 'action' => '', 'trans_id' => '',
                'message' => $d['message'] . ' Nothing was voided/refunded - check Authorize.Net '
                    . 'Transaction Search for TransID ' . $refId . ', then Retry void/refund here.'];
        }
        $t = is_array($d['response']['transaction'] ?? null) ? $d['response']['transaction'] : [];
        $status = (string)($t['transactionStatus'] ?? '');
        $gwAmount = round((float)($t['settleAmount'] ?? $t['authAmount'] ?? 0), 2);
        $card = is_array($t['payment']['creditCard'] ?? null) ? $t['payment']['creditCard'] : [];
        $last4 = substr(preg_replace('/\D+/', '', (string)($card['cardNumber'] ?? '')), -4);
        if ($last4 === '') $last4 = (string)$preview['last4'];
        if ($status === '') {
            return ['outcome' => 'manual', 'action' => '', 'trans_id' => '',
                'message' => 'Authorize.Net returned no status for TransID ' . $refId
                    . ' (' . ($d['message'] ?: 'no detail') . '). Nothing credited - void/refund it '
                    . 'manually in the Authorize.Net merchant interface.'];
        }
        if (in_array($status, ['voided', 'declined', 'expired', 'failedReview'], true)) {
            return ['outcome' => 'already', 'action' => 'void', 'trans_id' => '',
                'message' => 'Authorize.Net already shows this charge as ' . $status
                    . ' - no money was taken, nothing to refund.'];
        }
        if (in_array($status, ['refundPendingSettlement', 'refundSettledSuccessfully'], true)) {
            return ['outcome' => 'already', 'action' => 'refund', 'trans_id' => '',
                'message' => 'Authorize.Net already shows a refund for this charge (' . $status
                    . ') - nothing sent again.'];
        }
        $voidable = ['capturedPendingSettlement', 'authorizedPendingCapture',
            'FDSPendingReview', 'FDSAuthorizedPendingReview', 'underReview'];
        if (!in_array($status, $voidable, true) && $status !== 'settledSuccessfully') {
            return ['outcome' => 'manual', 'action' => '', 'trans_id' => '',
                'message' => 'Authorize.Net status is "' . $status . '" - not safe to auto void/refund. '
                    . 'Handle TransID ' . $refId . ' manually in the Authorize.Net merchant interface.'];
        }
        if ($gwAmount > 0 && abs($gwAmount - $amount) > 0.01) {
            return ['outcome' => 'manual', 'action' => '', 'trans_id' => '',
                'message' => 'Authorize.Net amount $' . number_format($gwAmount, 2)
                    . ' does not match the recorded charge ' . $money
                    . ' - nothing credited. Void/refund manually in Authorize.Net.'];
        }
        // 2) Void if unsettled; refund if settled. A void that answers
        //    "settled" falls through to the refund (void credited nothing).
        $kinds = $status === 'settledSuccessfully' ? ['refund'] : ['void', 'refund'];
        foreach ($kinds as $kind) {
            $request = $kind === 'void'
                ? ['transactionType' => 'voidTransaction', 'refTransId' => $refId]
                : ['transactionType' => 'refundTransaction',
                    'amount' => number_format($amount, 2, '.', ''),
                    'payment' => ['creditCard' => ['cardNumber' => $last4, 'expirationDate' => 'XXXX']],
                    'refTransId' => $refId];
            $mode = self::configValue('MODULE_PAYMENT_AUTHORIZENET_ACCEPT_TESTMODE');
            $settings = [['settingName' => 'emailCustomer', 'settingValue' => 'false']];
            if ($mode === 'Test') $settings[] = ['settingName' => 'testRequest', 'settingValue' => 'true'];
            $request['transactionSettings'] = ['setting' => $settings];
            $r = self::authnetCall('createTransactionRequest', [
                'refId' => substr('FG' . $ordersId . '-' . $kind, 0, 20),
                'transactionRequest' => $request,
            ]);
            if (!$r['ok']) {
                return ['outcome' => $r['comm'] ? 'unknown' : 'manual', 'action' => $kind, 'trans_id' => '',
                    'message' => $r['message'] . ' The ' . $kind . ' outcome is unknown - check '
                        . 'Authorize.Net for TransID ' . $refId . ' before retrying. Do NOT refund twice.'];
            }
            $tr = is_array($r['response']['transactionResponse'] ?? null)
                ? $r['response']['transactionResponse'] : [];
            $code = (int)($tr['responseCode'] ?? 0);
            $reason = (string)($tr['errors'][0]['errorText'] ?? $tr['messages'][0]['description'] ?? $r['message']);
            $reasonCode = (string)($tr['errors'][0]['errorCode'] ?? '');
            $newTrans = (string)($tr['transId'] ?? '');
            self::recordAuthnetRow($ordersId, $kind . 'Transaction', $newTrans, $refId,
                $code, $reasonCode, $reason, $amount, (string)$preview['currency']);
            if ($code === 1) {
                return ['outcome' => $kind === 'void' ? 'voided' : 'refunded', 'action' => $kind,
                    'trans_id' => $newTrans,
                    'message' => 'Authorize.Net ' . ($kind === 'void' ? 'VOIDED' : 'REFUNDED') . ' '
                        . $money . ($last4 !== '' ? ' card •' . $last4 : '')
                        . ' (original TransID ' . $refId
                        . ($newTrans !== '' && $newTrans !== '0' ? ', ' . $kind . ' TransID ' . $newTrans : '')
                        . ') by ' . $who . '.'];
            }
            $settled = $kind === 'void'
                && (stripos($reason, 'settled') !== false || in_array($reasonCode, ['310', '311'], true));
            if ($settled) continue;
            $heldHint = in_array($status, ['FDSPendingReview', 'FDSAuthorizedPendingReview', 'underReview'], true)
                ? ' This charge is held for review at Authorize.Net - decline it there '
                    . '(Tools > Fraud Detection Suite / Transaction Search), which releases the hold.'
                : '';
            return ['outcome' => 'failed', 'action' => $kind, 'trans_id' => $newTrans,
                'message' => 'Authorize.Net did not ' . $kind . ' the charge: '
                    . ($reason !== '' ? $reason : 'gateway error') . ' Nothing was credited.'
                    . $heldHint . ' Fix it in Authorize.Net, then Retry void/refund here.'];
        }
        return ['outcome' => 'failed', 'action' => '', 'trans_id' => '',
            'message' => 'Authorize.Net did not void or refund the charge. Nothing was credited.'];
    }

    private static function recordAuthnetRow(int $ordersId, string $type, string $transId,
        string $refTransId, int $code, string $reasonCode, string $reason, float $amount, string $currency): void
    {
        global $db;
        $ana = (defined('DB_PREFIX') ? DB_PREFIX : '') . 'authorizenet_accept';
        if (!self::tableExists($ana)) return;
        try {
            $db->Execute("INSERT INTO " . $ana
                . " (orders_id, transaction_type, trans_id, ref_trans_id, response_code, reason_code,"
                . " response_text, amount, currency, payment_source, date_added) VALUES ("
                . $ordersId . ", '" . zen_db_input($type) . "', '" . zen_db_input($transId) . "', '"
                . zen_db_input($refTransId) . "', " . $code . ", '" . zen_db_input($reasonCode) . "', '"
                . zen_db_input(substr($reason, 0, 255)) . "', " . $amount . ", '"
                . zen_db_input($currency) . "', 'zenx_fraud_guard', NOW())");
        } catch (Throwable $e) {
        }
    }

    private static function paypalToken(): array
    {
        $server = self::configValue('MODULE_PAYMENT_PAYPALR_SERVER');
        $live = $server === 'live';
        $clientId = self::configValue('MODULE_PAYMENT_PAYPALR_CLIENTID_' . ($live ? 'L' : 'S'));
        $secret = self::configValue('MODULE_PAYMENT_PAYPALR_SECRET_' . ($live ? 'L' : 'S'));
        if ($clientId === '' || $secret === '') {
            return ['ok' => false, 'comm' => false,
                'message' => 'PayPal API credentials are not set up (Modules > Payment > PayPal Restful).'];
        }
        $base = $live ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com';
        [$code, $decoded, $err] = self::http('POST', $base . '/v1/oauth2/token',
            ['Accept: application/json', 'Accept-Language: en_US',
             'Content-Type: application/x-www-form-urlencoded',
             'Authorization: Basic ' . base64_encode($clientId . ':' . $secret)],
            'grant_type=client_credentials');
        if ($err !== '' || $decoded === null || empty($decoded['access_token'])) {
            return ['ok' => false, 'comm' => $err !== '',
                'message' => 'Could not sign in to the PayPal API'
                    . ($code > 0 ? ' (HTTP ' . $code . ')' : '') . '.'];
        }
        return ['ok' => true, 'base' => $base, 'token' => (string)$decoded['access_token']];
    }

    private static function paypalCall(array $auth, string $method, string $path,
        ?array $body, string $requestId = ''): array
    {
        $headers = ['Accept: application/json', 'Content-Type: application/json',
            'Authorization: Bearer ' . $auth['token']];
        if ($requestId !== '') $headers[] = 'PayPal-Request-Id: ' . $requestId;
        [$code, $decoded, $err] = self::http($method, $auth['base'] . $path, $headers,
            $body === null ? '' : json_encode($body, JSON_UNESCAPED_SLASHES));
        if ($err !== '') return ['ok' => false, 'comm' => true, 'http' => $code, 'response' => null,
            'message' => 'Connection to PayPal was lost.'];
        // A 204 (void) has no body and is success.
        if ($code === 204) return ['ok' => true, 'comm' => false, 'http' => 204, 'response' => [], 'message' => ''];
        if ($decoded === null) return ['ok' => false, 'comm' => true, 'http' => $code, 'response' => null,
            'message' => 'PayPal returned an unreadable response (HTTP ' . $code . ').'];
        $issue = (string)($decoded['details'][0]['issue'] ?? $decoded['name'] ?? '');
        return ['ok' => $code >= 200 && $code < 300, 'comm' => false, 'http' => $code,
            'response' => $decoded, 'issue' => $issue,
            'message' => (string)($decoded['details'][0]['description'] ?? $decoded['message'] ?? '')];
    }

    private static function paypalVoidRefund(array $preview, int $ordersId, string $who): array
    {
        global $db;
        $refId = (string)$preview['ref_trans_id'];
        $amount = round((float)$preview['amount'], 2);
        $money = '$' . number_format($amount, 2);
        $auth = self::paypalToken();
        if (!$auth['ok']) {
            return ['outcome' => $auth['comm'] ? 'unknown' : 'manual', 'action' => '', 'trans_id' => '',
                'message' => $auth['message'] . ' Nothing was refunded - refund it in PayPal '
                    . '(Activity > payment ' . $refId . ' > Refund), then Retry here to record it.'];
        }
        $kind = (string)($preview['paypal_kind'] ?? 'capture');
        if ($kind === 'authorize') {
            $g = self::paypalCall($auth, 'GET', '/v2/payments/authorizations/' . urlencode($refId), null);
            if (!$g['ok']) {
                return ['outcome' => $g['comm'] ? 'unknown' : 'manual', 'action' => 'void', 'trans_id' => '',
                    'message' => 'Could not read the PayPal authorization ' . $refId . ' ('
                        . ($g['message'] ?: 'HTTP ' . $g['http']) . '). Nothing voided - void it in PayPal, then Retry here.'];
            }
            $status = strtoupper((string)($g['response']['status'] ?? ''));
            if (in_array($status, ['VOIDED', 'EXPIRED', 'DENIED'], true)) {
                return ['outcome' => 'already', 'action' => 'void', 'trans_id' => '',
                    'message' => 'PayPal authorization already ' . $status . ' - no money was taken.'];
            }
            if ($status !== 'CREATED') {
                return ['outcome' => 'manual', 'action' => 'void', 'trans_id' => '',
                    'message' => 'PayPal authorization status is ' . ($status ?: 'unknown')
                        . ' - not safe to auto-void. Handle payment ' . $refId . ' in PayPal manually.'];
            }
            $v = self::paypalCall($auth, 'POST',
                '/v2/payments/authorizations/' . urlencode($refId) . '/void', null,
                substr(hash('sha256', 'fg-void-' . $ordersId . '-' . $refId), 0, 32));
            if (!$v['ok']) {
                return ['outcome' => $v['comm'] ? 'unknown' : 'failed', 'action' => 'void', 'trans_id' => '',
                    'message' => 'PayPal did not void the authorization: '
                        . ($v['message'] ?: 'HTTP ' . $v['http'])
                        . ' Nothing was credited - check PayPal before retrying.'];
            }
            self::recordPaypalRow($ordersId, 'VOID', $refId, $refId, $amount,
                (string)$preview['currency'], 'VOIDED');
            return ['outcome' => 'voided', 'action' => 'void', 'trans_id' => $refId,
                'message' => 'PayPal authorization VOIDED ' . $money . ' (' . $refId . ') by ' . $who . '.'];
        }
        // Capture: read status first, refund what is left.
        $g = self::paypalCall($auth, 'GET', '/v2/payments/captures/' . urlencode($refId), null);
        if (!$g['ok']) {
            return ['outcome' => $g['comm'] ? 'unknown' : 'manual', 'action' => 'refund', 'trans_id' => '',
                'message' => 'Could not read the PayPal capture ' . $refId . ' ('
                    . ($g['message'] ?: 'HTTP ' . $g['http']) . '). Nothing refunded - refund it in PayPal '
                    . '(Activity > payment > Refund), then Retry here to record it.'];
        }
        $status = strtoupper((string)($g['response']['status'] ?? ''));
        if ($status === 'REFUNDED') {
            return ['outcome' => 'already', 'action' => 'refund', 'trans_id' => '',
                'message' => 'PayPal already shows this capture REFUNDED - nothing sent again.'];
        }
        if (in_array($status, ['DECLINED', 'FAILED'], true)) {
            return ['outcome' => 'already', 'action' => 'refund', 'trans_id' => '',
                'message' => 'PayPal capture is ' . $status . ' - no money was taken.'];
        }
        if ($status === 'PENDING') {
            return ['outcome' => 'manual', 'action' => 'refund', 'trans_id' => '',
                'message' => 'PayPal capture is still PENDING - wait for it to complete, '
                    . 'then Retry void/refund here. Do not ship.'];
        }
        if (!in_array($status, ['COMPLETED', 'PARTIALLY_REFUNDED'], true)) {
            return ['outcome' => 'manual', 'action' => 'refund', 'trans_id' => '',
                'message' => 'PayPal capture status is ' . ($status ?: 'unknown')
                    . ' - not safe to auto-refund. Handle payment ' . $refId . ' in PayPal manually.'];
        }
        $captureAmount = round((float)($g['response']['amount']['value'] ?? $amount), 2);
        $currency = strtoupper((string)($g['response']['amount']['currency_code'] ?? $preview['currency']));
        // Subtract refunds already recorded for this capture.
        $alreadyRefunded = 0.0;
        $pp = defined('TABLE_PAYPAL') ? TABLE_PAYPAL : ((defined('DB_PREFIX') ? DB_PREFIX : '') . 'paypal');
        try {
            $r = $db->Execute("SELECT COALESCE(SUM(ABS(mc_gross)),0) AS s FROM " . $pp
                . " WHERE order_id = " . $ordersId . " AND txn_type = 'REFUND'"
                . " AND parent_txn_id = '" . zen_db_input($refId) . "'");
            if (!$r->EOF) $alreadyRefunded = round((float)$r->fields['s'], 2);
        } catch (Throwable $e) {
        }
        $refundAmount = round($captureAmount - $alreadyRefunded, 2);
        if ($refundAmount <= 0) {
            return ['outcome' => 'already', 'action' => 'refund', 'trans_id' => '',
                'message' => 'PayPal capture already fully refunded in the records - nothing sent again.'];
        }
        $body = [
            'amount' => ['value' => number_format($refundAmount, 2, '.', ''), 'currency_code' => $currency],
            'invoice_id' => (string)($preview['invoice'] ?? '') !== ''
                ? (string)$preview['invoice'] : (string)$ordersId,
            'note_to_payer' => 'Order cancelled - full refund.',
        ];
        $r = self::paypalCall($auth, 'POST',
            '/v2/payments/captures/' . urlencode($refId) . '/refund', $body,
            substr(hash('sha256', 'fg-refund-' . $ordersId . '-' . $refId), 0, 32));
        if (!$r['ok']) {
            if (strpos((string)($r['issue'] ?? ''), 'FULLY_REFUNDED') !== false
                || stripos((string)$r['message'], 'fully refunded') !== false) {
                return ['outcome' => 'already', 'action' => 'refund', 'trans_id' => '',
                    'message' => 'PayPal says this capture is already fully refunded - nothing sent again.'];
            }
            return ['outcome' => $r['comm'] ? 'unknown' : 'failed', 'action' => 'refund', 'trans_id' => '',
                'message' => 'PayPal did not refund: ' . ($r['message'] ?: 'HTTP ' . $r['http'])
                    . ' Nothing was credited - check PayPal Activity for payment ' . $refId
                    . ' before retrying. Do NOT refund twice.'];
        }
        $refundId = (string)($r['response']['id'] ?? '');
        $refundStatus = strtoupper((string)($r['response']['status'] ?? 'COMPLETED'));
        self::recordPaypalRow($ordersId, 'REFUND', $refundId, $refId, $refundAmount, $currency, $refundStatus);
        return ['outcome' => 'refunded', 'action' => 'refund', 'trans_id' => $refundId,
            'message' => 'PayPal REFUNDED $' . number_format($refundAmount, 2)
                . ' (capture ' . $refId . ($refundId !== '' ? ', refund ' . $refundId : '')
                . ', status ' . $refundStatus . ') by ' . $who . '.'];
    }

    private static function recordPaypalRow(int $ordersId, string $type, string $txnId,
        string $parentTxnId, float $amount, string $currency, string $status): void
    {
        global $db;
        $pp = defined('TABLE_PAYPAL') ? TABLE_PAYPAL : ((defined('DB_PREFIX') ? DB_PREFIX : '') . 'paypal');
        if (!self::tableExists($pp)) return;
        try {
            $db->Execute("INSERT INTO " . $pp
                . " (order_id, txn_type, module_name, module_mode, payment_status, mc_currency,"
                . " txn_id, parent_txn_id, mc_gross, payment_date, last_modified, date_added, memo)"
                . " VALUES (" . $ordersId . ", '" . zen_db_input($type) . "', 'paypalr', '"
                . zen_db_input(self::configValue('MODULE_PAYMENT_PAYPALR_SERVER')) . "', '"
                . zen_db_input($status) . "', '" . zen_db_input($currency) . "', '"
                . zen_db_input($txnId) . "', '" . zen_db_input($parentTxnId) . "', " . $amount
                . ", NOW(), NOW(), NOW(), 'zenX Fraud Guard confirmed-fraud " . strtolower($type) . "')");
        } catch (Throwable $e) {
        }
    }

    /** Scan recent orders, flag only (no auto-hold on old orders). */
    public static function scanRecent(int $days, string $who): array
    {
        global $db;
        self::ensureSchema();
        $days = max(1, min(365, $days));
        $scanLimit = max(1, min(10000, (int)(self::settings()['scan_limit'] ?? 2000)));
        // Skip finished/in-house orders: flagging shipped history is noise.
        $r = $db->Execute("SELECT o.orders_id FROM " . TABLE_ORDERS . " o"
            . " LEFT JOIN " . TABLE_ORDERS_STATUS . " os ON os.orders_status_id = o.orders_status"
            . " AND os.language_id = 1"
            . " WHERE o.date_purchased >= DATE_SUB(NOW(), INTERVAL " . $days . " DAY)"
            . " AND (os.orders_status_name IS NULL OR os.orders_status_name NOT REGEXP"
            . " 'shipped|completed|delivered|cancelled|refunded|in-house')"
            . " ORDER BY o.orders_id DESC LIMIT " . $scanLimit);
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
        $vars = [
            'order_id' => $ordersId,
            'level' => strtoupper($level),
            'level_lower' => $level,
            'score' => $score,
            'customer_name' => (string)($o['customers_name'] ?? ''),
            'customer_email' => (string)($o['customers_email_address'] ?? ''),
            'total' => number_format((float)($o['order_total'] ?? 0), 2),
            'reasons' => implode("\n- ",
                array_map(fn($x) => $x['label'] . ' (+' . $x['points'] . ')', $reasons)),
            'held_status_name' => self::statusName($s, 'held_status_name'),
            'release_status_name' => self::statusName($s, 'release_status_name'),
        ];
        $d = self::defaults();
        $subject = self::fillTemplate(
            trim((string)($s['alert_subject_template'] ?? '')) !== ''
                ? (string)$s['alert_subject_template'] : (string)$d['alert_subject_template'],
            $vars);
        $body = self::fillTemplate(
            trim((string)($s['alert_body_template'] ?? '')) !== ''
                ? (string)$s['alert_body_template'] : (string)$d['alert_body_template'],
            $vars);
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
                $d = self::defaults();
                $tpl = trim((string)($s['label_block_held_message'] ?? '')) !== ''
                    ? (string)$s['label_block_held_message']
                    : (string)$d['label_block_held_message'];
                return self::fillTemplate($tpl, [
                    'order_id' => $ordersId,
                    'held_status_name' => self::statusName($s, 'held_status_name'),
                    'release_status_name' => self::statusName($s, 'release_status_name'),
                ]);
            }
            $f = $db->Execute("SELECT level FROM " . self::tables()['flags']
                . " WHERE orders_id = " . $ordersId . " AND status IN ('open','confirmed') LIMIT 1");
            if (!$f->EOF && (string)$f->fields['level'] === 'high') {
                $d = self::defaults();
                $tpl = trim((string)($s['label_block_flag_message'] ?? '')) !== ''
                    ? (string)$s['label_block_flag_message']
                    : (string)$d['label_block_flag_message'];
                return self::fillTemplate($tpl, [
                    'order_id' => $ordersId,
                    'held_status_name' => self::statusName($s, 'held_status_name'),
                    'release_status_name' => self::statusName($s, 'release_status_name'),
                ]);
            }
        } catch (Throwable $e) {
        }
        return '';
    }
}
