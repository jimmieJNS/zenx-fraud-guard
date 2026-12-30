<?php
if (!defined('IS_ADMIN_FLAG') && PHP_SAPI !== 'cli') { die('Illegal Access'); }
/** zenX Fraud Guard: filenames + tables. */
if (!defined('FILENAME_ZENX_FRAUD_GUARD')) define('FILENAME_ZENX_FRAUD_GUARD', 'zenx_fraud_guard');
if (!defined('TABLE_ZENX_FRAUD_FLAGS')) define('TABLE_ZENX_FRAUD_FLAGS', DB_PREFIX . 'zenx_fraud_flags');
if (!defined('TABLE_ZENX_FRAUD_SETTINGS')) define('TABLE_ZENX_FRAUD_SETTINGS', DB_PREFIX . 'zenx_fraud_settings');
if (!defined('TABLE_ZENX_FRAUD_BLOCKLIST')) define('TABLE_ZENX_FRAUD_BLOCKLIST', DB_PREFIX . 'zenx_fraud_blocklist');
if (!defined('TABLE_ZENX_FRAUD_AUDIT')) define('TABLE_ZENX_FRAUD_AUDIT', DB_PREFIX . 'zenx_fraud_audit');
