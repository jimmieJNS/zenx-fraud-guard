<?php
return [
    'pluginVersion' => 'v1.0.1',
    'pluginName' => 'zenX Fraud Guard',
    'pluginDescription' => 'Credit-card fraud detection for Zen Cart orders: every new checkout order is risk-scored (gateway held-for-review, AVS/CVV mismatch, billing vs delivery mismatch, new account, first-order/high-value, guest checkout, velocity, duplicate totals, same card under another email, disposable email, blocklist). Tools > zenX Fraud Guard tabbed admin: review queue with clear/release or confirm-fraud actions, configurable rule points and thresholds, email/IP/phone/ZIP blocklist, scan of recent orders, audit log, and email alerts. High-risk orders can auto-move to Held for Review, and shipping labels are blocked on Held for Review orders until released to Processing (with zenX Shipping Labels).',
    'pluginAuthor' => 'zenX',
    'pluginId' => '0',
    'zcVersions' => ['v2.2.0', 'v2.2.1', 'v2.2.2', 'v2.2.3'],
    'changelog' => 'v1.0.1 2026-12-22: admin layout only (Quote-to-Order style) - summary stat cards, status chips, search/filter on queue/blocklist/audit, Rules grouped into expandable sections with label-left rows, settings search, expand/collapse, sticky save bar with unsaved-changes warning, confirm dialogs, readable dark/light mode, responsive tables. No scoring, threshold, schema or label-block changes. v1.0.0 2026-12-22: initial release - risk scoring observer on checkout, review queue, configurable rules, blocklist, recent-order scan, audit, alerts, auto-hold high risk, shipping-label block integration.',
    'github_repo' => 'https://github.com/jimmieJNS/zenx-fraud-guard',
    'pluginGroups' => [],
];
