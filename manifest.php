<?php
return [
    'pluginVersion' => 'v1.1.1',
    'pluginName' => 'zenX Fraud Guard',
    'pluginDescription' => 'Credit-card fraud detection for Zen Cart orders: every new checkout order is risk-scored (gateway held-for-review, AVS/CVV mismatch, billing vs delivery mismatch, new account, first-order/high-value, guest checkout, velocity, duplicate totals, same card under another email, disposable email, blocklist). Tools > zenX Fraud Guard tabbed admin: review queue with clear/release or confirm-fraud actions, configurable rule points and thresholds, email/IP/phone/ZIP blocklist, scan of recent orders, audit log, email alerts, and automatic void (unsettled) / refund (settled) of the Authorize.Net or PayPal charge when fraud is confirmed. High-risk orders can auto-move to Held for Review, and shipping labels are blocked on Held for Review orders until released to Processing (with zenX Shipping Labels).',
    'pluginAuthor' => 'zenX',
    'pluginId' => '0',
    'zcVersions' => ['v200', 'v201', 'v210', 'v221', 'v222', 'v223'],
    'changelog' => 'v1.1.1 2026-12-23: Zen Cart 2.0.0-2.2.3 compatibility verified (manifest widened; no functional changes); v1.1.0 2026-12-22: confirm fraud auto void/refund - Authorize.Net (checkout + POS charges) and PayPal Restful (capture refund / authorization void); gateway status checked first, claim row + idempotency prevent double credit, unknown outcomes stop with manual instructions and a safe Retry button; successful void/refund moves the order to Refunded, failures stay Held for Review; queue shows the gateway charge and last void/refund result; Rules toggle + refunded status setting. v1.0.1 2026-12-22: admin layout only (Quote-to-Order style) - summary stat cards, status chips, search/filter on queue/blocklist/audit, Rules grouped into expandable sections with label-left rows, settings search, expand/collapse, sticky save bar with unsaved-changes warning, confirm dialogs, readable dark/light mode, responsive tables. No scoring, threshold, schema or label-block changes. v1.0.0 2026-12-22: initial release - risk scoring observer on checkout, review queue, configurable rules, blocklist, recent-order scan, audit, alerts, auto-hold high risk, shipping-label block integration.',
    'github_repo' => 'https://github.com/jimmieJNS/zenx-fraud-guard',
    'pluginGroups' => [],
];
