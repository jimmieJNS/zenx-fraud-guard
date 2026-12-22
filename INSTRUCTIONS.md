# zenX Fraud Guard - Instructions

## Install
1. Upload the `ZenxFraudGuard` folder to `zc_plugins/` on your store.
2. Admin > Modules > Plugin Manager > zenX Fraud Guard > Install.
3. Make sure an order status named **Held for Review** exists
   (Locations/Taxes or Orders status setup in your admin; Authorize.Net
   stores usually already have it). If yours is named differently, set its
   ID on the Rules tab. Same for the release status (default Processing).
4. Tools > zenX Fraud Guard > Scan Orders: scan the last 30 days to see how
   your recent orders score before relying on auto-hold.

## Admin layout (v1.0.1)
Stat cards at the top jump to the matching queue view. Queue status chips
filter Open / Cleared / Confirmed / All; the search box finds an order by
number, name or email, and the risk-level dropdown filters the page.
Blocklist and Audit Log have instant search. On Rules, type in the search
box to jump to a setting, expand/collapse sections, and watch the sticky
bottom bar - it warns while changes are unsaved.

## Daily use
- New flags appear in the Review Queue; high flags can email you.
- The Orders page shows a red open-flag badge linking to the queue.
- **Clear - it's legit**: optionally releases Held -> Processing, which
  unblocks shipping labels.
- **Confirm fraud**: order stays Held for Review (labels blocked); optionally
  blocklists the email + IP so the next attempt scores maximum.
- If the gateway held the charge, approve or void it in the gateway panel
  as well. Never ship a held order because the customer is rushing you.

## Tuning
Rules tab: points per signal, medium/high thresholds, velocity and duplicate
windows, amounts, alert email/level, exempt payment module codes
(POS/in-store exempt by default). 0 points turns a rule off.

## Uninstall
Plugin Manager > Uninstall. Flag, blocklist and audit tables are kept;
delete them manually only if you are sure you no longer need the history.
