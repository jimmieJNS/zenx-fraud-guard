# zenX Fraud Guard - Instructions

**Compatibility:** Zen Cart 2.0.0–2.2.3 (v1.1.1, 2026-12-23). Zen Cart 2.0.0-2.2.3 compatibility verified (manifest widened; no functional changes).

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
  blocklists the email + IP so the next attempt scores maximum. With the
  void/refund box checked (Rules > Confirm fraud: void / refund), the
  Authorize.Net / PayPal charge is automatically voided if unsettled or
  refunded if settled. The gateway status is checked first, so the
  **Retry void/refund** button on a confirmed flag can never credit twice.
  If the result is unclear, nothing is credited and the message tells you
  what to do in the gateway panel. Success moves the order to Refunded.
- If the gateway held the charge, approve or void it in the gateway panel
  as well. Never ship a held order because the customer is rushing you.

## Tuning
Rules tab: points per signal, medium/high thresholds, velocity and duplicate
windows, amounts, alert email/level, exempt payment module codes
(POS/in-store exempt by default). 0 points turns a rule off.

## Uninstall
Plugin Manager > Uninstall. Flag, blocklist and audit tables are kept;
delete them manually only if you are sure you no longer need the history.


## v1.1.7 (2026-12-30)

Admin list pagination: the Review Queue opens on **Open** flags
(highest risk first), with Cleared, Confirmed, **Archived (reviewed)**
and All as counted chips and tiles. Search, risk-level and
flagged-date filters; the Audit Log searches and pages the same way.
New **List rows per page** Rules setting (default 25; 10/25/50/100 in
the filter) replaces the old queue/audit row caps, so every flag and
audit row is reachable by paging. Blocklist, banner, snooze, scoring
and refund behaviour unchanged; nothing is deleted.

## v1.1.6 (2026-12-30)

Hardcoded values moved to Rules settings, defaults shown beside each field: disposable and free email domain lists, free-email minimum amount (blank reuses the first-order amount), held/release/refunded status names (used when the status ID setting is 0), gateway-held order-history phrase (blank skips the history match), Review Queue/Audit/Scan list limits, postcode compare length, alert email subject/body templates (`{order_id}`, `{level}`, `{score}`, `{customer_name}`, `{customer_email}`, `{total}`, `{reasons}`, `{held_status_name}`, `{release_status_name}`) and the two shipping label-block messages. Also fixed the Orders banner query (flags key is `flag_id`, was `id` - the banner fatalled instead of rendering). AVS/CVV response-code sets and the gateway void/refund protocol are unchanged.

## v1.1.5 (2026-12-30)

Banner settings on the **Rules** tab (Orders banner section): **Show open-flag banner** on/off (off = don't show the banner at all; the Review Queue still works) and your own **Remind-me-in day choices** (comma list, 1-365 days, up to 10; default 5,10,15,20,25). Defaults are shown beside each field.

## v1.1.4 (2026-12-30)

Snooze timer on the alert banner: **Remind me in 5 / 10 / 15 / 20 / 25 days** hides the shown alert(s) for your admin account until that date, then it returns. Other alerts still show. The **× Remind me next time** button still hides it for that page view only. Snoozing changes nothing underneath.

## v1.1.3 (2026-12-30)

When Fraud Guard flags are open, the admin Orders page shows an inline banner at the top: **Fraud Guard: N open flag(s) (#order) - review**, linking to the review queue. The **× Remind me next time** button hides it for that page view only so it never covers your work; it comes back next time you open Orders until the flags are dealt with. Dismissing it does not change any order or flag.

## v1.1.2 (2026-12-30)

- Direct-access guards: opening a plugin PHP file by its web address now shows "Illegal Access" instead of a server error.
