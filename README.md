# zenX Fraud Guard

Credit-card fraud detection for Zen Cart 2.0.0–2.2.3. Every new checkout order is
risk-scored; high-risk orders can auto-move to **Held for Review**, shipping
labels are blocked while held, and staff work a review queue in
**Tools > zenX Fraud Guard**.

## Signals scored
- Payment gateway held the charge for review (status / history / Authorize.Net)
- AVS mismatch or partial match, CVV mismatch (when the gateway stores them)
- Blocklist match (email, IP, phone, delivery ZIP)
- Billing vs delivery ZIP / state / name mismatch
- Brand-new account, first order over a threshold, high-value order, guest checkout
- Velocity (many orders from one email/IP in a window)
- Duplicate total recently (possible card testing)
- Same card last-4 used under a different email
- Disposable email domain; free email on a high-value order

Every rule's points and every threshold is configurable; 0 points disables a rule.

## Confirm fraud: automatic void / refund (v1.1.1)
Confirming fraud can automatically **void** the charge when it has not
settled yet, or **refund** it when it has - Authorize.Net (checkout and
POS charges) and PayPal Restful (capture refund, authorization void).
The gateway status is read first and a claim row + idempotency key stop
double credits, so **Retry void/refund** on a confirmed flag is safe.
Anything unclear (connection lost, amount mismatch, gateway-held charge
that will not void, other payment methods) credits nothing and shows
exact manual instructions. Success moves the order to **Refunded**;
failure leaves it **Held for Review** with labels blocked. Every attempt
is in the Audit Log and the order history.

## Admin (tabbed, v1.0.1 layout)
Summary stat cards (open / high / medium / cleared / confirmed / blocklisted)
sit above pill tabs. Lists have search/filter; Rules are grouped into
expandable sections with a settings search and a sticky save bar that warns
about unsaved changes. Readable in dark and light admin themes.

- **Review Queue** - open flags with reasons; Clear (release Held -> Processing),
  Confirm fraud (stay held + optional blocklist + auto void/refund), Hold, Re-score
- **Rules** - enable, auto-hold, alerts, points, thresholds, exempt payment codes
- **Blocklist** - email / IP / phone / ZIP
- **Scan Orders** - score recent orders (flag only, never moves old orders)
- **Audit Log** - every evaluation, review, rule change
- **Help**

## Shipping labels
With zenX Shipping Labels, label/freight creation is blocked on
**Held for Review** orders and orders with an open HIGH flag, until the flag
is cleared and the order released to Processing.

## Notes
- POS / in-store payment methods are exempt by default.
- Clearing a flag here does not release a gateway hold - approve/void in the
  gateway panel too.
- Fraud Guard is a warning system, not proof. Verify by phone when unsure.
- GPL v2. Data tables are kept on uninstall.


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
