=== Hidden Admin Check ===
Contributors: siraji2017
Tags: security, admin, audit, users, malware scanner
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.2.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Detects hidden administrator accounts, rogue must-use plugins and backdoor settings — alerts you the moment a new admin appears, and runs hourly background scans that email you the instant a hidden admin is found.

== Description ==

**Finds the administrator accounts your user list can't see.**

In December 2026, attackers poisoned the notification feeds of 8 popular WordPress plugins (Wordfence published the research on 6 December 2026; The Hacker News reported it on 9 December 2026). The injected message ran JavaScript in wp-admin, created rogue administrator accounts, and planted a must-use plugin whose only job was to *hide* the second admin: it filtered the account out of user queries, decremented the displayed user count, and removed the account from security plugins' admin lists. If your only view of "who is an admin here?" is the normal Users screen, that attack is invisible.

Hidden Admin Check reads the database **directly** — over a separate connection it opens itself, so even a tampered database layer cannot filter it — and compares the truth against what WordPress displays.

**What it checks:**

* **Hidden admins** — administrators present in the database but missing from the standard user list (critical).
* **User-count mismatches** — displayed counts vs raw database counts.
* **Power holders** — accounts holding `manage_options`, `promote_users`, `edit_users`, `install_plugins`, `edit_plugins` or `unfiltered_html` without the Administrator role — directly granted or via a custom role — whose role label can look harmless (critical).
* **Database persistence** — triggers, scheduled events and stored routines that touch the users/usermeta tables and could re-create a rogue admin after cleanup (critical; if privileges don't allow the check, it says "could not check" instead of claiming clean).
* **Filter callback origins** — callbacks on the user/capability/mail hooks resolved to their source files; any living in mu-plugins, drop-ins, uploads or unknown locations are HIGH findings.
* **Stored payload scan** — option/transient values containing `<script`, `javascript:` or inline event handlers (option names only).
* **Salts & keys** — default/empty wp-config salts flagged, plus salts stored in the database because the constants are missing.
* **Admin sessions** — every live administrator session with IP, device and login/expiry times.
* **The attack's fingerprints** — mu-plugin files matching the December 2026 pattern (`class-wp-query-filter-*`, `wp-session-handler-*`, `class-wp-cache-*`, `wp-core-utils-*`), the fake "WP Object Cache Extension" plugin, and the 8 affected ExtendThemes plugins at vulnerable versions.
* **Registration backdoors** — open registration with the default role set to Administrator (critical).
* **Key option changes** — admin email, pending admin-email changes, siteurl/home values.
* **Hidden active plugins** — active in the database but missing from the plugin list or deleted from disk (critical).
* **Drop-ins and application passwords** — listed with dates; recent admin app passwords flagged, because they survive password changes.
* **Multisite super admins** — the full `site_admins` list beside the roster.

**Alerting — two layers, so silently planted admins are caught too:**

* **Instant event alerts:** when an administrator account is created, promoted, or added to a site, you get an email alert the moment it happens, plus a persistent dashboard warning and an entry in the event log. Admin password resets and changes are logged too.
* **Hourly background scans:** every hour the plugin re-runs its full check in the background (WP-Cron) — including the database roster diff — and emails you **the moment a hidden administrator or any other new critical finding appears**, even one planted silently (direct database insert, a recreating trigger, an account hidden after creation) that never triggers the account hooks. Each finding is fingerprinted, so you are emailed once per new problem — never spammed with repeats for the same finding — and if a problem disappears and comes back, you are alerted again.

Honest limit, stated plainly: WP-Cron runs when your site gets traffic (or when a real server cron calls it), so the background scan is hourly, not real-time — and an attacker already inside a site can interfere with WordPress mail. That is why the plugin also ships `standalone-check.php`, which verifies the roster without loading WordPress at all. No alert is never proof of a clean site.

**Detection and alerting only.** The plugin never deletes users or files automatically. It makes **no external network calls** — every check runs locally on your own site.

Find everything under **Users → Admin Audit**, with a clear OK / warnings / CRITICAL status banner and a step-by-step playbook for what to do if something is found.

== Installation ==

1. Upload the `hidden-admin-check` folder to `/wp-content/plugins/`, or install the zip via Plugins → Add New → Upload.
2. Activate the plugin.
3. Go to **Users → Admin Audit** and run your first scan.

== Frequently Asked Questions ==

= How is this different from the normal Users screen? =

The Users screen is built with `WP_User_Query`, which plugins can filter — that is exactly how the December 2026 mu-plugin hid its rogue admin. This plugin reads the users and usermeta tables directly — over a separate mysqli connection it opens itself from your wp-config.php credentials, so a malicious `db.php` drop-in that replaces `$wpdb` cannot filter the answer — then compares the two lists. Anything in the database but not on screen is flagged. The audit page states which connection source was used.

= Can I verify the result without trusting the plugin? =

Yes — and you should on a site you suspect is compromised. Any plugin runs inside the WordPress it audits, so attacker code can in principle blind it: no alert is never proof of a clean site. Run this SQL in phpMyAdmin (adjust the `wp_` prefix if needed): `SELECT u.ID, u.user_login, u.user_email FROM wp_users u INNER JOIN wp_usermeta m ON m.user_id = u.ID AND m.meta_key = 'wp_capabilities' WHERE m.meta_value LIKE '%administrator%';` — and `SHOW TRIGGERS;` for database-level persistence. The plugin also ships `standalone-check.php`, which prints the same roster without loading WordPress at all (command line: `php standalone-check.php`).

= Will it slow down my site? =

No. Scans run on the audit page (results cached for 30 minutes), a handful of hooks watch for account events, and one background scan runs per hour via WP-Cron — the same cost as loading the audit page once an hour. There are no external requests. Note that WP-Cron fires when the site receives traffic (or via a real server cron), so on a zero-traffic site the hourly scan runs when the next visit arrives; the audit page shows when the last background scan ran and when the next one is due.

= Does it remove the hidden admin for me? =

No — deliberately. Deleting accounts automatically is dangerous if a check ever misfires. The plugin shows you exactly what it found and gives you a playbook; you stay in control.

= I have a legitimate second admin / drop-in / app password. Will I get false alarms? =

You will see them listed — that is the point of an audit — but legitimate items are shown as items to review, not as proof of compromise. Critical status is reserved for things like accounts hidden from the user list, attack-pattern files, and backdoor settings.

= Does it work on multisite? =

Yes. Super admins are included in the roster, the `site_admins` option is listed, and network-activated plugins are included in the active-plugin check.

= Does it phone home or collect data? =

No. There are no external network calls, no tracking, and no data leaves your site. Alert emails go only to your own configured address.

== Changelog ==

= 1.2.1 — 10 December 2026 =
* Fix: the background scan now also emails the owner when a NEW administrator account appears between scans — for example one planted directly in the database, fully visible, with the standard Administrator role. Such an account fires no account-creation hook and is not hidden, so previously it only showed as a roster flag and never triggered an email. Each scan now diffs the administrator roster against the roster stored by the previous scan; the first scan after activation stores the current roster as a silent baseline, so existing administrators never trigger this alert.
* Fix: alert state is now recorded only AFTER the alert email has actually been sent. Previously the dedupe fingerprint was stored whether or not wp_mail() succeeded, so on a site with broken mail the findings were marked "alerted" without any email leaving, and were never retried. Now a failed send leaves the stored state untouched, is logged as a failed alert attempt, and the next scan retries the email.

= 1.2.0 — 10 December 2026 =
* Hourly background scans (WP-Cron): the full check — including the separate-connection roster diff — now re-runs every hour in the background, so a hidden administrator planted silently (direct database insert, recreating trigger, account hidden after creation) is caught without anyone opening the audit page.
* Instant email on NEW critical findings: each critical finding is fingerprinted; when a scan surfaces a finding that was not in the previously recorded set, one email goes to the alert recipient immediately, listing the new findings in plain language. No repeats for the same finding, no email when findings only disappear — and if a finding disappears and returns, it alerts again. Every alert email sent is written to the event log.
* The background scan refreshes the cached results, so the site-wide critical notice and the audit page reflect the latest background scan. The audit page now shows the last background scan time, the next scheduled run, and the roster source, with an honest note that WP-Cron is traffic-driven (not real-time).
* Deactivation now clears the scheduled scan; uninstall removes it and the new options. Sites updating from 1.1.x get the hourly schedule automatically.

= 1.1.0 — 10 December 2026 =
* Truly raw roster: the admin roster and counts now come from a separate mysqli connection opened from the wp-config.php DB constants, so a substituted $wpdb (malicious db.php drop-in) cannot filter them; $wpdb fallback retained and the audit page states which source was used. Flags a substituted $wpdb class and unrecognised db.php / object-cache.php drop-ins (known-good: Query Monitor, HyperDB, LudicrousDB).
* Database persistence scan: SHOW TRIGGERS plus information_schema events and routines referencing the users/usermeta tables; reports "could not check" when privileges are insufficient — never claims clean.
* Callback-origin inspection: callbacks on pre_user_query, pre_get_users, user_has_cap, map_meta_cap, pre_count_users, views_users, rest_user_query, all_plugins and pre_wp_mail resolved to source files; mu-plugin, drop-in, uploads or unknown locations are HIGH findings.
* Stored notice-payload scan: option/transient values matching script-payload patterns, option names only, size-capped, own options excluded.
* Salts & keys audit: default/empty salt constants flagged; database-stored salts (missing constants) flagged.
* Admin session inventory: live administrator sessions with IP, user agent, login and expiry times.
* Wider power holders: promote_users, edit_users, install_plugins, edit_plugins and unfiltered_html holders listed alongside manage_options, with grant source (direct or via role).
* New standalone-check.php: verifies the roster and triggers without loading WordPress (CLI; refuses web access without a configured secret key).
* Correction: Wordfence published the ExtendThemes findings on 6 December 2026 (researcher Theophile Bellintani); The Hacker News article followed on 9 December 2026.

= 1.0.0 — 10 December 2026 =
* Initial release: raw-database admin roster with hidden-admin detection, direct capability grant detection, December 2026 IOC scan (mu-plugin pattern, fake "WP Object Cache Extension" plugin, 8 vulnerable ExtendThemes plugins), registration/option risk audit, hidden active-plugin detection, drop-in and application-password audits, multisite super-admin listing, new-admin email alerts with event log, and the Users → Admin Audit page.

== Upgrade Notice ==

= 1.2.1 =
Background scans now also email you when a new administrator account appears between scans (e.g. planted directly in the database), and alert state is only recorded after the alert email actually sends — a failed send is logged and retried on the next scan instead of being silently marked as alerted.

= 1.2.0 =
Adds hourly background scans with instant, fingerprint-deduped email alerts for new critical findings (including silently planted hidden admins), background-scan status on the audit page, and cron cleanup on deactivation/uninstall.

= 1.1.0 =
Adds a separate-connection raw roster, database trigger/event/routine scan, filter callback-origin inspection, stored payload scan, salts audit, admin session inventory, wider power-holder coverage and a standalone verification script.

= 1.0.0 =
Initial release.
