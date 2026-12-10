=== Hidden Admin Detector ===
Contributors: siraji2017
Tags: security, admin, audit, users, malware scanner
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Detects hidden administrator accounts, rogue must-use plugins and backdoor settings — and alerts you the moment a new admin appears.

== Description ==

**Finds the administrator accounts your user list can't see.**

In December 2026, attackers poisoned the notification feeds of 8 popular WordPress plugins. The injected message ran JavaScript in wp-admin, created rogue administrator accounts, and planted a must-use plugin whose only job was to *hide* the second admin: it filtered the account out of user queries, decremented the displayed user count, and removed the account from security plugins' admin lists. If your only view of "who is an admin here?" is the normal Users screen, that attack is invisible.

Hidden Admin Detector reads the database **directly**, bypassing the filters malware uses to hide accounts, and compares the truth against what WordPress displays.

**What it checks:**

* **Hidden admins** — administrators present in the database but missing from the standard user list (critical).
* **User-count mismatches** — displayed counts vs raw database counts.
* **Direct capability grants** — accounts holding `manage_options` without the Administrator role, whose role label can look harmless (critical).
* **The attack's fingerprints** — mu-plugin files matching the December 2026 pattern (`class-wp-query-filter-*`, `wp-session-handler-*`, `class-wp-cache-*`, `wp-core-utils-*`), the fake "WP Object Cache Extension" plugin, and the 8 affected ExtendThemes plugins at vulnerable versions.
* **Registration backdoors** — open registration with the default role set to Administrator (critical).
* **Key option changes** — admin email, pending admin-email changes, siteurl/home values.
* **Hidden active plugins** — active in the database but missing from the plugin list or deleted from disk (critical).
* **Drop-ins and application passwords** — listed with dates; recent admin app passwords flagged, because they survive password changes.
* **Multisite super admins** — the full `site_admins` list beside the roster.

**Alerting:** when an administrator account is created, promoted, or added to a site, you get an email alert, a persistent dashboard warning, and an entry in the event log. Admin password resets and changes are logged too.

**Detection and alerting only.** The plugin never deletes users or files automatically. It makes **no external network calls** — every check runs locally on your own site.

Find everything under **Users → Admin Audit**, with a clear OK / warnings / CRITICAL status banner and a step-by-step playbook for what to do if something is found.

== Installation ==

1. Upload the `hidden-admin-detector` folder to `/wp-content/plugins/`, or install the zip via Plugins → Add New → Upload.
2. Activate the plugin.
3. Go to **Users → Admin Audit** and run your first scan.

== Frequently Asked Questions ==

= How is this different from the normal Users screen? =

The Users screen is built with `WP_User_Query`, which plugins can filter — that is exactly how the December 2026 mu-plugin hid its rogue admin. This plugin reads the users and usermeta tables directly with `$wpdb`, then compares the two lists. Anything in the database but not on screen is flagged.

= Will it slow down my site? =

No. Scans run on the audit page (results cached for 30 minutes) and a handful of hooks watch for account events. There are no background scans and no external requests.

= Does it remove the hidden admin for me? =

No — deliberately. Deleting accounts automatically is dangerous if a check ever misfires. The plugin shows you exactly what it found and gives you a playbook; you stay in control.

= I have a legitimate second admin / drop-in / app password. Will I get false alarms? =

You will see them listed — that is the point of an audit — but legitimate items are shown as items to review, not as proof of compromise. Critical status is reserved for things like accounts hidden from the user list, attack-pattern files, and backdoor settings.

= Does it work on multisite? =

Yes. Super admins are included in the roster, the `site_admins` option is listed, and network-activated plugins are included in the active-plugin check.

= Does it phone home or collect data? =

No. There are no external network calls, no tracking, and no data leaves your site. Alert emails go only to your own configured address.

== Changelog ==

= 1.0.0 — 10 December 2026 =
* Initial release: raw-database admin roster with hidden-admin detection, direct capability grant detection, December 2026 IOC scan (mu-plugin pattern, fake "WP Object Cache Extension" plugin, 8 vulnerable ExtendThemes plugins), registration/option risk audit, hidden active-plugin detection, drop-in and application-password audits, multisite super-admin listing, new-admin email alerts with event log, and the Users → Admin Audit page.

== Upgrade Notice ==

= 1.0.0 =
Initial release.
