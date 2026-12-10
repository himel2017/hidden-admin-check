# Hidden Admin Check

**Finds the administrator accounts your user list can't see.**

A free, GPL WordPress plugin that audits your site for hidden administrator
accounts, rogue must-use plugins and the other persistence tricks attackers
use to keep control of a hacked site — alerts you the moment a new
administrator appears, and re-checks every hour in the background so a
silently planted admin is emailed to you the moment it is found.

**Detection and alerting only.** It never deletes a user, never deletes a
file, and never changes a role. A human reviews the findings and decides.

**Zero external network calls.** Every check runs locally against your own
database and filesystem. Nothing is sent anywhere.

![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue)

## Why this exists — the December 2026 ExtendThemes incident

Wordfence published the research on 6 December 2026 (researcher Theophile
Bellintani); The Hacker News reported it on 9 December 2026. Attackers had
poisoned the remote notification feeds of 8 WordPress plugins from
ExtendThemes (Kubio, Colibri Page Builder, Mesmerize Companion, One Page
Express Companion, Materialis Companion, SiteLeads, iConvert Email Marketer,
iConvert Promoter). The feed message was rendered unescaped in wp-admin, so
attacker JavaScript ran in administrators' browsers and silently:

1. created a **visible** rogue administrator account,
2. installed a fake plugin named **"WP Object Cache Extension"**,
3. created a second, **hidden** administrator (username styled to look like
   a support/backup account), and
4. dropped a must-use plugin (`wp-content/mu-plugins/<name>-<6 hex>.php`,
   where `<name>` was one of `class-wp-query-filter`, `wp-session-handler`,
   `class-wp-cache`, `wp-core-utils`) whose only job was to **hide that
   account**: it filtered the account out of user queries, decremented the
   displayed user count, and removed the account from security plugins'
   admin lists.

If your only view of "who is an admin here?" is the normal Users screen,
that attack is invisible. This plugin exists to make it visible — and to
cover the wider family of rogue-account techniques, not just this one
incident.

## What it checks

### Roster integrity
- **Truly raw roster (v1.1)** — the roster is read over a **separate
  database connection**: a dedicated `wpdb` instance the plugin opens
  itself from the `DB_*` constants in wp-config.php (users + usermeta
  capabilities, plus multisite super admins). The hiding technique works
  by filtering `WP_User_Query` and the displayed user counts — raw SQL
  on any `wpdb` instance never passes through those filters — and the
  dedicated instance keeps the audit reads independent of the main
  connection's state. If the separate connection is unavailable it falls
  back to a direct `$wpdb` read — and the audit page **says which source
  was used**. The page also flags when `$wpdb` is not the real `wpdb`
  class, and whether `db.php` / `object-cache.php` drop-ins match
  known-good products (Query Monitor, HyperDB, LudicrousDB) by header
  heuristics or are unrecognised.
  *(History: v1.1–v1.2.1 implemented this connection with direct mysqli.
  WordPress.org's automated Plugin Check forbids mysqli, so v1.2.2
  switched to a dedicated wpdb instance — the protection is unchanged,
  because the hiding lives in the query/count filters, not in the
  connection. The truly WordPress-free verification path is the
  standalone script, distributed via GitHub — see "Verify it yourself".)*
- **Hidden admins** — anyone in the database roster but missing from the
  standard user list is a **critical** finding.
- **Count comparison** — displayed user counts vs raw database counts (the
  attack decremented the displayed count).
- **Power holders (v1.1, widened)** — not just `manage_options`: every
  holder of `promote_users`, `edit_users`, `install_plugins`,
  `edit_plugins` or `unfiltered_html` who is *not* an administrator is
  listed with the source of each capability (direct usermeta grant, or
  inherited via a role — including custom roles). Their role label can say
  "Editor" while they silently have full admin power. Site-takeover caps
  are **critical**.
- **Roster flags** — registration date and email for every admin, flagged
  factually: created in the last 30 days, username resembling a
  support/backup/helpdesk-style name, hidden, super admin.

### Known indicators of compromise
- **mu-plugin pattern match** — files in `wp-content/mu-plugins` matching
  the attack pattern (`class-wp-query-filter-*`, `wp-session-handler-*`,
  `class-wp-cache-*`, `wp-core-utils-*` + 6 hex chars) are **critical**;
  every other mu-plugin is listed for review.
- **Fake plugin** — an installed plugin named "WP Object Cache Extension".
- **Vulnerable plugins** — the 8 affected ExtendThemes plugins at or below
  their vulnerable versions (Kubio ≤2.9.5, Colibri ≤1.0.392, Mesmerize
  Companion ≤1.6.179, One Page Express Companion ≤1.6.55, Materialis
  Companion ≤1.3.61, SiteLeads ≤1.3.0, iConvert Email Marketer ≤1.2.1,
  iConvert Promoter ≤1.3.0), with update advice.

### Deeper persistence & tampering checks (v1.1)
- **Database persistence scan** — `SHOW TRIGGERS` plus
  `information_schema` EVENTS and ROUTINES: any trigger, scheduled event
  or stored routine whose body touches the users/usermeta tables is
  **critical** (a trigger can re-create a rogue admin after every
  cleanup). If the database user lacks the privileges to check, the page
  says **"could not check"** — it never claims clean.
- **Callback-origin inspection** — every callback registered on the hooks
  that can hide users, grant capabilities or intercept mail
  (`pre_user_query`, `pre_get_users`, `user_has_cap`, `map_meta_cap`,
  `pre_count_users`, `views_users`, `rest_user_query`, `all_plugins`,
  `pre_wp_mail`) is resolved to its source file via reflection. Callbacks
  living in mu-plugins, drop-ins, the uploads folder or unidentifiable
  locations are **HIGH findings** — something is actively filtering user
  lists, capabilities or mail.
- **Stored notice-payload scan** — option and transient values are scanned
  for `<script`, `javascript:` and inline event-handler patterns; the
  attack stored its poisoned notice in cached remote content exactly like
  this. Only option **names** are reported, the scan is size-capped, and
  the plugin's own options are excluded.
- **Salts & keys audit** — flags salts/keys still set to the default
  `put your unique phrase here` placeholder (or empty), and flags salts
  that live in the database because the wp-config.php constants are
  missing.
- **Admin session inventory** — every live session of every administrator
  (from `session_tokens`): IP address, device/browser summary, login and
  expiry times. A session you don't recognise is an intruder in progress.

### Persistence & settings risks
- **Registration backdoor** — `users_can_register` on with default role
  Administrator is **critical**; default role Administrator alone is flagged
  too.
- **Key options** — current admin email, any *pending* admin-email change,
  and siteurl/home values, reported with risk notes.
- **Hidden active plugins** — the raw `active_plugins` option is compared
  against the files on disk and `get_plugins()`: an active plugin that is
  missing from the standard list, or whose file no longer exists, is
  **critical**.
- **Drop-ins** — wp-content drop-ins (object-cache.php, advanced-cache.php,
  db.php, sunrise.php, …) listed with modified times for review.
- **Application passwords** — every app password held by an administrator,
  with creation dates; ones created in the last 30 days are flagged. App
  passwords survive password changes, which makes them a favourite
  persistence method.
- **Multisite** — the `site_admins` super-admin list is shown beside the
  roster for the same comparison.

### Alerting
- On **new administrator registration**, **promotion to administrator**, or
  an account being **added to a site as administrator**: an instant email
  alert to the site admin (recipient configurable), a persistent dashboard
  warning, and an entry in a capped event log (newest 50).
- **Hourly background scans (v1.2)** — account hooks only fire when an
  admin is created *through WordPress*. A hidden admin planted directly in
  the database, re-created by a trigger, or hidden after creation fires
  none of them. So every hour a WP-Cron run forces a fresh full scan —
  roster diff included — and emails the owner **the moment a new critical
  finding appears**. Findings are fingerprinted (a hash of the finding
  set): one email per new problem, never a repeat for the same finding,
  no email when findings merely disappear — and if a problem disappears
  and comes back, it alerts again. Every alert email sent is recorded in
  the event log. The audit page shows when the last background scan ran
  and when the next is due.
- The background scan also emails when a **new administrator account
  appears between scans** (v1.2.1) — even a fully visible one planted
  directly in the database with the standard Administrator role, which
  fires no account hook and is not hidden. Each scan diffs the roster
  against the previous scan's stored roster; the first scan after
  activation stores the current roster as a silent baseline, so
  administrators who were already there never trigger it.
- **Password resets and password changes** on administrator accounts are
  logged as info events in the same log.
- A site-wide admin notice appears **only** when critical findings exist
  (or alerts are unreviewed) — no nagware.

### The audit page
**Users → Admin Audit** (administrators only) shows a status banner
(OK / warnings / CRITICAL) and organised sections: Roster integrity ·
Administrator roster · Must-use plugins & drop-ins · Plugins · Settings
risks · Security keys & salts · Application passwords · Administrator
sessions · Database persistence · Filter callback origins · Stored
content scan · Event log — plus alert settings and a
"what to do if compromised" playbook.

## Verify it yourself (don't trust this plugin — check)

This plugin runs *inside* WordPress, and that is a trust boundary you
should understand: on a deeply compromised site, attacker code can load
before the plugin, disable it, or filter what it sees. The separate
separate-connection roster, the `$wpdb`-class check and the callback-origin scan make
that much harder — but **"the plugin shows no alert" is never proof of a
clean site.**

So don't take the plugin's word for it. Run this in phpMyAdmin, the
MySQL console, or any database tool — it needs no WordPress at all
(adjust the `wp_` prefix if yours differs):

```sql
SELECT u.ID, u.user_login, u.user_email, u.user_registered
FROM wp_users AS u
INNER JOIN wp_usermeta AS m
  ON m.user_id = u.ID AND m.meta_key = 'wp_capabilities'
WHERE m.meta_value LIKE '%administrator%';
```

Every row is an account with administrator power, whether or not it
appears on the Users screen. Then check for database-level persistence:

```sql
SHOW TRIGGERS;
```

Any trigger on `wp_users` or `wp_usermeta` that you did not create can
re-create a rogue account after you delete it.

For verification that loads no WordPress at all, download
**`standalone-check.php`** from this repository — it is distributed via
GitHub, *not* in the WordPress.org plugin zip: a script that parses
wp-config.php *without loading WordPress*, connects to the database
directly, and prints this same roster plus the trigger check (exit code
1 on findings). Run it from the command line —
`php standalone-check.php` — and delete it afterwards; over HTTP it
refuses to run unless a secret key you configure matches. (If you
install the plugin from GitHub, the file is already in the plugin
folder and the audit page shows its local path.)

## Requirements

- WordPress 6.5+
- PHP 8.0+ (8.3 or newer recommended — PHP 7.4 has received no security updates since November 2022, and this plugin will not pretend an unmaintained PHP is a safe place to run a security tool)
- The separate-connection roster opens a second database connection with
  the wp-config.php credentials; if that fails, the plugin falls back
  to `$wpdb` and says so on the audit page.

## Installation

1. Download or clone this repository into
   `wp-content/plugins/hidden-admin-check/`.
2. Activate **Hidden Admin Check** in WordPress → Plugins.
3. Open **Users → Admin Audit** and run your first scan.

## Honest limits

- **Trust boundary:** this plugin runs inside the WordPress it audits.
  Attacker code in an mu-plugin or drop-in loads earlier and can, in
  principle, disable or blind any plugin — including this one. v1.1
  narrows that gap (separate database connection, database-layer and
  callback-origin checks) and offers `standalone-check.php` (via
  GitHub) for out-of-band verification, but no in-WordPress tool can fully audit the
  platform it stands on. **No alert ≠ clean.** Verify with the SQL above.
- **The hourly scan is not real-time monitoring.** WP-Cron only runs when
  the site receives traffic (or when a real server cron calls
  wp-cron.php), and WordPress mail itself can be intercepted by code
  already inside the site — `pre_wp_mail` is one of the hooks this plugin
  inspects for exactly that reason. For a check that depends on neither
  WordPress nor its mail, run `standalone-check.php` (downloaded from
  the GitHub repository) from your server cron. **No email ≠ clean**, either.
- This is a **detection aid for account and persistence anomalies**, not a
  full security suite and not a malware scanner for arbitrary code. It
  detects *known hiding techniques and anomalies* — a novel technique it
  doesn't model can still slip past.
- A flag is a reason to look, not proof of compromise. New admins, direct
  capability grants and drop-ins all have legitimate uses; you know your
  site, the plugin just makes sure you *see* them.
- It does not clean infections. If it finds something, follow the playbook
  on the audit page and consider a dedicated security plugin or
  professional help.

## Author

**Md Rashedul Islam Siraji** — WordPress plugin developer.

- GitHub: [@himel2017](https://github.com/himel2017)
- WordPress.org: [profiles.wordpress.org/siraji2017](https://profiles.wordpress.org/siraji2017/)

By the developer behind Turbo Addons (free GPL WordPress plugins used by
33,000+ sites) — published under his personal profile.

## License

GPL-2.0-or-later — see [LICENSE](LICENSE). Use it, fork it, ship it.
