# Hidden Admin Detector

**Finds the administrator accounts your user list can't see.**

A free, GPL WordPress plugin that audits your site for hidden administrator
accounts, rogue must-use plugins and the other persistence tricks attackers
use to keep control of a hacked site — then alerts you the moment a new
administrator appears.

**Detection and alerting only.** It never deletes a user, never deletes a
file, and never changes a role. A human reviews the findings and decides.

**Zero external network calls.** Every check runs locally against your own
database and filesystem. Nothing is sent anywhere.

![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue)

## Why this exists — the December 2026 ExtendThemes incident

On 9 December 2026, The Hacker News and Wordfence disclosed that attackers
had poisoned the remote notification feeds of 8 WordPress plugins from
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
- **True roster from the raw database** — administrators are read straight
  from `$wpdb` (users + usermeta capabilities, plus multisite super admins),
  bypassing `WP_User_Query` and the `pre_user_query` filter that malware
  hooks to hide accounts.
- **Hidden admins** — anyone in the database roster but missing from the
  standard user list is a **critical** finding.
- **Count comparison** — displayed user counts vs raw database counts (the
  attack decremented the displayed count).
- **Direct capability grants** — users who hold `manage_options` through
  direct usermeta grants *without* the Administrator role. Their role label
  can say "Editor" while they silently have full admin power. **Critical.**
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
  an account being **added to a site as administrator**: an email alert to
  the site admin (recipient configurable), a persistent dashboard warning,
  and an entry in a capped event log (newest 50).
- **Password resets and password changes** on administrator accounts are
  logged as info events in the same log.
- A site-wide admin notice appears **only** when critical findings exist
  (or alerts are unreviewed) — no nagware.

### The audit page
**Users → Admin Audit** (administrators only) shows a status banner
(OK / warnings / CRITICAL) and organised sections: Roster integrity ·
Administrator roster · Must-use plugins & drop-ins · Plugins · Settings
risks · Application passwords · Event log — plus alert settings and a
"what to do if compromised" playbook.

## Requirements

- WordPress 5.8+
- PHP 7.4+

## Installation

1. Download or clone this repository into
   `wp-content/plugins/hidden-admin-detector/`.
2. Activate **Hidden Admin Detector** in WordPress → Plugins.
3. Open **Users → Admin Audit** and run your first scan.

## Honest limits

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
