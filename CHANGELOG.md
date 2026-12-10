# Changelog

All notable changes to Hidden Admin Detector.

## [1.0.0] — 2026-12-10

Initial public release. Detection, audit and alerting only — the plugin never
deletes users or files automatically, and it makes no external network calls.

### The roster check (answers the December 2026 ExtendThemes attack)
- True administrator roster read directly from `$wpdb` (users + usermeta
  capabilities), bypassing `pre_user_query` and the normal user list.
- Hidden-admin detection: any administrator in the database but missing from
  the standard `WP_User_Query` list is a critical finding.
- Displayed vs raw user-count comparison (the attack's mu-plugin decrements
  the displayed count).
- Roster audit table with registration date, email and factual flags:
  hidden, new (≤30 days), support/backup-style username pattern, super admin.

### Known indicators of compromise (IOCs)
- mu-plugins scan flagging the attack's file pattern
  (`class-wp-query-filter`, `wp-session-handler`, `class-wp-cache`,
  `wp-core-utils` + `-<6 hex>.php`) as critical; all other mu-plugins listed
  for review.
- Fake plugin detection: an installed plugin named "WP Object Cache
  Extension".
- Vulnerable-version warnings for the 8 affected ExtendThemes plugins
  (Kubio ≤2.9.5, Colibri Page Builder ≤1.0.392, Mesmerize Companion ≤1.6.179,
  One Page Express Companion ≤1.6.55, Materialis Companion ≤1.3.61,
  SiteLeads ≤1.3.0, iConvert Email Marketer ≤1.2.1, iConvert Promoter ≤1.3.0).

### Broader rogue-account / persistence coverage
- Direct capability grants: users holding `manage_options` without the
  Administrator role (critical).
- Registration backdoor settings: open registration with default role
  Administrator (critical); default role Administrator on its own (warning).
- Key option audit: admin email, pending admin-email change, siteurl/home
  values with risk notes.
- Active-plugin integrity: raw `active_plugins` option compared against the
  files on disk and `get_plugins()` — hidden or missing active plugins are
  critical.
- Drop-ins audit: wp-content drop-ins listed with modified times.
- Application passwords held by administrators, with creation dates;
  ones created in the last 30 days flagged.
- Multisite: super admins from the `site_admins` option listed beside the
  roster.

### Alerting
- Email alert + persistent dashboard warning + capped event log (50 events)
  when an administrator account is created, promoted, or added to a site.
- Password resets and password changes on administrator accounts logged as
  info events.
- Site-wide admin notice only when critical findings exist or alerts are
  unreviewed; "mark reviewed" action clears it.
- Users → Admin Audit page (manage_options only) organising everything into
  sections, with alert settings (Settings API) and a compromise playbook.

### Notes
- No external network calls, ever. All checks run locally.
- Uninstall removes all of the plugin's options.
