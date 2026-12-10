# Changelog

All notable changes to Hidden Admin Check.

## [1.2.4] — 2026-12-10

Added the conventional index.php and completed a full readme review pass ahead of human review. No functional changes.

## [1.2.3] — 2026-12-10

Raised minimums to WordPress 6.5 and PHP 8.0: PHP 7.4 has been end-of-life since November 2022, and a security plugin should not bless an unmaintained platform.

- Plugin header, readme.txt and README now state "Requires at least: 6.5" and "Requires PHP: 8.0" (was WordPress 5.8 / PHP 7.4). "Tested up to: 7.2" unchanged.
- Code re-verified against PHP 8.0–8.3 (lint + Plugin Check + live scan on PHP 8.3 / WordPress 7.2).

## [1.2.2] — 2026-12-10

WordPress.org automated-check fixes: separate connection now a dedicated wpdb instance; standalone verifier distributed via GitHub; translator comments and ordered placeholders; removed Domain Path header.

### Separate connection: dedicated wpdb instance (was: direct mysqli)
- The wp.org automated Plugin Check rejects `mysqli` / `mysqli_report`
  (`WordPress.DB.RestrictedFunctions` / `RestrictedClasses`), so the
  separate connection is now a second, dedicated `wpdb` instance built
  from the `DB_*` constants, with its database error output suppressed.
- Protection preserved: user-hiding works through `WP_User_Query` and
  the `pre_count_users` / count filters, which raw SQL on ANY wpdb
  instance never passes through; the dedicated instance additionally
  keeps the audit reads independent of the main connection's state.
  The roster, the raw user count and the trigger/event/routine scan
  all run through it, with the same `$wpdb` fallback and the same
  audit-page source label ("separate database connection" vs
  "$wpdb fallback"). The db-layer scan still flags a `$wpdb` object
  that is not the genuine `wpdb` class (a substituted `db.php`
  drop-in).
- The truly WordPress-free verification path is unchanged in spirit —
  it is the standalone script below.

### Standalone verifier now distributed via GitHub
- `standalone-check.php` is a WordPress-free CLI tool; the automated
  checks that assume a WordPress context (ABSPATH guard,
  WP_Filesystem, output escaping) do not apply to it, so it no longer
  ships in the WordPress.org zip. It remains in this GitHub
  repository, and the audit page links to it there — or shows its
  local path when a copy is present in the plugin folder (e.g. a
  GitHub install).

### i18n and header fixes
- Translator comments moved onto the line directly above the three
  `__()` calls the checker flagged (`MissingTranslatorsComment`);
  the salts message now uses ordered placeholders (`%1$s`, `%2$s`).
- Removed the `Domain Path: /languages` plugin header — the folder
  does not exist; translations are handled by WordPress.org.

Verified with the official Plugin Check plugin (v2.2.0) run against the
exact WordPress.org zip contents on WordPress 7.2: **zero errors, zero
warnings** (v1.2.1 reported 4 errors + 1 warning in the main file, plus
the standalone file's errors). A functional sanity run on a clean
install confirmed the scan completes with `roster_source: separate`,
matching raw/displayed counts, and no PHP errors.

## [1.2.1] — 2026-12-10

Two fixes, both found by live-testing v1.2.0 against a planted attack —
exactly what the live test exists for.

### Background scan now emails on a NEW administrator, not only critical findings
- v1.2.0's scheduled scan only emailed on new *critical* findings. A
  brand-new administrator planted between scans — direct SQL insert,
  fully visible, standard Administrator role, no `user_register` hook
  ever fired — is not hidden and breaks no critical rule, so it only
  ever showed as a roster flag on the audit page and never emailed the
  owner.
- Each fresh scan now diffs the current admin roster (from the
  raw/mysqli roster) against the roster stored by the previous fresh
  scan (`had_prev_admin_roster`, an ID+login set). Any account present
  now that was not in the stored roster becomes an alertable finding
  with the key `new_admin:{id}:{login}`, treated as critical for
  alerting: the email lists it as "New administrator account appeared:
  {login} (ID {id}, registered {date}) — if you did not create this
  account, treat your site as compromised", with the subject
  "CRITICAL — new administrator account appeared" when it is the
  headline finding. The keys flow through the same fingerprint/dedupe
  state machine as every other alert key.
- The very first scan after activation has no stored roster: it stores
  the current roster silently as the baseline and never fires this
  alert for pre-existing administrators.
- Accounts created through WordPress itself were already emailed about
  by the account hooks the moment they appeared; the hook handler now
  also adds them to the baseline, so the scan diff does not email about
  the same account a second time.

### Alert state is recorded only after the email actually sends
- v1.2.0 stored the dedupe fingerprint/key set *before and regardless
  of* the `wp_mail()` result. On a site with broken mail, findings were
  marked "alerted" without any email leaving — and were never retried.
- Now the fingerprint, key set and roster baseline are persisted only
  after `send_alert()` returns true (or when there is nothing new to
  send, or when the owner has email alerts disabled — a choice, not a
  failure). A failed send leaves the previously stored state untouched,
  is written to the event log as `critical_alert_failed`, and the next
  fresh scan sees the same findings as new and retries the alert.

## [1.2.0] — 2026-12-10

Same rules as v1: detection, audit and alerting only — never auto-deletes,
zero external calls, manage_options-only UI. What changes is *when* the
plugin looks: v1.0/v1.1 waited for account hooks or for a human to open
the audit page. A silently planted admin fires neither. v1.2 closes that
gap.

### Scheduled background scan
- On activation the plugin schedules a WP-Cron event
  (`had_scheduled_scan`) **every hour**. Each run forces a completely
  fresh full scan — roster diff over the separate mysqli connection plus
  every other critical check — bypassing the 30-minute display cache,
  then refreshes that cache so the site-wide critical notice and the
  audit page always show the latest background result.
- Deactivation clears the event; uninstall clears it too and removes the
  new options. Sites updating from ≤1.1.0 never re-run the activation
  hook, so `init()` self-heals the schedule if it is missing.

### Instant owner email on NEW critical findings
- Every critical finding gets a stable key (hidden admin ID + login,
  IOC mu-plugin file, database trigger/event/routine name, flagged
  callback, fake plugin file, active-plugin inconsistency, critical
  power holder, default/empty salts, open-registration-to-admin). The
  key set is hashed (SHA-256) into a stored **fingerprint**.
- When a fresh scan's fingerprint differs from the stored one **and**
  contains finding keys never recorded before, **one** email goes to
  the alert recipient immediately — subject
  "[Site] Hidden Admin Check: CRITICAL — hidden administrator detected"
  when a hidden admin is among the new findings — listing the new
  findings in plain language with a link to the audit page.
- The stored fingerprint/key set is updated on every fresh scan,
  including when findings only *disappeared*: no email for disappearances,
  no repeats for a finding that stays put, and a finding that disappears
  and returns is new again and re-alerts.
- Each alert email actually sent is written to the event log (recipient,
  new-findings count, total critical count). The mail body carries the
  honest limit: an attacker already inside can interfere with WordPress
  mail — `pre_wp_mail` is literally one of the hooks the callback-origin
  scan inspects — which is why `standalone-check.php` exists.

### Audit-page transparency
- The audit page now shows **Last background scan · Next scheduled ·
  Roster source**, plus a plain note that WP-Cron only runs when the
  site gets traffic (or a real server cron calls wp-cron.php): the
  hourly scan is not real-time monitoring, and on a zero-traffic site
  the owner should also run `standalone-check.php` from a server cron.

## [1.1.0] — 2026-12-10

Same rules as v1: detection, audit and alerting only — never auto-deletes,
zero external calls, manage_options-only UI.

- Renamed from Hidden Admin Detector to Hidden Admin Check before first WordPress.org submission.

### Truly raw roster (trust-boundary hardening)
- The administrator roster and user counts are now read over a **separate
  mysqli connection** opened by the plugin from the `DB_HOST` / `DB_USER` /
  `DB_PASSWORD` / `DB_NAME` constants, so a malicious `db.php` drop-in that
  replaces `$wpdb` with a filtering subclass cannot lie to it. Falls back to
  the direct `$wpdb` read when mysqli is unavailable or the connection
  fails, and the audit page **states which source was used**.
- Database-layer check: flags `get_class( $wpdb ) !== 'wpdb'`, and
  classifies `wp-content/db.php` / `object-cache.php` by header heuristics
  — known-good (Query Monitor, HyperDB, LudicrousDB) vs "review".

### New checks
- **Database persistence scan** — `SHOW TRIGGERS` +
  `information_schema.EVENTS` / `ROUTINES`: anything whose body references
  the users or usermeta tables is critical (a trigger can re-create a rogue
  admin after every cleanup). Guarded with try/catch and privilege-aware:
  when it cannot run it reports "could not check", never "clean".
- **Callback-origin inspection** — callbacks on `pre_user_query`,
  `pre_get_users`, `user_has_cap`, `map_meta_cap`, `pre_count_users`,
  `views_users`, `rest_user_query`, `all_plugins`, `pre_wp_mail` resolved
  to source files via reflection; callbacks in mu-plugins, drop-ins,
  uploads or unknown locations are HIGH findings.
- **Stored notice-payload scan** — option/transient values scanned for
  `<script`, `javascript:` and inline event-handler patterns (the attack
  stored its payload in cached remote content). Option names only,
  size-capped, the plugin's own options excluded.
- **Salts & keys audit** — default/empty salt constants flagged; salts
  stored in the database because the constants are missing flagged.
- **Admin session inventory** — `session_tokens` for every administrator:
  IP, user-agent summary, login and expiry times (the "session inspector"
  idea, folded in as a section rather than a separate product).
- **Wider power holders** — holders of `promote_users`, `edit_users`,
  `install_plugins`, `edit_plugins` and `unfiltered_html` listed alongside
  `manage_options`, each with its source (direct grant or via any role).

### Standalone verification
- New `standalone-check.php` in the plugin folder: parses wp-config.php
  constants **without loading WordPress**, connects via mysqli, prints the
  true admin roster + trigger check, exit code 1 on findings. CLI-first;
  over HTTP it dies unless a configured secret key matches.
- README.md and readme.txt gained a "Verify it yourself" section with the
  roster SQL and the trust-boundary explanation: a plugin inside a
  compromised WordPress can be disabled or filtered — **no alert ≠ clean**.

### Corrections
- Disclosure dates fixed everywhere: Wordfence published the ExtendThemes
  findings on **6 December 2026** (researcher Theophile Bellintani); The
  Hacker News article was **9 December 2026**. v1.0.0 wording blurred the
  two.

### Internal
- Scan cache is now stamped with the plugin version, so upgrades never
  serve a stale-format cached scan.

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
