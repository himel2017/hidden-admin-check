# Interview Notes — Hidden Admin Detector

## 30-second pitch
"When the December 2026 ExtendThemes story broke — attackers poisoned 8 plugins' notification feeds, the unescaped message ran JS in wp-admin, and they planted a hidden admin that a must-use plugin filtered out of every user list — I shipped a detector for it the same week. It reads the administrator roster straight from the database, bypassing the exact filter the malware abuses, compares it against what WordPress displays, and flags the difference. Then I broadened it beyond that one incident: direct capability grants, registration backdoors, hidden active plugins, drop-ins, application passwords — the whole rogue-account persistence family. Detection and alerts only, zero external calls."

## Why this project is defensible
- It answers a **real, dated incident** (The Hacker News / Wordfence, 9 Dec 2026) with the **specific IOCs from the disclosure**: the 4 mu-plugin basenames + 6-hex pattern, the fake "WP Object Cache Extension" plugin name, the 8 affected plugins and their exact vulnerable version ceilings.
- The core insight is architectural, not cosmetic: **any list built through WP_User_Query can be filtered by the very malware you're hunting** (`pre_user_query`). So the roster is built from raw `$wpdb` reads of users + the `{prefix}capabilities` usermeta, and the *diff* between raw and displayed is the product.
- It is published under his **personal** WordPress.org profile @siraji2017 (Contributors line, Author URI), so the credit lands on him, not the Turbo Addons brand.

## Design decisions worth explaining
- **Detection only, never auto-delete.** Deleting users/files automatically on a heuristic is how a security tool becomes the incident. v1 alerts and shows a playbook; a human acts. This is a deliberate, explainable trade-off.
- **No external network calls.** A security plugin that phones home is a trust problem; every check is local SQL/filesystem. Also a privacy selling point in the readme.
- **Severity model.** Critical is reserved for near-proof: hidden admins, IOC file matches, fake plugin, `manage_options` without the admin role, open-registration-to-admin, hidden/missing active plugins. Everything else (drop-ins, unverified mu-plugins, new app passwords) is "review" — crying wolf on legit items would train users to ignore the tool.
- **Direct capability grants check (item 7).** Roles in WordPress are just a key inside the same serialized capabilities array; malware and lazy admin tools both add `manage_options => true` directly. The check unserializes every caps row, separates real role keys (validated against `$wp_roles`) from individual grants, and flags `manage_options` holders whose roles don't include administrator.
- **App passwords as persistence.** They survive password resets, so "we changed all passwords" doesn't evict an attacker who minted one. Listing them with creation dates, flagging ≤30 days, closes that gap in the usual cleanup advice.
- **Event log via hooks, capped at 50.** `user_register` alone misses promotions, so it also hooks `set_user_role` and `add_user_to_blog`; password events use `password_reset` plus `profile_update` with a hash comparison (there's no dedicated "password changed" action for profile edits — comparing `user_pass` before/after is the reliable signal).
- **Scan caching.** Full scan runs on the audit page and is cached in a 30-minute transient so the site-wide critical notice doesn't re-scan on every admin page load.
- **Defensive coding.** `get_plugins()` is loaded via the admin include when needed, everything is guarded with `function_exists`/`is_array` checks, and the plugin degrades to partial results instead of fataling.

## Likely questions
1. *Why not just use WP_User_Query with a flag?* — Because the hiding happens inside that query pipeline (`pre_user_query` modifies the SQL). Any API the malware can hook is untrusted during an incident; raw `$wpdb` with a prepared statement for the meta key is the ground truth.
2. *How does the count check help?* — The mu-plugin also decremented the displayed user count, so `count_users()` vs `SELECT COUNT(ID)` disagreeing is an independent tripwire even if a future variant hides accounts differently.
3. *Won't direct-capability flags hit legitimate custom roles?* — Yes, sometimes; that's why the wording is factual ("holds manage_options without the Administrator role") and the admin decides. Some shops grant caps via membership plugins on purpose.
4. *What can't it do?* — It's not a file-integrity malware scanner: it won't find arbitrary obfuscated PHP in a theme. It detects account/persistence anomalies and known IOCs. Novel hiding techniques it doesn't model can slip past — stated plainly in the README.
5. *Why email alerts if the attacker controls the site?* — Alerts also fire for legitimate-but-unexpected events (a co-admin promoting someone), and the log + dashboard warning persist in the database. It's one layer, not the whole defence.
6. *Multisite handling?* — Super admins come from the `site_admins` site option; they're merged into the roster even when they hold no role on the current site, and network-active plugins join the active-plugin integrity check.

## Honest limits (say them before the interviewer finds them)
- **Not yet tested in a live WordPress install.** The code was written defensively against the documented APIs, but it has NOT been run on a real site yet — it needs a live test (ideally on a staging site with a planted hidden admin + a pattern-matching mu-plugin file) before any WordPress.org submission.
- Version ceilings for the 8 affected plugins come from the news disclosure; if Wordfence publishes corrected ranges, the table needs updating.
- The username "masquerade" flag is a heuristic pattern match — plenty of legitimate support accounts match it; it's a review prompt, not an accusation.
- Free/disposable email domains are deliberately NOT flagged (too much noise, too little signal).

## Next improvements to name
Scheduled (WP-Cron) daily roster diff with a "changed since yesterday" report, WP-CLI command for headless audits, file-integrity hashing of mu-plugins/drop-ins against first-seen baselines, and a one-click "force password reset + destroy sessions" action for a confirmed rogue account (human-triggered, still never automatic).

## How it was built
Directed by himel (incident selection, scope, the "think broader than this one attack" expansion, personal-profile publishing decision) with AI-assisted development — his normal senior workflow; he owns the decisions above.
