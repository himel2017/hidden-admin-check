# Interview Notes — Hidden Admin Check

## Name
Originally "Hidden Admin Detector"; renamed to **Hidden Admin Check** before the first WordPress.org submission — the name was chosen by himel: shorter, and it matches what worried site owners actually search ("check for hidden admin").

## 30-second pitch
"When the December 2026 ExtendThemes story broke — attackers poisoned 8 plugins' notification feeds, the unescaped message ran JS in wp-admin, and they planted a hidden admin that a must-use plugin filtered out of every user list — I shipped a detector for it the same week. It reads the administrator roster straight from the database, bypassing the exact filter the malware abuses, compares it against what WordPress displays, and flags the difference. Then I broadened it beyond that one incident: direct capability grants, registration backdoors, hidden active plugins, drop-ins, application passwords — the whole rogue-account persistence family. Detection and alerts only, zero external calls."

## Why this project is defensible
- It answers a **real, dated incident** (Wordfence research published 6 Dec 2026, researcher Theophile Bellintani; The Hacker News reported it 9 Dec 2026) with the **specific IOCs from the disclosure**: the 4 mu-plugin basenames + 6-hex pattern, the fake "WP Object Cache Extension" plugin name, the 8 affected plugins and their exact vulnerable version ceilings.
- The core insight is architectural, not cosmetic: **any list built through WP_User_Query can be filtered by the very malware you're hunting** (`pre_user_query`). So the roster is built from raw `$wpdb` reads of users + the `{prefix}capabilities` usermeta, and the *diff* between raw and displayed is the product.
- It is published under his **personal** WordPress.org profile @siraji2017 (Contributors line, Author URI), so the credit lands on him, not the Turbo Addons brand.

## Design decisions worth explaining
- **Detection only, never auto-delete.** Deleting users/files automatically on a heuristic is how a security tool becomes the incident. v1 alerts and shows a playbook; a human acts. This is a deliberate, explainable trade-off.
- **No external network calls.** A security plugin that phones home is a trust problem; every check is local SQL/filesystem. Also a privacy selling point in the readme.
- **Severity model.** Critical is reserved for near-proof: hidden admins, IOC file matches, fake plugin, `manage_options` without the admin role, open-registration-to-admin, hidden/missing active plugins. Everything else (drop-ins, unverified mu-plugins, new app passwords) is "review" — crying wolf on legit items would train users to ignore the tool.
- **Direct capability grants check (item 7).** Roles in WordPress are just a key inside the same serialized capabilities array; malware and lazy admin tools both add `manage_options => true` directly. The check unserializes every caps row, separates real role keys (validated against `$wp_roles`) from individual grants, and flags `manage_options` holders whose roles don't include administrator. (v1.1 widened this into the full power-holder map — six caps, direct or via any role.)
- **App passwords as persistence.** They survive password resets, so "we changed all passwords" doesn't evict an attacker who minted one. Listing them with creation dates, flagging ≤30 days, closes that gap in the usual cleanup advice.
- **Event log via hooks, capped at 50.** `user_register` alone misses promotions, so it also hooks `set_user_role` and `add_user_to_blog`; password events use `password_reset` plus `profile_update` with a hash comparison (there's no dedicated "password changed" action for profile edits — comparing `user_pass` before/after is the reliable signal).
- **Scan caching.** Full scan runs on the audit page and is cached in a 30-minute transient so the site-wide critical notice doesn't re-scan on every admin page load.
- **Defensive coding.** `get_plugins()` is loaded via the admin include when needed, everything is guarded with `function_exists`/`is_array` checks, and the plugin degrades to partial results instead of fataling.

## v1.1.0 design decisions (the trust-model upgrade)
The v1.1 work came from merging a Claude Pro critique with a ChatGPT consult and web research. The theme: v1.0 trusted layers that a real attacker can own. v1.1 models the audit as **five layers of trust**, each checked against the layer below it:

1. **What WordPress displays** (WP_User_Query, count_users) — can be filtered.
2. **What $wpdb returns** — bypasses query filters, but $wpdb itself can be *replaced* by a db.php drop-in.
3. **A separate mysqli connection** opened from the wp-config.php constants — never touches $wpdb, so a substituted database layer cannot filter the roster or the counts. This is the roster's source of truth in v1.1; the audit page states which transport was used, and $wpdb-substitution itself is flagged (with known-good explanations — HyperDB/LudicrousDB/Query Monitor matched by file-header heuristics — so legitimate drop-ins don't cry wolf).
4. **The database server itself** — triggers, EVENT-scheduler events and stored routines from `SHOW TRIGGERS` / `information_schema`. A trigger on wp_users can re-create a rogue admin after every cleanup; that's a documented real-world cleanup failure and no file or user-list check finds it. The check is privilege-aware: if the DB user can't read these, the page says "could not check" — never "clean".
5. **Outside WordPress entirely** — `standalone-check.php` parses wp-config.php without loading WP, connects via mysqli, prints the roster + trigger check, exit 1 on findings. CLI-first and key-guarded over HTTP. Plus the README prints the roster SQL so anyone can verify in phpMyAdmin. The honest framing, stated in the docs: *a plugin inside a compromised WordPress can be disabled or filtered — no alert ≠ clean.*

- **Callback-origin inspection.** Instead of only comparing lists, v1.1 asks *who is doing the filtering*: every callback on the nine user/capability/mail hooks (`pre_user_query`, `pre_get_users`, `user_has_cap`, `map_meta_cap`, `pre_count_users`, `views_users`, `rest_user_query`, `all_plugins`, `pre_wp_mail`) is resolved to a source file with `ReflectionFunction`/`ReflectionMethod::getFileName()`. Mu-plugins, drop-ins, uploads or unresolvable locations = HIGH findings. This generalises the detector from "this attack's IOCs" to "any code positioned to hide users".
- **Stored-payload scan.** The ExtendThemes payload lived in cached remote content, so options/transients are scanned for `<script` / `javascript:` / inline-handler patterns — names only, size-capped, own options excluded.
- **Salts audit + session inventory + wider power map** round it out: default/DB-stored salts, live admin sessions (IP/UA/login/expiry from `session_tokens`), and holders of `promote_users`/`edit_users`/`install_plugins`/`edit_plugins`/`unfiltered_html` — not just `manage_options` — each with grant source (direct vs via role).

## Roadmap (merged verdict from the consults)
- **Post-Hack Reset Kit is the next, separate plugin** — the response half (rotate salts, force password resets, revoke app passwords, snapshot evidence). Detector stays read-only; response actions live in their own product so the detector's safety promise never blurs.
- **Session Inspector stays a section, not a product** — the session inventory shipped inside v1.1 as an audit-page section; it isn't deep enough to be a standalone plugin and bundling it here is where users actually look.

## Likely questions
1. *Why not just use WP_User_Query with a flag?* — Because the hiding happens inside that query pipeline (`pre_user_query` modifies the SQL). Any API the malware can hook is untrusted during an incident. v1.0 used raw `$wpdb`; v1.1 goes one layer deeper — a separate mysqli connection from the wp-config constants — because a `db.php` drop-in can replace `$wpdb` itself. And the standalone script + printed SQL exist because even that is still "inside" the site.
2. *How does the count check help?* — The mu-plugin also decremented the displayed user count, so `count_users()` vs `SELECT COUNT(ID)` disagreeing is an independent tripwire even if a future variant hides accounts differently.
3. *Won't direct-capability flags hit legitimate custom roles?* — Yes, sometimes; that's why the wording is factual ("holds manage_options without the Administrator role") and the admin decides. Some shops grant caps via membership plugins on purpose.
4. *What can't it do?* — It's not a file-integrity malware scanner: it won't find arbitrary obfuscated PHP in a theme. It detects account/persistence anomalies and known IOCs. Novel hiding techniques it doesn't model can slip past — stated plainly in the README.
5. *Why email alerts if the attacker controls the site?* — Alerts also fire for legitimate-but-unexpected events (a co-admin promoting someone), and the log + dashboard warning persist in the database. It's one layer, not the whole defence.
6. *Multisite handling?* — Super admins come from the `site_admins` site option; they're merged into the roster even when they hold no role on the current site, and network-active plugins join the active-plugin integrity check.

## Honest limits (say them before the interviewer finds them)
- **Trust boundary (v1.1's own headline limit).** The plugin still runs inside the WordPress it audits; the mysqli roster, trigger scan and standalone script narrow the gap but cannot close it. The docs say it plainly: no alert ≠ clean.
- **Not yet tested in a live WordPress install.** The code was written defensively against the documented APIs, but it has NOT been run on a real site yet — it needs a live test (ideally on a staging site with a planted hidden admin + a pattern-matching mu-plugin file) before any WordPress.org submission.
- Version ceilings for the 8 affected plugins come from the news disclosure; if Wordfence publishes corrected ranges, the table needs updating.
- The username "masquerade" flag is a heuristic pattern match — plenty of legitimate support accounts match it; it's a review prompt, not an accusation.
- Free/disposable email domains are deliberately NOT flagged (too much noise, too little signal).

## Next improvements to name
Scheduled (WP-Cron) daily roster diff with a "changed since yesterday" report, WP-CLI command wrapping the standalone check for headless audits, and file-integrity hashing of mu-plugins/drop-ins against first-seen baselines. Response actions (force password reset, destroy sessions, salt rotation) deliberately live in the planned **Post-Hack Reset Kit** plugin, not here — this one never stops being read-only.

## How it was built
Directed by himel (incident selection, scope, the "think broader than this one attack" expansion, personal-profile publishing decision) with AI-assisted development — his normal senior workflow; he owns the decisions above.
