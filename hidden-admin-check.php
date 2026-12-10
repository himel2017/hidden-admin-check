<?php
/**
 * Plugin Name:       Hidden Admin Check
 * Plugin URI:        https://github.com/himel2017/hidden-admin-check
 * Description:       Detects hidden administrator accounts, rogue must-use plugins and other signs of the December 2026 ExtendThemes notification-feed compromise. Audit and alerting only — it never deletes users or files automatically.
 * Version:           1.2.2
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Md Rashedul Islam Siraji
 * Author URI:        https://profiles.wordpress.org/siraji2017/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       hidden-admin-check
 *
 * Hidden Admin Check is free software: you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as published
 * by the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * @package HiddenAdminDetector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'HAD_VERSION', '1.2.2' );
define( 'HAD_PLUGIN_FILE', __FILE__ );

/**
 * Main plugin class.
 *
 * Design rule for v1: DETECT AND ALERT ONLY. This plugin never deletes a
 * user, never deletes a file and never changes a role. A human reviews the
 * findings on the Users → Admin Audit page and decides what to do.
 */
final class Hidden_Admin_Detector {

	/**
	 * File names used by the December 2026 attack for its must-use plugin.
	 *
	 * Pattern: <name>-<6 lowercase hex chars>.php inside wp-content/mu-plugins.
	 *
	 * @var string[]
	 */
	private static $ioc_mu_basenames = array(
		'class-wp-query-filter',
		'wp-session-handler',
		'class-wp-cache',
		'wp-core-utils',
	);

	/**
	 * Plugins affected by the poisoned ExtendThemes notification feed,
	 * mapped as folder slug => [display name, last vulnerable version].
	 *
	 * Source: Wordfence research published 6 December 2026 (researcher
	 * Theophile Bellintani); reported by The Hacker News on 9 December 2026.
	 *
	 * @var array<string,array{0:string,1:string}>
	 */
	private static $affected_plugins = array(
		'kubio'                       => array( 'Kubio', '2.9.5' ),
		'colibri-page-builder'        => array( 'Colibri Page Builder', '1.0.392' ),
		'mesmerize-companion'         => array( 'Mesmerize Companion', '1.6.179' ),
		'one-page-express-companion'  => array( 'One Page Express Companion', '1.6.55' ),
		'materialis-companion'        => array( 'Materialis Companion', '1.3.61' ),
		'siteleads'                   => array( 'SiteLeads', '1.3.0' ),
		'iconvert-email-marketer'     => array( 'iConvert Email Marketer', '1.2.1' ),
		'iconvert-promoter'           => array( 'iConvert Promoter', '1.3.0' ),
	);

	/**
	 * Username fragments that masquerading rogue accounts commonly use.
	 * A match is a factual flag for review, not proof of compromise.
	 *
	 * @var string
	 */
	private static $suspicious_name_pattern = '/(support|backup|helpdesk|sysadmin|webmaster|wordpress|service[-_]?desk|^admin\d|admin[-_]|^w2s_)/i';

	/**
	 * Which transport produced the current roster: 'separate' (a
	 * dedicated wpdb instance opened by this plugin), 'wpdb' (fallback
	 * to the global connection), or 'unknown' before the first read.
	 *
	 * @var string
	 */
	private static $roster_source = 'unknown';

	/**
	 * Cached separate database connection.
	 * false = not attempted yet, null = unavailable, wpdb = connected.
	 *
	 * @var false|null|wpdb
	 */
	private static $raw_conn = false;

	/**
	 * Capabilities that make an account effectively able to own the site.
	 * Holders are listed even when the grant comes via a custom role.
	 *
	 * @var string[]
	 */
	private static $power_caps = array(
		'manage_options',
		'promote_users',
		'edit_users',
		'install_plugins',
		'edit_plugins',
		'unfiltered_html',
	);

	/**
	 * Wire up hooks.
	 */
	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ) );
		add_action( 'admin_notices', array( __CLASS__, 'maybe_show_critical_notice' ) );

		// New-admin alerting.
		add_action( 'user_register', array( __CLASS__, 'on_user_register' ), 20, 1 );
		add_action( 'set_user_role', array( __CLASS__, 'on_set_user_role' ), 20, 3 );
		add_action( 'add_user_to_blog', array( __CLASS__, 'on_add_user_to_blog' ), 20, 3 );

		// Password / credential events on administrator accounts (info log).
		add_action( 'password_reset', array( __CLASS__, 'on_password_reset' ), 20, 1 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 20, 2 );

		// "Mark reviewed" action on the audit page.
		add_action( 'admin_post_had_mark_reviewed', array( __CLASS__, 'handle_mark_reviewed' ) );

		// Scheduled background scan (v1.2): an hourly roster diff that
		// emails the owner the moment NEW critical findings appear —
		// including admins planted silently, who never fire the
		// user_register / set_user_role hooks above.
		add_filter( 'cron_schedules', array( __CLASS__, 'add_cron_schedules' ) );
		add_action( 'had_scheduled_scan', array( __CLASS__, 'run_scheduled_scan' ) );

		// Self-heal: sites updating from <=1.1.0 never re-run the
		// activation hook, so make sure the hourly event exists.
		if ( ! wp_next_scheduled( 'had_scheduled_scan' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'had_scheduled_scan' );
		}
	}

	/**
	 * Make sure an 'hourly' interval exists for the background scan.
	 * (Core ships one; this is a defensive no-op if it is filtered out.)
	 *
	 * @param array<string,array<string,mixed>> $schedules Registered schedules.
	 * @return array<string,array<string,mixed>>
	 */
	public static function add_cron_schedules( $schedules ) {
		if ( ! isset( $schedules['hourly'] ) ) {
			$schedules['hourly'] = array(
				'interval' => HOUR_IN_SECONDS,
				'display'  => __( 'Once Hourly', 'hidden-admin-check' ),
			);
		}
		return $schedules;
	}

	/**
	 * Schedule the hourly background scan if it is not scheduled yet.
	 */
	private static function schedule_scan() {
		if ( ! wp_next_scheduled( 'had_scheduled_scan' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'had_scheduled_scan' );
		}
	}

	/**
	 * Plugin activation: set default options only. No scans, no writes
	 * anywhere else.
	 */
	public static function activate() {
		if ( false === get_option( 'had_alerts_enabled', false ) ) {
			add_option( 'had_alerts_enabled', 1 );
		}
		if ( false === get_option( 'had_alert_email', false ) ) {
			add_option( 'had_alert_email', '' ); // Empty = site admin email.
		}
		if ( false === get_option( 'had_event_log', false ) ) {
			add_option( 'had_event_log', array() );
		}
		if ( false === get_option( 'had_critical_fingerprint', false ) ) {
			add_option( 'had_critical_fingerprint', '' ); // Hash of the last recorded critical-findings set.
		}
		if ( false === get_option( 'had_critical_keys', false ) ) {
			add_option( 'had_critical_keys', array() ); // Keys already recorded/alerted.
		}
		if ( false === get_option( 'had_last_scheduled_scan', false ) ) {
			add_option( 'had_last_scheduled_scan', 0 );
		}
		if ( false === get_option( 'had_prev_admin_roster', false ) ) {
			add_option( 'had_prev_admin_roster', '' ); // '' until the first fresh scan stores the baseline roster (v1.2.1).
		}
		self::schedule_scan();
	}

	/**
	 * Plugin deactivation: stop the hourly background scan.
	 */
	public static function deactivate() {
		$timestamp = wp_next_scheduled( 'had_scheduled_scan' );
		if ( $timestamp ) {
			wp_unschedule_event( $timestamp, 'had_scheduled_scan' );
		}
		wp_clear_scheduled_hook( 'had_scheduled_scan' );
	}

	/**
	 * Uninstall cleanup: remove every option this plugin owns.
	 */
	public static function uninstall() {
		wp_clear_scheduled_hook( 'had_scheduled_scan' );
		delete_option( 'had_alerts_enabled' );
		delete_option( 'had_alert_email' );
		delete_option( 'had_event_log' );
		delete_option( 'had_unreviewed_alert' );
		delete_option( 'had_critical_fingerprint' );
		delete_option( 'had_critical_keys' );
		delete_option( 'had_last_scheduled_scan' );
		delete_option( 'had_prev_admin_roster' );
		delete_transient( 'had_last_scan' );
		if ( is_multisite() ) {
			delete_site_option( 'had_event_log' );
		}
	}

	/* ---------------------------------------------------------------------
	 * Settings (Settings API)
	 * ------------------------------------------------------------------- */

	/**
	 * Register the two settings used by the plugin.
	 */
	public static function register_settings() {
		register_setting(
			'had_settings',
			'had_alerts_enabled',
			array(
				'type'              => 'integer',
				'sanitize_callback' => array( __CLASS__, 'sanitize_checkbox' ),
				'default'           => 1,
			)
		);
		register_setting(
			'had_settings',
			'had_alert_email',
			array(
				'type'              => 'string',
				'sanitize_callback' => 'sanitize_email',
				'default'           => '',
			)
		);
	}

	/**
	 * Sanitize a checkbox value to 0/1.
	 *
	 * @param mixed $value Raw value.
	 * @return int
	 */
	public static function sanitize_checkbox( $value ) {
		return empty( $value ) ? 0 : 1;
	}

	/**
	 * The email address alerts go to (setting, falling back to admin email).
	 *
	 * @return string
	 */
	private static function alert_recipient() {
		$email = (string) get_option( 'had_alert_email', '' );
		if ( '' === $email || ! is_email( $email ) ) {
			$email = (string) get_option( 'admin_email' );
		}
		return $email;
	}

	/* ---------------------------------------------------------------------
	 * Core detection: the true admin roster, straight from the database
	 * ------------------------------------------------------------------- */

	/**
	 * Open (once) a SEPARATE database connection using the wp-config.php
	 * database constants — a second, dedicated wpdb instance.
	 *
	 * Why separate: the December 2026 attack hides its rogue admin by
	 * filtering WP_User_Query and the displayed user counts — hooks that
	 * sit on top of the database layer. Raw SQL issued through ANY wpdb
	 * instance never passes through those filters, so roster reads made
	 * here cannot be lied to by them. Using a dedicated instance (rather
	 * than the global $wpdb) additionally keeps this plugin's audit reads
	 * independent of the main connection's state. Two related cases are
	 * handled elsewhere: scan_db_layer() flags a $wpdb object that is not
	 * the genuine wpdb class (a substituted db.php drop-in), and for
	 * verification that does not trust WordPress at all, the standalone
	 * script is distributed via the plugin's GitHub repository.
	 *
	 * (Up to v1.2.1 this connection used mysqli directly. WordPress.org's
	 * automated Plugin Check forbids mysqli, so v1.2.2 switched to a
	 * dedicated wpdb instance; the protection is unchanged because the
	 * hiding technique works through the query/count filters, not
	 * through the connection itself.)
	 *
	 * @return wpdb|null The connection, or null when unavailable.
	 */
	private static function raw_db() {
		if ( false !== self::$raw_conn ) {
			return self::$raw_conn; // wpdb or null.
		}
		self::$raw_conn = null;

		if ( ! class_exists( 'wpdb' ) || ! defined( 'DB_HOST' ) || ! defined( 'DB_USER' ) || ! defined( 'DB_PASSWORD' ) || ! defined( 'DB_NAME' ) ) {
			return null;
		}

		$conn = new wpdb( (string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST );
		// Audit reads must never print database errors into the page.
		$conn->suppress_errors( true );
		$conn->show_errors = false;
		if ( ! empty( $conn->ready ) && '' === (string) $conn->last_error ) {
			self::$raw_conn = $conn;
		}

		return self::$raw_conn;
	}

	/**
	 * The table prefix for the current site, without trusting $wpdb more
	 * than necessary.
	 *
	 * @return string
	 */
	private static function raw_prefix() {
		global $wpdb;
		if ( isset( $wpdb ) && is_object( $wpdb ) && method_exists( $wpdb, 'get_blog_prefix' ) ) {
			$prefix = $wpdb->get_blog_prefix();
			if ( is_string( $prefix ) && '' !== $prefix ) {
				return $prefix;
			}
		}
		if ( isset( $GLOBALS['table_prefix'] ) && is_string( $GLOBALS['table_prefix'] ) && '' !== $GLOBALS['table_prefix'] ) {
			return $GLOBALS['table_prefix'];
		}
		return 'wp_';
	}

	/**
	 * Build the administrator roster over the separate connection.
	 *
	 * @return array<int,array<string,mixed>>|null Roster, or null when the
	 *         separate connection or its queries are unavailable (caller
	 *         then falls back to $wpdb).
	 */
	private static function raw_admins_via_separate() {
		$conn = self::raw_db();
		if ( ! $conn ) {
			return null;
		}

		$prefix  = self::raw_prefix();
		$users_t = $prefix . 'users';
		$meta_t  = $prefix . 'usermeta';
		$cap_key = $prefix . 'capabilities';
		$admins  = array();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional: the whole point of this plugin is an unfiltered read.
		$rows = $conn->get_results(
			$conn->prepare(
				"SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value AS caps
				 FROM `{$users_t}` AS u
				 INNER JOIN `{$meta_t}` AS m
				 ON m.user_id = u.ID AND m.meta_key = %s", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table names derive from the site prefix, not user input.
				$cap_key
			),
			ARRAY_A
		);
		if ( ! is_array( $rows ) || '' !== (string) $conn->last_error ) {
			return null;
		}
		foreach ( $rows as $row ) {
			$caps = maybe_unserialize( $row['caps'] );
			if ( is_array( $caps ) && ! empty( $caps['administrator'] ) ) {
				$admins[ (int) $row['ID'] ] = array(
					'id'             => (int) $row['ID'],
					'login'          => (string) $row['user_login'],
					'email'          => (string) $row['user_email'],
					'registered'     => (string) $row['user_registered'],
					'is_super_admin' => false,
				);
			}
		}

		// Multisite super admins (same merge as the $wpdb path).
		if ( is_multisite() && function_exists( 'get_super_admins' ) ) {
			$super_logins = get_super_admins();
			if ( is_array( $super_logins ) && $super_logins ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional unfiltered read, see above.
				$all = $conn->get_results( "SELECT ID, user_login, user_email, user_registered FROM `{$users_t}`", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name derives from the site prefix, not user input.
				if ( is_array( $all ) ) {
					foreach ( $all as $row ) {
						if ( in_array( $row['user_login'], $super_logins, true ) ) {
							$id = (int) $row['ID'];
							if ( ! isset( $admins[ $id ] ) ) {
								$admins[ $id ] = array(
									'id'             => $id,
									'login'          => (string) $row['user_login'],
									'email'          => (string) $row['user_email'],
									'registered'     => (string) $row['user_registered'],
									'is_super_admin' => true,
								);
							} else {
								$admins[ $id ]['is_super_admin'] = true;
							}
						}
					}
				}
			}
		}

		return $admins;
	}

	/**
	 * Total user count over the separate connection (null if unavailable).
	 *
	 * @return int|null
	 */
	private static function raw_total_users() {
		$conn = self::raw_db();
		if ( ! $conn ) {
			return null;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed audit query; table name derives from the site prefix.
		$count = $conn->get_var( 'SELECT COUNT(ID) FROM `' . self::raw_prefix() . 'users`' );
		if ( null === $count || '' !== (string) $conn->last_error ) {
			return null;
		}
		return (int) $count;
	}

	/**
	 * Which transport produced the most recent roster read.
	 *
	 * @return string 'separate', 'wpdb' or 'unknown'.
	 */
	public static function get_roster_source() {
		return self::$roster_source;
	}

	/**
	 * Inspect the database layer itself: is $wpdb the real class, and are
	 * the db.php / object-cache.php drop-ins recognisable known products?
	 *
	 * A substituted $wpdb is not automatically malicious (HyperDB and
	 * LudicrousDB do it legitimately), so this reports facts plus a
	 * known-good match by file-header heuristics; anything else is
	 * "review".
	 *
	 * @return array<string,mixed>
	 */
	public static function scan_db_layer() {
		global $wpdb;

		$class = ( isset( $wpdb ) && is_object( $wpdb ) ) ? get_class( $wpdb ) : '';

		$info = array(
			'wpdb_class'       => $class,
			'substituted'      => '' !== $class && 'wpdb' !== $class,
			'db_php'           => self::classify_dropin_file( 'db.php' ),
			'object_cache_php' => self::classify_dropin_file( 'object-cache.php' ),
		);
		$info['explained'] = ( $info['db_php'] && ! empty( $info['db_php']['known_good'] ) )
			|| ( $info['object_cache_php'] && ! empty( $info['object_cache_php']['known_good'] ) );
		return $info;
	}

	/**
	 * Classify one wp-content drop-in file by its header: does it look
	 * like a known-good product (Query Monitor, HyperDB, LudicrousDB)?
	 *
	 * @param string $file Bare file name inside wp-content.
	 * @return array{file:string,known_good:bool,product:string,modified:int}|null Null when absent.
	 */
	private static function classify_dropin_file( $file ) {
		$dir = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '';
		if ( '' === $dir ) {
			return null;
		}
		$path = $dir . '/' . $file;
		if ( ! is_file( $path ) ) {
			return null;
		}
		$head    = (string) @file_get_contents( $path, false, null, 0, 8192 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Header heuristic read of a local file.
		$product = '';
		foreach ( array( 'Query Monitor', 'HyperDB', 'LudicrousDB' ) as $name ) {
			if ( false !== stripos( $head, $name ) ) {
				$product = $name;
				break;
			}
		}
		return array(
			'file'       => $file,
			'known_good' => '' !== $product,
			'product'    => $product,
			'modified'   => (int) @filemtime( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		);
	}

	/**
	 * Build the TRUE administrator roster by reading the database directly.
	 *
	 * First choice is the plugin's own separate connection (see
	 * raw_db()): a dedicated wpdb instance issuing raw SQL. Raw SQL on
	 * ANY wpdb instance never passes through WP_User_Query or the
	 * `pre_user_query` / `pre_count_users` filters — the December 2026
	 * mu-plugin hides the rogue account exactly there, so any list built
	 * through the normal API can lie — and the dedicated instance
	 * additionally keeps these audit reads independent of the main
	 * connection's state. When the separate connection is unavailable
	 * the fallback is a direct read over the global $wpdb (the same raw
	 * SQL, the same filter bypass). The audit page states which source
	 * was used, and scan_db_layer() separately flags a $wpdb object
	 * that is not the genuine wpdb class.
	 *
	 * @return array<int,array<string,mixed>> Rows keyed by user ID with
	 *         login, email, registered, is_super_admin.
	 */
	public static function get_raw_admins() {
		$via_raw = self::raw_admins_via_separate();
		if ( null !== $via_raw ) {
			self::$roster_source = 'separate';
			return $via_raw;
		}
		self::$roster_source = 'wpdb';

		global $wpdb;

		$admins = array();

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return $admins;
		}

		$cap_key = $wpdb->get_blog_prefix() . 'capabilities';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional: the whole point of this plugin is an unfiltered read.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value AS caps
				 FROM {$wpdb->users} AS u
				 INNER JOIN {$wpdb->usermeta} AS m
				 ON m.user_id = u.ID AND m.meta_key = %s", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table names come from $wpdb, not user input.
				$cap_key
			)
		);

		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				$caps = maybe_unserialize( $row->caps );
				if ( is_array( $caps ) && ! empty( $caps['administrator'] ) ) {
					$admins[ (int) $row->ID ] = array(
						'id'             => (int) $row->ID,
						'login'          => (string) $row->user_login,
						'email'          => (string) $row->user_email,
						'registered'     => (string) $row->user_registered,
						'is_super_admin' => false,
					);
				}
			}
		}

		// Multisite super admins may not hold the administrator role on this
		// particular site, but they have full control — include them.
		if ( is_multisite() && function_exists( 'get_super_admins' ) ) {
			$super_logins = get_super_admins();
			if ( is_array( $super_logins ) && $super_logins ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$super_rows = $wpdb->get_results(
					"SELECT ID, user_login, user_email, user_registered FROM {$wpdb->users}" // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				);
				if ( is_array( $super_rows ) ) {
					foreach ( $super_rows as $row ) {
						if ( in_array( $row->user_login, $super_logins, true ) ) {
							$id = (int) $row->ID;
							if ( ! isset( $admins[ $id ] ) ) {
								$admins[ $id ] = array(
									'id'             => $id,
									'login'          => (string) $row->user_login,
									'email'          => (string) $row->user_email,
									'registered'     => (string) $row->user_registered,
									'is_super_admin' => true,
								);
							} else {
								$admins[ $id ]['is_super_admin'] = true;
							}
						}
					}
				}
			}
		}

		return $admins;
	}

	/**
	 * The administrator list as WordPress normally shows it (WP_User_Query).
	 *
	 * A malicious mu-plugin filtering user queries makes rogue accounts
	 * disappear from THIS list while they remain in the raw roster.
	 *
	 * @return array<int,bool> Set of user IDs.
	 */
	public static function get_ui_admin_ids() {
		$ids = array();
		if ( ! class_exists( 'WP_User_Query' ) ) {
			return $ids;
		}
		$query = new WP_User_Query(
			array(
				'role'   => 'administrator',
				'fields' => 'ID',
			)
		);
		$results = $query->get_results();
		if ( is_array( $results ) ) {
			foreach ( $results as $id ) {
				$ids[ (int) $id ] = true;
			}
		}
		return $ids;
	}

	/**
	 * Compare displayed user counts with raw database counts.
	 *
	 * The attack's mu-plugin also decrements the user count, so a mismatch
	 * between the two numbers is itself a finding.
	 *
	 * @return array{raw_total:int,displayed_total:int,raw_admins:int,displayed_admins:int}
	 */
	public static function get_count_comparison() {
		global $wpdb;

		$raw_total = 0;
		if ( isset( $wpdb ) && is_object( $wpdb ) ) {
			$raw_total = (int) $wpdb->get_var( "SELECT COUNT(ID) FROM {$wpdb->users}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Intentional: unfiltered raw count for comparison with the displayed count.
		}

		// Prefer the separate connection for the raw total as well.
		$raw_via_conn = self::raw_total_users();
		if ( null !== $raw_via_conn ) {
			$raw_total = $raw_via_conn;
		}

		$displayed_total = 0;
		if ( function_exists( 'count_users' ) ) {
			$counts = count_users();
			// The pre_count_users filter passes its return value through
			// verbatim, so in the wild this can be an object as well as
			// the documented array — normalize before reading.
			if ( is_object( $counts ) ) {
				$counts = get_object_vars( $counts );
			}
			if ( is_array( $counts ) && isset( $counts['total_users'] ) ) {
				$displayed_total = (int) $counts['total_users'];
			}
		}

		return array(
			'raw_total'        => $raw_total,
			'displayed_total'  => $displayed_total,
			'raw_admins'       => count( self::get_raw_admins() ),
			'displayed_admins' => count( self::get_ui_admin_ids() ),
		);
	}

	/**
	 * Factual flags for one admin account.
	 *
	 * @param array<string,mixed> $admin    Roster row.
	 * @param bool                $in_ui    Whether the account appears in the normal list.
	 * @return string[] Human-readable flags.
	 */
	private static function admin_flags( $admin, $in_ui ) {
		$flags = array();

		if ( ! $in_ui ) {
			$flags[] = __( 'HIDDEN — in the database but missing from the normal user list', 'hidden-admin-check' );
		}

		$registered_ts = strtotime( (string) $admin['registered'] );
		if ( false !== $registered_ts && $registered_ts >= ( time() - 30 * DAY_IN_SECONDS ) ) {
			$flags[] = __( 'New account (created in the last 30 days)', 'hidden-admin-check' );
		}

		if ( preg_match( self::$suspicious_name_pattern, (string) $admin['login'] ) ) {
			$flags[] = __( 'Username resembles a support/service account name', 'hidden-admin-check' );
		}

		if ( ! empty( $admin['is_super_admin'] ) ) {
			$flags[] = __( 'Super Admin (multisite)', 'hidden-admin-check' );
		}

		return $flags;
	}

	/* ---------------------------------------------------------------------
	 * Direct capability grants (admin powers without the admin role)
	 * ------------------------------------------------------------------- */

	/**
	 * Map every holder of site-owning capabilities who is NOT an
	 * administrator — the wider power map, not just `manage_options`.
	 *
	 * For each user, the effective power caps (manage_options,
	 * promote_users, edit_users, install_plugins, edit_plugins,
	 * unfiltered_html) are resolved with their source: a DIRECT grant in
	 * the serialized usermeta caps, or inherited via a role (including
	 * custom roles). A role screen can show such a user as e.g. "Editor"
	 * while the serialized capabilities silently make them a full admin —
	 * a classic persistence trick that role-based lists never reveal.
	 *
	 * Severity: holding any of manage_options / promote_users /
	 * edit_users / install_plugins / edit_plugins without the
	 * Administrator role is critical (each is effectively site takeover);
	 * unfiltered_html on its own is a warning.
	 *
	 * @return array<int,array<string,mixed>> Rows: id, login, email,
	 *         roles, caps (cap => source label), severity.
	 */
	public static function get_power_holders() {
		global $wpdb;

		$holders = array();
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return $holders;
		}

		$cap_key = $wpdb->get_blog_prefix() . 'capabilities';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Intentional unfiltered read; see get_raw_admins().
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT u.ID, u.user_login, u.user_email, m.meta_value AS caps
				 FROM {$wpdb->users} AS u
				 INNER JOIN {$wpdb->usermeta} AS m
				 ON m.user_id = u.ID AND m.meta_key = %s", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$cap_key
			)
		);

		if ( ! is_array( $rows ) ) {
			return $holders;
		}

		// Role definitions: name => capabilities, from $wp_roles.
		$role_caps   = array();
		$role_names  = array();
		if ( isset( $GLOBALS['wp_roles'] ) && is_object( $GLOBALS['wp_roles'] ) ) {
			if ( isset( $GLOBALS['wp_roles']->roles ) && is_array( $GLOBALS['wp_roles']->roles ) ) {
				foreach ( $GLOBALS['wp_roles']->roles as $role_name => $role_def ) {
					$role_names[]            = $role_name;
					$role_caps[ $role_name ] = ( isset( $role_def['capabilities'] ) && is_array( $role_def['capabilities'] ) ) ? $role_def['capabilities'] : array();
				}
			}
		}

		$takeover_caps = array( 'manage_options', 'promote_users', 'edit_users', 'install_plugins', 'edit_plugins' );

		foreach ( $rows as $row ) {
			$caps = maybe_unserialize( $row->caps );
			if ( ! is_array( $caps ) ) {
				continue;
			}

			// Separate actual role keys from individual capability grants:
			// role keys are the ones that exist as roles in $wp_roles.
			$roles = array();
			foreach ( array_keys( $caps ) as $key ) {
				if ( in_array( $key, $role_names, true ) && ! empty( $caps[ $key ] ) ) {
					$roles[] = $key;
				}
			}
			if ( in_array( 'administrator', $roles, true ) ) {
				continue; // Plain administrators are the roster's business.
			}

			$found = array();
			foreach ( self::$power_caps as $cap ) {
				if ( ! empty( $caps[ $cap ] ) && ! in_array( $cap, $role_names, true ) ) {
					$found[ $cap ] = 'direct grant';
					continue;
				}
				foreach ( $roles as $role ) {
					if ( ! empty( $role_caps[ $role ][ $cap ] ) ) {
						$found[ $cap ] = 'via role: ' . $role;
						break;
					}
				}
			}
			if ( ! $found ) {
				continue;
			}

			$severity = 'warning';
			foreach ( $takeover_caps as $cap ) {
				if ( isset( $found[ $cap ] ) ) {
					$severity = 'critical';
					break;
				}
			}

			$holders[] = array(
				'id'       => (int) $row->ID,
				'login'    => (string) $row->user_login,
				'email'    => (string) $row->user_email,
				'roles'    => $roles,
				'caps'     => $found,
				'severity' => $severity,
			);
		}

		return $holders;
	}

	/**
	 * Backwards-compatible view: only the direct `manage_options` grants
	 * from the power-holder map, in the v1.0 row shape.
	 *
	 * @return array<int,array<string,mixed>> Rows: id, login, email, roles.
	 */
	public static function get_direct_cap_grants() {
		$grants = array();
		foreach ( self::get_power_holders() as $holder ) {
			if ( isset( $holder['caps']['manage_options'] ) && 'direct grant' === $holder['caps']['manage_options'] ) {
				$grants[] = array(
					'id'    => $holder['id'],
					'login' => $holder['login'],
					'email' => $holder['email'],
					'roles' => $holder['roles'],
				);
			}
		}
		return $grants;
	}

	/* ---------------------------------------------------------------------
	 * Known-IOC scan: mu-plugins, drop-ins, fake plugin, affected plugins
	 * ------------------------------------------------------------------- */

	/**
	 * Scan the must-use plugins directory.
	 *
	 * @return array<int,array{file:string,path:string,ioc_match:bool,modified:int}>
	 */
	public static function scan_mu_plugins() {
		$found = array();
		$dir   = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';

		if ( ! is_string( $dir ) || '' === $dir || ! is_dir( $dir ) ) {
			return $found;
		}

		$entries = scandir( $dir );
		if ( false === $entries ) {
			return $found;
		}

		sort( $entries );
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			$path = $dir . '/' . $entry;
			if ( ! is_file( $path ) || '.php' !== substr( $entry, -4 ) ) {
				continue;
			}
			$ioc = false;
			foreach ( self::$ioc_mu_basenames as $base ) {
				if ( preg_match( '/^' . preg_quote( $base, '/' ) . '-[a-f0-9]{6}\.php$/', $entry ) ) {
					$ioc = true;
					break;
				}
			}
			$found[] = array(
				'file'      => $entry,
				'path'      => $path,
				'ioc_match' => $ioc,
				'modified'  => (int) @filemtime( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			);
		}

		return $found;
	}

	/**
	 * List wp-content drop-ins present on disk, with modified times.
	 *
	 * Drop-ins (object-cache.php, db.php, sunrise.php…) run outside the
	 * plugin system, so an unexpected one is a persistence red flag.
	 *
	 * @return array<int,array{file:string,modified:int,known:string}>
	 */
	public static function scan_dropins() {
		$known = array(
			'advanced-cache.php'    => 'Page-cache drop-in (caching plugins)',
			'object-cache.php'      => 'Persistent object cache backend (Redis/Memcached plugins)',
			'db.php'                => 'Custom database layer (e.g. HyperDB, LudicrousDB)',
			'sunrise.php'           => 'Multisite sunrise (domain mapping / network code)',
			'maintenance.php'       => 'Custom maintenance-mode page',
			'install.php'           => 'Custom installation routine',
			'blog-deleted.php'      => 'Multisite: deleted-site page',
			'blog-inactive.php'     => 'Multisite: inactive-site page',
			'blog-suspended.php'    => 'Multisite: suspended-site page',
			'ms-files.php'          => 'Multisite file serving (legacy)',
			'fatal-error-handler.php' => 'Custom fatal error handler',
			'php-error.php'         => 'Custom PHP error page template',
		);

		$found = array();
		$dir   = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '';
		if ( '' === $dir || ! is_dir( $dir ) ) {
			return $found;
		}

		foreach ( $known as $file => $purpose ) {
			$path = $dir . '/' . $file;
			if ( is_file( $path ) ) {
				$found[] = array(
					'file'     => $file,
					'modified' => (int) @filemtime( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					'known'    => $purpose,
				);
			}
		}

		return $found;
	}

	/**
	 * All installed plugins via get_plugins(), loaded defensively.
	 *
	 * @return array<string,array<string,mixed>> Plugin file => headers.
	 */
	private static function get_all_plugins_safe() {
		if ( ! function_exists( 'get_plugins' ) ) {
			$include = ABSPATH . 'wp-admin/includes/plugin.php';
			if ( is_file( $include ) ) {
				require_once $include;
			}
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			return array();
		}
		$plugins = get_plugins();
		return is_array( $plugins ) ? $plugins : array();
	}

	/**
	 * Look for the attack's fake plugin, "WP Object Cache Extension".
	 *
	 * @param array<string,array<string,mixed>> $plugins get_plugins() data.
	 * @return array<int,array{file:string,name:string,version:string}>
	 */
	public static function scan_fake_plugin( $plugins ) {
		$found = array();
		foreach ( $plugins as $file => $headers ) {
			$name = isset( $headers['Name'] ) ? trim( (string) $headers['Name'] ) : '';
			if ( 0 === strcasecmp( $name, 'WP Object Cache Extension' ) ) {
				$found[] = array(
					'file'    => (string) $file,
					'name'    => $name,
					'version' => isset( $headers['Version'] ) ? (string) $headers['Version'] : '',
				);
			}
		}
		return $found;
	}

	/**
	 * Look for the 8 ExtendThemes plugins at/below their vulnerable versions.
	 *
	 * @param array<string,array<string,mixed>> $plugins get_plugins() data.
	 * @return array<int,array{name:string,slug:string,installed:string,vulnerable:string,file:string}>
	 */
	public static function scan_affected_plugins( $plugins ) {
		$found = array();
		foreach ( $plugins as $file => $headers ) {
			$parts = explode( '/', (string) $file );
			$slug  = count( $parts ) > 1 ? $parts[0] : '';
			if ( '' === $slug || ! isset( self::$affected_plugins[ $slug ] ) ) {
				continue;
			}
			list( $display_name, $vuln_version ) = self::$affected_plugins[ $slug ];
			$installed = isset( $headers['Version'] ) ? (string) $headers['Version'] : '';
			if ( '' !== $installed && version_compare( $installed, $vuln_version, '<=' ) ) {
				$found[] = array(
					'name'       => $display_name,
					'slug'       => $slug,
					'installed'  => $installed,
					'vulnerable' => $vuln_version,
					'file'       => (string) $file,
				);
			}
		}
		return $found;
	}

	/**
	 * Compare the RAW active_plugins option against what exists on disk
	 * and what get_plugins() reports.
	 *
	 * A plugin that is active in the option but missing from the normal
	 * plugin list (or whose file vanished) is a hiding/breakage signal.
	 *
	 * @param array<string,array<string,mixed>> $plugins get_plugins() data.
	 * @return array<int,array{file:string,problem:string}>
	 */
	public static function scan_active_plugins( $plugins ) {
		$issues = array();

		$active = get_option( 'active_plugins', array() );
		if ( ! is_array( $active ) ) {
			$active = array();
		}
		if ( is_multisite() ) {
			$network = get_site_option( 'active_sitewide_plugins', array() );
			if ( is_array( $network ) ) {
				$active = array_merge( $active, array_keys( $network ) );
			}
		}

		$plugin_dir = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins';

		foreach ( array_unique( $active ) as $file ) {
			$file = (string) $file;
			if ( ! is_file( $plugin_dir . '/' . $file ) ) {
				$issues[] = array(
					'file'    => $file,
					'problem' => __( 'Active in the database, but the plugin file no longer exists on disk.', 'hidden-admin-check' ),
				);
			} elseif ( ! isset( $plugins[ $file ] ) ) {
				$issues[] = array(
					'file'    => $file,
					'problem' => __( 'Active in the database, but absent from the standard plugin list — something may be filtering it out of view.', 'hidden-admin-check' ),
				);
			}
		}

		return $issues;
	}

	/* ---------------------------------------------------------------------
	 * Settings / option risk audit
	 * ------------------------------------------------------------------- */

	/**
	 * Snapshot of the options an attacker most likes to change.
	 *
	 * @return array<string,mixed>
	 */
	public static function get_settings_risks() {
		return array(
			'users_can_register' => (bool) get_option( 'users_can_register', false ),
			'default_role'       => (string) get_option( 'default_role', 'subscriber' ),
			'admin_email'        => (string) get_option( 'admin_email', '' ),
			'new_admin_email'    => (string) get_option( 'new_admin_email', '' ),
			'siteurl'            => (string) get_option( 'siteurl', '' ),
			'home'               => (string) get_option( 'home', '' ),
		);
	}

	/* ---------------------------------------------------------------------
	 * Application passwords (a known persistence method)
	 * ------------------------------------------------------------------- */

	/**
	 * List application passwords held by administrator accounts.
	 *
	 * @param array<int,array<string,mixed>> $raw_admins Roster from get_raw_admins().
	 * @return array<int,array{login:string,items:array<int,array{name:string,created:int,is_new:bool}>}>
	 */
	public static function get_admin_app_passwords( $raw_admins ) {
		$result = array();
		foreach ( $raw_admins as $admin ) {
			$passwords = get_user_meta( (int) $admin['id'], '_application_passwords', true );
			if ( ! is_array( $passwords ) || ! $passwords ) {
				continue;
			}
			$items = array();
			foreach ( $passwords as $pw ) {
				if ( ! is_array( $pw ) ) {
					continue;
				}
				$created  = isset( $pw['created'] ) ? (int) $pw['created'] : 0;
				$items[]  = array(
					'name'    => isset( $pw['name'] ) ? (string) $pw['name'] : '',
					'created' => $created,
					'is_new'  => $created > 0 && $created >= ( time() - 30 * DAY_IN_SECONDS ),
				);
			}
			if ( $items ) {
				$result[] = array(
					'login' => (string) $admin['login'],
					'items' => $items,
				);
			}
		}
		return $result;
	}

	/* ---------------------------------------------------------------------
	 * Database persistence: triggers, scheduled events, routines
	 * ------------------------------------------------------------------- */

	/**
	 * Scan database-level persistence: triggers, EVENT-scheduler events
	 * and stored routines whose definitions touch the users or usermeta
	 * tables.
	 *
	 * A trigger on the users table can silently RE-CREATE a rogue admin
	 * every time a cleanup deletes it — a documented real-world cleanup
	 * failure that no file scan will ever find. This check needs the
	 * separate connection or $wpdb plus enough privileges to read
	 * information_schema; when it cannot run it says so — "could not
	 * check" is reported, never dressed up as "clean".
	 *
	 * @return array{status:string,message:string,items:array<int,array{kind:string,name:string,detail:string}>}
	 */
	public static function scan_db_persistence() {
		$out = array(
			'status'  => 'unavailable',
			'message' => '',
			'items'   => array(),
		);

		$prefix  = self::raw_prefix();
		$targets = array( $prefix . 'users', $prefix . 'usermeta' );
		$checked = 0;

		// Normalise rows from either transport into plain arrays first.
		$trigger_rows = null;
		$event_rows   = null;
		$routine_rows = null;

		// Run the three fixed audit queries over the separate connection
		// when it is available, else over the global $wpdb. Either way
		// these are raw SQL reads — they never pass through the
		// user-list filters.
		$db = self::raw_db();
		if ( ! $db ) {
			global $wpdb;
			$db = ( isset( $wpdb ) && is_object( $wpdb ) ) ? $wpdb : null;
		}
		try {
			if ( $db ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Fixed audit queries, no input.
				$t = $db->get_results( 'SHOW TRIGGERS', ARRAY_A );
				if ( is_array( $t ) && '' === (string) $db->last_error ) {
					$trigger_rows = $t;
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Fixed audit queries, no input.
				$e = $db->get_results( 'SELECT EVENT_NAME, EVENT_DEFINITION FROM information_schema.EVENTS WHERE EVENT_SCHEMA = DATABASE()', ARRAY_A );
				if ( is_array( $e ) && '' === (string) $db->last_error ) {
					$event_rows = $e;
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Fixed audit queries, no input.
				$r = $db->get_results( 'SELECT ROUTINE_NAME, ROUTINE_TYPE, ROUTINE_DEFINITION FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE()', ARRAY_A );
				if ( is_array( $r ) && '' === (string) $db->last_error ) {
					$routine_rows = $r;
				}
			}
		} catch ( Throwable $e ) {
			$out['message'] = __( 'The database persistence check failed to run (connection or privilege problem). It has NOT passed — it simply did not run.', 'hidden-admin-check' );
			return $out;
		}

		$references_users = static function ( $body ) use ( $targets ) {
			if ( ! is_string( $body ) || '' === $body ) {
				return false;
			}
			foreach ( $targets as $table ) {
				if ( false !== stripos( $body, $table ) ) {
					return true;
				}
			}
			return false;
		};

		if ( is_array( $trigger_rows ) ) {
			$checked++;
			foreach ( $trigger_rows as $row ) {
				$table = isset( $row['Table'] ) ? (string) $row['Table'] : '';
				$body  = isset( $row['Statement'] ) ? (string) $row['Statement'] : '';
				if ( in_array( $table, $targets, true ) || $references_users( $body ) ) {
					$out['items'][] = array(
						'kind'   => 'trigger',
						'name'   => isset( $row['Trigger'] ) ? (string) $row['Trigger'] : '(unnamed)',
						'detail' => sprintf( 'on table %s', '' !== $table ? $table : '?' ),
					);
				}
			}
		}
		if ( is_array( $event_rows ) ) {
			$checked++;
			foreach ( $event_rows as $row ) {
				$body = isset( $row['EVENT_DEFINITION'] ) ? (string) $row['EVENT_DEFINITION'] : '';
				if ( $references_users( $body ) ) {
					$out['items'][] = array(
						'kind'   => 'scheduled event',
						'name'   => isset( $row['EVENT_NAME'] ) ? (string) $row['EVENT_NAME'] : '(unnamed)',
						'detail' => __( 'EVENT-scheduler event whose body references the users/usermeta tables', 'hidden-admin-check' ),
					);
				}
			}
		}
		if ( is_array( $routine_rows ) ) {
			$checked++;
			foreach ( $routine_rows as $row ) {
				$body = isset( $row['ROUTINE_DEFINITION'] ) ? (string) $row['ROUTINE_DEFINITION'] : '';
				if ( '' !== $body && $references_users( $body ) ) {
					$out['items'][] = array(
						'kind'   => 'stored routine',
						'name'   => isset( $row['ROUTINE_NAME'] ) ? (string) $row['ROUTINE_NAME'] : '(unnamed)',
						'detail' => isset( $row['ROUTINE_TYPE'] ) ? (string) $row['ROUTINE_TYPE'] : '',
					);
				}
			}
		}

		if ( $checked > 0 ) {
			$out['status'] = 'ok';
		} else {
			$out['message'] = __( 'Could not check database triggers, events or routines — the database user appears to lack the privileges, or no connection was available. This check is NOT clean; it did not run.', 'hidden-admin-check' );
		}

		return $out;
	}

	/* ---------------------------------------------------------------------
	 * Callback-origin inspection (who is filtering the truth?)
	 * ------------------------------------------------------------------- */

	/**
	 * Resolve a WordPress hook callback to the file that defines it.
	 *
	 * @param mixed $callback Callback in any WP-supported form.
	 * @return string|null File path, or null when unresolvable.
	 */
	private static function callback_file( $callback ) {
		try {
			if ( is_string( $callback ) ) {
				if ( false !== strpos( $callback, '::' ) ) {
					$parts = explode( '::', $callback, 2 );
					$ref   = new ReflectionMethod( $parts[0], $parts[1] );
				} elseif ( function_exists( $callback ) ) {
					$ref = new ReflectionFunction( $callback );
				} else {
					return null;
				}
			} elseif ( is_array( $callback ) && count( $callback ) >= 2 ) {
				$ref = new ReflectionMethod( $callback[0], $callback[1] );
			} elseif ( $callback instanceof Closure ) {
				$ref = new ReflectionFunction( $callback );
			} elseif ( is_object( $callback ) && method_exists( $callback, '__invoke' ) ) {
				$ref = new ReflectionMethod( $callback, '__invoke' );
			} else {
				return null;
			}
			$file = $ref->getFileName();
			return ( is_string( $file ) && '' !== $file ) ? $file : null;
		} catch ( Throwable $e ) {
			return null;
		}
	}

	/**
	 * Human-readable label for a hook callback.
	 *
	 * @param mixed $callback Callback.
	 * @return string
	 */
	private static function callback_label( $callback ) {
		if ( is_string( $callback ) ) {
			return $callback;
		}
		if ( is_array( $callback ) && count( $callback ) >= 2 ) {
			$target = is_object( $callback[0] ) ? get_class( $callback[0] ) : (string) $callback[0];
			return $target . '::' . (string) $callback[1];
		}
		if ( $callback instanceof Closure ) {
			return 'closure';
		}
		if ( is_object( $callback ) ) {
			return get_class( $callback );
		}
		return 'unknown';
	}

	/**
	 * Classify a callback's source file by zone. Zones that mean
	 * "something unusual is actively hooked into user/capability/mail
	 * handling" are flagged: mu-plugins, wp-content drop-ins, uploads,
	 * and unresolvable/unknown locations.
	 *
	 * @param string|null $file File path.
	 * @return array{zone:string,flag:bool}
	 */
	private static function classify_callback_file( $file ) {
		if ( null === $file ) {
			return array(
				'zone' => 'unknown (could not be resolved to a file)',
				'flag' => true,
			);
		}
		$norm = str_replace( '\\', '/', $file );
		$norm_dir = static function ( $path ) {
			return rtrim( str_replace( '\\', '/', (string) $path ), '/' ) . '/';
		};

		$mu_dir = defined( 'WPMU_PLUGIN_DIR' ) ? $norm_dir( WPMU_PLUGIN_DIR ) : '';
		if ( '' !== $mu_dir && 0 === strpos( $norm, $mu_dir ) ) {
			return array(
				'zone' => 'must-use plugin',
				'flag' => true,
			);
		}

		$content_dir = defined( 'WP_CONTENT_DIR' ) ? $norm_dir( WP_CONTENT_DIR ) : '';
		if ( '' !== $content_dir && 0 === strpos( $norm, $content_dir . 'uploads/' ) ) {
			return array(
				'zone' => 'uploads directory',
				'flag' => true,
			);
		}
		if ( '' !== $content_dir && dirname( $norm ) . '/' === $content_dir ) {
			return array(
				'zone' => 'wp-content drop-in',
				'flag' => true,
			);
		}
		if ( '' !== $content_dir && 0 === strpos( $norm, $content_dir ) ) {
			return array(
				'zone' => 'wp-content (plugin/theme)',
				'flag' => false,
			);
		}
		if ( defined( 'ABSPATH' ) && 0 === strpos( $norm, $norm_dir( ABSPATH ) ) ) {
			return array(
				'zone' => 'WordPress core',
				'flag' => false,
			);
		}
		return array(
			'zone' => 'unknown location (outside WordPress directories)',
			'flag' => true,
		);
	}

	/**
	 * Inspect the callbacks registered on the hooks that can hide users,
	 * inflate capabilities or intercept mail, and resolve each to its
	 * source file.
	 *
	 * The December 2026 attack worked by filtering exactly these seams.
	 * A callback on one of them that lives in an mu-plugin, a drop-in,
	 * the uploads folder or nowhere identifiable is a HIGH finding:
	 * something is actively filtering user lists, capabilities or mail.
	 *
	 * @return array{all:array<int,array<string,string>>,flagged:array<int,array<string,string>>}
	 */
	public static function scan_callback_origins() {
		$result = array(
			'all'     => array(),
			'flagged' => array(),
		);

		$hooks = array(
			'pre_user_query',
			'pre_get_users',
			'user_has_cap',
			'map_meta_cap',
			'pre_count_users',
			'views_users',
			'rest_user_query',
			'all_plugins',
			'pre_wp_mail',
		);

		if ( ! isset( $GLOBALS['wp_filter'] ) || ! is_array( $GLOBALS['wp_filter'] ) ) {
			return $result;
		}

		foreach ( $hooks as $hook ) {
			if ( ! isset( $GLOBALS['wp_filter'][ $hook ] ) || ! is_object( $GLOBALS['wp_filter'][ $hook ] ) || ! isset( $GLOBALS['wp_filter'][ $hook ]->callbacks ) || ! is_array( $GLOBALS['wp_filter'][ $hook ]->callbacks ) ) {
				continue;
			}
			foreach ( $GLOBALS['wp_filter'][ $hook ]->callbacks as $priority => $callbacks ) {
				if ( ! is_array( $callbacks ) ) {
					continue;
				}
				foreach ( $callbacks as $entry ) {
					if ( ! is_array( $entry ) || ! array_key_exists( 'function', $entry ) ) {
						continue;
					}
					$file  = self::callback_file( $entry['function'] );
					$class = self::classify_callback_file( $file );
					$item  = array(
						'hook'     => $hook,
						'callback' => self::callback_label( $entry['function'] ),
						'priority' => (string) $priority,
						'file'     => null === $file ? '' : $file,
						'zone'     => $class['zone'],
					);
					$result['all'][] = $item;
					if ( $class['flag'] ) {
						$result['flagged'][] = $item;
					}
				}
			}
		}

		return $result;
	}

	/* ---------------------------------------------------------------------
	 * Stored notice-payload scan (options & transients)
	 * ------------------------------------------------------------------- */

	/**
	 * Scan stored option/transient values for script-payload patterns.
	 *
	 * The ExtendThemes attack stored its poisoned notification in cached
	 * remote content — options and transients are where such payloads
	 * sit. This reports option NAMES only (never values), caps how much
	 * is scanned, and excludes this plugin's own options.
	 *
	 * @return array{status:string,names:string[]}
	 */
	public static function scan_stored_payloads() {
		global $wpdb;

		$out = array(
			'status' => 'unavailable',
			'names'  => array(),
		);
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return $out;
		}

		try {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- Fixed audit query; scan capped by length and LIMIT.
			$names = $wpdb->get_col(
				"SELECT option_name FROM {$wpdb->options}
				 WHERE CHAR_LENGTH( option_value ) <= 262144
				 AND ( option_value LIKE '%<script%'
				 OR option_value LIKE '%javascript:%'
				 OR option_value REGEXP ' on[a-zA-Z]+=' )
				 LIMIT 100"
			);
			if ( is_array( $names ) ) {
				$out['status'] = 'ok';
				foreach ( $names as $name ) {
					$name = (string) $name;
					if ( 0 === strpos( $name, 'had_' ) ) {
						continue; // This plugin's own options are out of scope.
					}
					$out['names'][] = $name;
				}
			}
		} catch ( Throwable $e ) {
			return $out;
		}

		return $out;
	}

	/* ---------------------------------------------------------------------
	 * Salts & keys audit
	 * ------------------------------------------------------------------- */

	/**
	 * Audit the wp-config.php security keys and salts.
	 *
	 * Default ('put your unique phrase here') or empty values mean anyone
	 * can forge login cookies. When the constants are missing entirely,
	 * WordPress falls back to salts stored in the DATABASE — which an
	 * attacker with database access can read, defeating the point.
	 *
	 * @return array{default_or_empty:string[],missing:string[],stored_in_db:bool}
	 */
	public static function scan_salts() {
		$names = array(
			'AUTH_KEY',
			'SECURE_AUTH_KEY',
			'LOGGED_IN_KEY',
			'NONCE_KEY',
			'AUTH_SALT',
			'SECURE_AUTH_SALT',
			'LOGGED_IN_SALT',
			'NONCE_SALT',
		);

		$default = array();
		$missing = array();
		foreach ( $names as $name ) {
			if ( ! defined( $name ) ) {
				$missing[] = $name;
				continue;
			}
			$value = (string) constant( $name );
			if ( '' === $value || 'put your unique phrase here' === $value ) {
				$default[] = $name;
			}
		}

		$stored_in_db = false;
		if ( $missing ) {
			$salt = get_option( 'salt', '' );
			if ( '' === $salt && is_multisite() && function_exists( 'get_site_option' ) ) {
				$salt = get_site_option( 'salt', '' );
			}
			$stored_in_db = is_string( $salt ) && '' !== $salt;
		}

		return array(
			'default_or_empty' => $default,
			'missing'          => $missing,
			'stored_in_db'     => $stored_in_db,
		);
	}

	/* ---------------------------------------------------------------------
	 * Admin session inventory
	 * ------------------------------------------------------------------- */

	/**
	 * Inventory the live sessions of every administrator.
	 *
	 * Reads the session_tokens usermeta: IP address, user-agent summary
	 * and login/expiry times per session. A session from an IP or device
	 * the admin does not recognise is an active intruder, not history.
	 *
	 * @param array<int,array<string,mixed>> $raw_admins Roster from get_raw_admins().
	 * @return array<int,array{login:string,sessions:array<int,array{ip:string,ua:string,login:int,expiration:int}>}>
	 */
	public static function get_admin_sessions( $raw_admins ) {
		$result = array();
		foreach ( $raw_admins as $admin ) {
			$tokens = get_user_meta( (int) $admin['id'], 'session_tokens', true );
			if ( ! is_array( $tokens ) || ! $tokens ) {
				continue;
			}
			$sessions = array();
			foreach ( $tokens as $token ) {
				if ( ! is_array( $token ) ) {
					continue;
				}
				$ua = isset( $token['ua'] ) ? (string) $token['ua'] : '';
				if ( strlen( $ua ) > 90 ) {
					$ua = substr( $ua, 0, 90 ) . '…';
				}
				$sessions[] = array(
					'ip'         => isset( $token['ip'] ) ? (string) $token['ip'] : '',
					'ua'         => $ua,
					'login'      => isset( $token['login'] ) ? (int) $token['login'] : 0,
					'expiration' => isset( $token['expiration'] ) ? (int) $token['expiration'] : 0,
				);
			}
			if ( $sessions ) {
				$result[] = array(
					'login'    => (string) $admin['login'],
					'sessions' => $sessions,
				);
			}
		}
		return $result;
	}

	/* ---------------------------------------------------------------------
	 * Full scan aggregation
	 * ------------------------------------------------------------------- */

	/**
	 * Run every check and aggregate findings with severities.
	 *
	 * Severity model:
	 *  - critical: hidden admin, IOC mu-plugin, fake plugin, site-takeover
	 *    capabilities held without the Administrator role, open
	 *    registration defaulting to admin, active plugin hidden/missing,
	 *    database triggers/events/routines touching the user tables,
	 *    filter callbacks on user/capability/mail hooks living in
	 *    mu-plugins, drop-ins, uploads or unknown locations, default or
	 *    empty salts.
	 *  - warning: vulnerable affected plugin, unverified mu-plugin or
	 *    drop-in to review, default role = administrator on its own,
	 *    user-count mismatch, new app passwords, stored option values
	 *    matching script-payload patterns, salts missing from wp-config
	 *    (database fallback), unexplained $wpdb substitution,
	 *    unfiltered_html held outside the Administrator role.
	 *
	 * @param bool $fresh Force a fresh scan instead of the cached one.
	 * @return array<string,mixed>
	 */
	public static function run_scan( $fresh = false ) {
		if ( ! $fresh ) {
			$cached = get_transient( 'had_last_scan' );
			if ( is_array( $cached ) && isset( $cached['version'] ) && HAD_VERSION === $cached['version'] ) {
				return $cached;
			}
		}

		$raw_admins  = self::get_raw_admins();
		$ui_admin_ids = self::get_ui_admin_ids();
		$counts      = self::get_count_comparison();
		$plugins     = self::get_all_plugins_safe();

		$hidden_admins = array();
		foreach ( $raw_admins as $id => $admin ) {
			if ( ! isset( $ui_admin_ids[ $id ] ) ) {
				$hidden_admins[ $id ] = $admin;
			}
		}

		$mu_plugins = self::scan_mu_plugins();
		$ioc_hits   = array_filter(
			$mu_plugins,
			static function ( $m ) {
				return ! empty( $m['ioc_match'] );
			}
		);

		$settings = self::get_settings_risks();

		$power_holders = self::get_power_holders();

		$scan = array(
			'version'            => HAD_VERSION,
			'time'               => time(),
			'roster_source'      => self::get_roster_source(),
			'db_layer'           => self::scan_db_layer(),
			'raw_admins'         => $raw_admins,
			'ui_admin_ids'       => $ui_admin_ids,
			'hidden_admins'      => $hidden_admins,
			'counts'             => $counts,
			'power_holders'      => $power_holders,
			'direct_cap_grants'  => self::get_direct_cap_grants(),
			'mu_plugins'         => $mu_plugins,
			'ioc_mu_hits'        => array_values( $ioc_hits ),
			'dropins'            => self::scan_dropins(),
			'fake_plugins'       => self::scan_fake_plugin( $plugins ),
			'affected_plugins'   => self::scan_affected_plugins( $plugins ),
			'active_issues'      => self::scan_active_plugins( $plugins ),
			'settings'           => $settings,
			'app_passwords'      => self::get_admin_app_passwords( $raw_admins ),
			'sessions'           => self::get_admin_sessions( $raw_admins ),
			'db_persistence'     => self::scan_db_persistence(),
			'callback_origins'   => self::scan_callback_origins(),
			'stored_payloads'    => self::scan_stored_payloads(),
			'salts'              => self::scan_salts(),
			'super_admin_logins' => is_multisite() && function_exists( 'get_super_admins' ) ? (array) get_super_admins() : array(),
		);

		$critical = 0;
		$critical += count( $scan['hidden_admins'] );
		$critical += count( $scan['ioc_mu_hits'] );
		$critical += count( $scan['fake_plugins'] );
		$critical += count( $scan['active_issues'] );
		foreach ( $power_holders as $holder ) {
			if ( 'critical' === $holder['severity'] ) {
				$critical += 1;
			}
		}
		$critical += count( $scan['db_persistence']['items'] );
		$critical += count( $scan['callback_origins']['flagged'] );
		if ( $scan['salts']['default_or_empty'] ) {
			$critical += 1;
		}
		if ( $settings['users_can_register'] && 'administrator' === $settings['default_role'] ) {
			$critical += 1;
		}
		$scan['critical_count'] = $critical;

		$warnings = 0;
		$warnings += count( $scan['affected_plugins'] );
		$warnings += count( $scan['mu_plugins'] ) - count( $scan['ioc_mu_hits'] );
		$warnings += count( $scan['dropins'] );
		foreach ( $power_holders as $holder ) {
			if ( 'warning' === $holder['severity'] ) {
				$warnings += 1;
			}
		}
		$warnings += count( $scan['stored_payloads']['names'] );
		if ( $scan['salts']['missing'] ) {
			$warnings += 1;
		}
		if ( $scan['db_layer']['substituted'] && ! $scan['db_layer']['explained'] ) {
			$warnings += 1;
		}
		if ( 'administrator' === $settings['default_role'] && ! $settings['users_can_register'] ) {
			$warnings += 1;
		}
		if ( $counts['raw_total'] !== $counts['displayed_total'] ) {
			$warnings += 1;
		}
		foreach ( $scan['app_passwords'] as $entry ) {
			foreach ( $entry['items'] as $item ) {
				if ( ! empty( $item['is_new'] ) ) {
					$warnings += 1;
				}
			}
		}
		$scan['warning_count'] = $warnings;

		$scan['status'] = $critical > 0 ? 'critical' : ( $warnings > 0 ? 'warnings' : 'ok' );

		// v1.2.1: diff the roster against the roster stored by the
		// previous fresh scan. An administrator who appears between
		// scans — planted by SQL, fully visible, standard Administrator
		// role — fires no user_register hook and is not "hidden", so
		// without this diff nothing would ever email the owner about
		// them. On the very first scan there is no stored roster: the
		// diff is empty and the roster becomes the silent baseline.
		$scan['new_admins'] = self::detect_new_admins( $raw_admins );

		set_transient( 'had_last_scan', $scan, 30 * MINUTE_IN_SECONDS );

		// v1.2: instant owner alert. This runs only on a FRESH scan
		// (never on a cache read): if the alertable-findings set contains
		// anything not previously recorded, email the owner right now.
		self::maybe_alert_new_criticals( $scan );

		return $scan;
	}

	/* ---------------------------------------------------------------------
	 * Scheduled background scan + instant critical-findings alerts (v1.2)
	 * ------------------------------------------------------------------- */

	/**
	 * WP-Cron handler: the hourly background scan.
	 *
	 * Forces a completely fresh scan — the point of the hourly run is to
	 * diff reality against what was true an hour ago, not to re-read the
	 * 30-minute display cache — and refreshes the cached scan, so the
	 * site-wide critical notice and the audit page always reflect the
	 * latest background result. Any NEW critical findings trigger an
	 * instant owner email via maybe_alert_new_criticals() inside
	 * run_scan().
	 */
	public static function run_scheduled_scan() {
		self::run_scan( true );
		update_option( 'had_last_scheduled_scan', time() );
	}

	/**
	 * The alertable findings of a scan as a stable key => plain-language
	 * line map: every critical finding, plus (v1.2.1) administrators who
	 * appeared since the previous fresh scan. Keys identify a finding
	 * across scans (user ID + login for admins, file name for files,
	 * object name for database objects), so the same finding always
	 * produces the same key.
	 *
	 * @param array<string,mixed> $scan A scan result from run_scan().
	 * @return array<string,string>
	 */
	private static function critical_finding_items( $scan ) {
		$items = array();

		foreach ( $scan['hidden_admins'] as $id => $admin ) {
			$items[ 'hidden_admin:' . (int) $id . ':' . $admin['login'] ] = sprintf(
				/* translators: 1: username, 2: user ID, 3: email address. */
				__( 'Hidden administrator: "%1$s" (ID %2$d, %3$s) exists in the database but is missing from the normal user list.', 'hidden-admin-check' ),
				$admin['login'],
				(int) $id,
				$admin['email']
			);
		}
		if ( ! empty( $scan['new_admins'] ) && is_array( $scan['new_admins'] ) ) {
			foreach ( $scan['new_admins'] as $id => $admin ) {
				$items[ 'new_admin:' . (int) $id . ':' . $admin['login'] ] = sprintf(
					/* translators: 1: username, 2: user ID, 3: registration date. */
					__( 'New administrator account appeared: %1$s (ID %2$d, registered %3$s) — if you did not create this account, treat your site as compromised. It was not in the administrator roster at the previous scan, and it appeared without any of the usual account-creation hooks firing.', 'hidden-admin-check' ),
					$admin['login'],
					(int) $id,
					$admin['registered']
				);
			}
		}
		foreach ( $scan['ioc_mu_hits'] as $hit ) {
			$items[ 'ioc_mu:' . $hit['file'] ] = sprintf(
				/* translators: %s: file name. */
				__( 'Must-use plugin file matching the December 2026 attack pattern: %s', 'hidden-admin-check' ),
				$hit['file']
			);
		}
		foreach ( $scan['db_persistence']['items'] as $item ) {
			$items[ 'db_persistence:' . $item['kind'] . ':' . $item['name'] ] = sprintf(
				/* translators: 1: object type, 2: object name, 3: detail. */
				__( 'Database %1$s "%2$s" touches the user tables (%3$s) — it can re-create a rogue admin after you delete one.', 'hidden-admin-check' ),
				$item['kind'],
				$item['name'],
				$item['detail']
			);
		}
		foreach ( $scan['callback_origins']['flagged'] as $item ) {
			$items[ 'callback:' . $item['hook'] . ':' . $item['callback'] . ':' . $item['file'] ] = sprintf(
				/* translators: 1: hook name, 2: source file, 3: zone. */
				__( 'A callback on the %1$s hook lives in %2$s (%3$s zone) — code there can hide users, grant capabilities or intercept mail.', 'hidden-admin-check' ),
				$item['hook'],
				'' !== $item['file'] ? $item['file'] : __( 'an unidentifiable location', 'hidden-admin-check' ),
				$item['zone']
			);
		}
		foreach ( $scan['fake_plugins'] as $fake ) {
			$items[ 'fake_plugin:' . $fake['file'] ] = sprintf(
				/* translators: %s: plugin file. */
				__( 'A plugin calling itself "WP Object Cache Extension" is installed (%s) — that name belongs to the December 2026 attack.', 'hidden-admin-check' ),
				$fake['file']
			);
		}
		foreach ( $scan['active_issues'] as $issue ) {
			$items[ 'active_issue:' . $issue['file'] ] = sprintf(
				/* translators: 1: plugin file, 2: problem description. */
				__( 'Active-plugin inconsistency: %1$s — %2$s', 'hidden-admin-check' ),
				$issue['file'],
				$issue['problem']
			);
		}
		foreach ( $scan['power_holders'] as $holder ) {
			if ( 'critical' !== $holder['severity'] ) {
				continue;
			}
			$cap_names = implode( ',', array_keys( $holder['caps'] ) );
			$items[ 'power_holder:' . (int) $holder['id'] . ':' . $cap_names ] = sprintf(
				/* translators: 1: username, 2: user ID, 3: capability list. */
				__( 'Account "%1$s" (ID %2$d) holds site-takeover capabilities (%3$s) without the Administrator role.', 'hidden-admin-check' ),
				$holder['login'],
				(int) $holder['id'],
				$cap_names
			);
		}
		if ( $scan['salts']['default_or_empty'] ) {
			$items['salts:default_or_empty'] = sprintf(
				/* translators: %s: comma-separated constant names. */
				__( 'wp-config.php security keys/salts are default or empty (%s) — login cookies can be forged.', 'hidden-admin-check' ),
				implode( ', ', $scan['salts']['default_or_empty'] )
			);
		}
		if ( $scan['settings']['users_can_register'] && 'administrator' === $scan['settings']['default_role'] ) {
			$items['setting:registration_open_admin_default'] = __( 'Registration is open AND new users become administrators by default — anyone on the internet can register and own this site.', 'hidden-admin-check' );
		}

		return $items;
	}

	/**
	 * Fingerprint (hash) of a set of critical-finding keys.
	 *
	 * @param string[] $keys Finding keys.
	 * @return string SHA-256 hex hash.
	 */
	private static function critical_fingerprint( $keys ) {
		$sorted = $keys;
		sort( $sorted );
		return hash( 'sha256', implode( "\n", $sorted ) );
	}

	/**
	 * The stored administrator-roster baseline as a sorted set of
	 * "ID:login" strings.
	 *
	 * @param array<int,array<string,mixed>> $raw_admins Roster rows from
	 *        get_raw_admins() (the raw, separate-connection roster).
	 * @return string[]
	 */
	private static function roster_baseline_keys( $raw_admins ) {
		$set = array();
		foreach ( (array) $raw_admins as $id => $admin ) {
			$login = isset( $admin['login'] ) ? (string) $admin['login'] : '';
			$set[] = (int) $id . ':' . $login;
		}
		sort( $set );
		return $set;
	}

	/**
	 * Administrators present in the current roster who were NOT in the
	 * roster stored by the previous fresh scan (v1.2.1).
	 *
	 * This is what catches an admin planted directly in the database
	 * between scans: fully visible, standard Administrator role, and no
	 * user_register / set_user_role hook ever fired, so the event alerts
	 * never saw them — and because they are not hidden, the hidden-admin
	 * diff never flagged them either.
	 *
	 * @param array<int,array<string,mixed>> $raw_admins Current roster.
	 * @return array<int,array<string,mixed>> New admins, keyed by user
	 *         ID. Empty on the very first scan after activation, when no
	 *         previous roster is stored — that roster becomes the silent
	 *         baseline instead (see record_alert_state()).
	 */
	private static function detect_new_admins( $raw_admins ) {
		$stored = get_option( 'had_prev_admin_roster', false );
		if ( ! is_array( $stored ) ) {
			return array(); // No baseline yet — never fire on the first scan.
		}
		$new = array();
		foreach ( (array) $raw_admins as $id => $admin ) {
			$login = isset( $admin['login'] ) ? (string) $admin['login'] : '';
			if ( ! in_array( (int) $id . ':' . $login, $stored, true ) ) {
				$new[ (int) $id ] = $admin;
			}
		}
		return $new;
	}

	/**
	 * Add one account to the stored roster baseline, if a baseline
	 * exists (v1.2.1).
	 *
	 * Used by the account-hook handler: an admin who appeared through
	 * user_register / set_user_role / add_user_to_blog was already
	 * emailed about the moment it happened, so the background scan's
	 * roster diff must not email about the same account a second time.
	 *
	 * @param int    $user_id User ID.
	 * @param string $login   Username.
	 */
	private static function baseline_add_admin( $user_id, $login ) {
		$stored = get_option( 'had_prev_admin_roster', false );
		if ( ! is_array( $stored ) ) {
			return; // No baseline yet — the first scan stores one silently.
		}
		$key = (int) $user_id . ':' . (string) $login;
		if ( ! in_array( $key, $stored, true ) ) {
			$stored[] = $key;
			sort( $stored );
			update_option( 'had_prev_admin_roster', $stored );
		}
	}

	/**
	 * Persist the "already handled" state for a fresh scan: the findings
	 * fingerprint + key set, and the current roster as the baseline the
	 * next scan diffs against.
	 *
	 * v1.2.1: this is called ONLY when there is nothing to email, when
	 * email alerts are disabled by the owner, or AFTER send_alert() has
	 * returned true. It is deliberately NOT called when a send fails —
	 * marking findings "alerted" when no email ever left the site (the
	 * v1.2.0 behaviour on broken-mail sites) would silence them forever.
	 *
	 * @param string              $fingerprint Fingerprint of $keys.
	 * @param string[]            $keys        Current alertable-finding keys.
	 * @param array<string,mixed> $scan        The fresh scan.
	 */
	private static function record_alert_state( $fingerprint, $keys, $scan ) {
		update_option( 'had_critical_fingerprint', $fingerprint );
		update_option( 'had_critical_keys', $keys );
		if ( isset( $scan['raw_admins'] ) && is_array( $scan['raw_admins'] ) ) {
			update_option( 'had_prev_admin_roster', self::roster_baseline_keys( $scan['raw_admins'] ) );
		}
	}

	/**
	 * Instant owner alert for NEW alertable findings.
	 *
	 * Compares the scan's findings fingerprint with the stored one. When
	 * it differs AND at least one finding key was never recorded before,
	 * ONE email goes to the alert recipient immediately and the send is
	 * written to the event log. The stored state is then updated — so a
	 * finding that goes away and comes back is NEW again and re-alerts,
	 * while a finding that simply stays put never emails twice.
	 *
	 * v1.2.1 changes:
	 *  - The alertable set now includes administrators who appeared
	 *    since the previous scan (see detect_new_admins()).
	 *  - The stored fingerprint/keys/roster are updated only AFTER a
	 *    successful send. When wp_mail() fails (broken mail transport),
	 *    the previously stored state is left untouched and the failure
	 *    is logged as 'critical_alert_failed', so the next fresh scan
	 *    sees the same findings as new and retries the alert.
	 *
	 * @param array<string,mixed> $scan A fresh scan result from run_scan().
	 */
	private static function maybe_alert_new_criticals( $scan ) {
		$items = self::critical_finding_items( $scan );
		$keys  = array_keys( $items );

		$fingerprint        = self::critical_fingerprint( $keys );
		$stored_fingerprint = (string) get_option( 'had_critical_fingerprint', '' );
		if ( $fingerprint === $stored_fingerprint ) {
			// Nothing changed since the last recorded scan. Still refresh
			// the roster baseline, so silent removals are tracked and the
			// first scan after activation stores its silent baseline.
			if ( isset( $scan['raw_admins'] ) && is_array( $scan['raw_admins'] ) ) {
				update_option( 'had_prev_admin_roster', self::roster_baseline_keys( $scan['raw_admins'] ) );
			}
			return;
		}

		$recorded_keys = get_option( 'had_critical_keys', array() );
		if ( ! is_array( $recorded_keys ) ) {
			$recorded_keys = array();
		}
		$new_keys = array_values( array_diff( $keys, $recorded_keys ) );

		if ( ! $new_keys ) {
			// Findings only disappeared — never email about that, but do
			// record the new state: a disappeared finding is forgotten,
			// so its return is new again and re-alerts.
			self::record_alert_state( $fingerprint, $keys, $scan );
			return;
		}

		if ( ! get_option( 'had_alerts_enabled', 1 ) ) {
			// The owner has email alerts off — that is a choice, not a
			// send failure. Record the state (the audit page and the
			// site-wide notice still show the findings) and send nothing.
			self::record_alert_state( $fingerprint, $keys, $scan );
			return;
		}

		$has_hidden_admin = false;
		$has_new_admin    = false;
		$lines            = array();
		foreach ( $new_keys as $key ) {
			if ( 0 === strpos( $key, 'hidden_admin:' ) ) {
				$has_hidden_admin = true;
			}
			if ( 0 === strpos( $key, 'new_admin:' ) ) {
				$has_new_admin = true;
			}
			$lines[] = '- ' . $items[ $key ];
		}

		if ( $has_hidden_admin ) {
			$subject_suffix = __( 'CRITICAL — hidden administrator detected', 'hidden-admin-check' );
		} elseif ( $has_new_admin ) {
			$subject_suffix = __( 'CRITICAL — new administrator account appeared', 'hidden-admin-check' );
		} else {
			$subject_suffix = __( 'CRITICAL — new critical security finding', 'hidden-admin-check' );
		}

		$message = __( 'Hidden Admin Check just detected NEW critical problems on your site — findings that were not there at the previous scan:', 'hidden-admin-check' ) . "\n\n" .
			implode( "\n", $lines ) . "\n\n" .
			__( 'Treat this as a possible compromise. Review the audit page now and follow the playbook there before deleting anything.', 'hidden-admin-check' ) . "\n\n" .
			__( 'Honest limit: this email is sent by WordPress itself, and an attacker who is already inside your site can interfere with WordPress mail. That is why a standalone verifier (standalone-check.php) is available from the plugin\'s GitHub repository — it verifies your site without loading WordPress at all. Never treat "no email arrived" as proof that a site is clean.', 'hidden-admin-check' );

		$sent = self::send_alert( $subject_suffix, $message );
		if ( $sent ) {
			self::log_event(
				'critical_alert',
				sprintf(
					/* translators: 1: recipient email, 2: new findings count, 3: total critical findings count. */
					__( 'Instant alert email sent to %1$s: %2$d new critical finding(s) detected (%3$d critical in total).', 'hidden-admin-check' ),
					self::alert_recipient(),
					count( $new_keys ),
					count( $keys )
				)
			);
			// Only now — the email really left — may the findings be
			// recorded as alerted.
			self::record_alert_state( $fingerprint, $keys, $scan );
		} else {
			self::log_event(
				'critical_alert_failed',
				sprintf(
					/* translators: 1: new findings count, 2: total findings count. */
					__( 'Instant alert email FAILED to send: %1$d new critical finding(s) detected (%2$d in total). The findings were NOT marked as alerted — the next scan will try to email again. Check that this site can send mail.', 'hidden-admin-check' ),
					count( $new_keys ),
					count( $keys )
				)
			);
			// Deliberately record NOTHING: the stored fingerprint, key
			// set and roster baseline stay as they were, so the next
			// fresh scan sees the same findings as new and retries.
		}
	}

	/* ---------------------------------------------------------------------
	 * Event log + new-admin alerts
	 * ------------------------------------------------------------------- */

	/**
	 * Append an event to the capped log and raise the "unreviewed" flag.
	 *
	 * @param string $type    Event type slug.
	 * @param string $message Human-readable, already-safe message.
	 */
	private static function log_event( $type, $message ) {
		$log = get_option( 'had_event_log', array() );
		if ( ! is_array( $log ) ) {
			$log = array();
		}
		array_unshift(
			$log,
			array(
				'time'    => time(),
				'type'    => $type,
				'message' => $message,
			)
		);
		$log = array_slice( $log, 0, 50 ); // Hard cap: newest 50 events.
		update_option( 'had_event_log', $log );
		update_option( 'had_unreviewed_alert', 1 );
	}

	/**
	 * Send the alert email (if enabled) for an administrator-level event.
	 *
	 * @param string $subject_suffix Short event label.
	 * @param string $message        Details.
	 * @return bool True when the mail was handed to wp_mail().
	 */
	private static function send_alert( $subject_suffix, $message ) {
		if ( ! get_option( 'had_alerts_enabled', 1 ) ) {
			return false;
		}
		$recipient = self::alert_recipient();
		if ( '' === $recipient || ! is_email( $recipient ) || ! function_exists( 'wp_mail' ) ) {
			return false;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: 1: site name, 2: event label. */
		$subject = sprintf( __( '[%1$s] Hidden Admin Check: %2$s', 'hidden-admin-check' ), $site, $subject_suffix );
		$body    = $message . "\n\n" .
			__( 'Review it here:', 'hidden-admin-check' ) . ' ' .
			admin_url( 'users.php?page=hidden-admin-check' ) . "\n\n" .
			__( 'This alert was sent by the Hidden Admin Check plugin. It never deletes users or files automatically — a human should review this event.', 'hidden-admin-check' );
		return (bool) wp_mail( $recipient, $subject, $body );
	}

	/**
	 * Shared handler: an account just gained administrator power somehow.
	 *
	 * @param int    $user_id User ID.
	 * @param string $how     How it happened (registration / promotion / added to site).
	 */
	private static function handle_new_admin( $user_id, $how ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		$actor = 'unknown';
		if ( function_exists( 'wp_get_current_user' ) ) {
			$current = wp_get_current_user();
			if ( $current && $current->ID ) {
				$actor = $current->user_login . ' (ID ' . $current->ID . ')';
			} else {
				$actor = 'no logged-in user (registration / code / cron)';
			}
		}
		$message = sprintf(
			/* translators: 1: username, 2: user ID, 3: how the account appeared, 4: actor. */
			__( 'Administrator account "%1$s" (ID %2$d) appeared via %3$s. Triggered by: %4$s.', 'hidden-admin-check' ),
			$user->user_login,
			(int) $user->ID,
			$how,
			$actor
		);
		self::log_event( 'new_admin', $message );
		self::send_alert( __( 'New administrator account', 'hidden-admin-check' ), $message );
		// This account was already alerted on, the moment it happened:
		// add it to the roster baseline so the background scan's diff
		// does not email about it a second time (v1.2.1).
		self::baseline_add_admin( (int) $user->ID, $user->user_login );
		delete_transient( 'had_last_scan' );
	}

	/**
	 * user_register: alert if the brand-new account is already an admin.
	 *
	 * @param int $user_id New user ID.
	 */
	public static function on_user_register( $user_id ) {
		$user = get_userdata( (int) $user_id );
		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::handle_new_admin( $user_id, 'new registration with the administrator role' );
		}
	}

	/**
	 * set_user_role: alert when an account is promoted to administrator.
	 *
	 * @param int      $user_id   User ID.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Previous roles.
	 */
	public static function on_set_user_role( $user_id, $role, $old_roles ) {
		if ( 'administrator' === $role && ! in_array( 'administrator', (array) $old_roles, true ) ) {
			self::handle_new_admin( $user_id, 'role promotion to administrator' );
		}
	}

	/**
	 * add_user_to_blog: alert when an existing account joins a site as admin.
	 *
	 * @param int    $user_id User ID.
	 * @param string $role    Role on the new site.
	 * @param int    $blog_id Blog ID.
	 */
	public static function on_add_user_to_blog( $user_id, $role, $blog_id ) {
		if ( 'administrator' === $role ) {
			self::handle_new_admin( $user_id, 'added to site ' . (int) $blog_id . ' as administrator' );
		}
	}

	/**
	 * password_reset: log resets on administrator accounts (info level).
	 *
	 * @param WP_User $user User object.
	 */
	public static function on_password_reset( $user ) {
		if ( $user instanceof WP_User && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::log_event(
				'password_reset',
				sprintf(
					/* translators: 1: username, 2: user ID. */
					__( 'Password was reset for administrator "%1$s" (ID %2$d).', 'hidden-admin-check' ),
					$user->user_login,
					(int) $user->ID
				)
			);
		}
	}

	/**
	 * profile_update: log actual password CHANGES on admin accounts by
	 * comparing the password hash before/after (info level).
	 *
	 * @param int     $user_id      User ID.
	 * @param WP_User $old_user_data User object before the update.
	 */
	public static function on_profile_update( $user_id, $old_user_data ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || ! in_array( 'administrator', (array) $user->roles, true ) ) {
			return;
		}
		if ( $old_user_data instanceof WP_User && isset( $old_user_data->user_pass ) && isset( $user->user_pass ) && $old_user_data->user_pass !== $user->user_pass ) {
			self::log_event(
				'password_change',
				sprintf(
					/* translators: 1: username, 2: user ID. */
					__( 'Password was changed for administrator "%1$s" (ID %2$d) via profile update.', 'hidden-admin-check' ),
					$user->user_login,
					(int) $user->ID
				)
			);
		}
	}

	/**
	 * admin_post handler: mark all current alerts as reviewed.
	 */
	public static function handle_mark_reviewed() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'hidden-admin-check' ) );
		}
		check_admin_referer( 'had_mark_reviewed' );
		update_option( 'had_unreviewed_alert', 0 );
		wp_safe_redirect( admin_url( 'users.php?page=hidden-admin-check&had-reviewed=1' ) );
		exit;
	}

	/* ---------------------------------------------------------------------
	 * Admin UI
	 * ------------------------------------------------------------------- */

	/**
	 * Add Users → Admin Audit.
	 */
	public static function register_menu() {
		add_submenu_page(
			'users.php',
			__( 'Admin Audit', 'hidden-admin-check' ),
			__( 'Admin Audit', 'hidden-admin-check' ),
			'manage_options',
			'hidden-admin-check',
			array( __CLASS__, 'render_audit_page' )
		);
	}

	/**
	 * Site-wide admin notice — shown ONLY when critical findings exist,
	 * or while new-admin alerts are unreviewed.
	 */
	public static function maybe_show_critical_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && 'users_page_hidden-admin-check' === $screen->id ) {
			return; // The audit page itself shows the full picture.
		}

		$unreviewed = (bool) get_option( 'had_unreviewed_alert', 0 );
		$scan       = self::run_scan();
		$critical   = isset( $scan['critical_count'] ) ? (int) $scan['critical_count'] : 0;

		if ( ! $critical && ! $unreviewed ) {
			return;
		}

		$url = admin_url( 'users.php?page=hidden-admin-check' );
		echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Hidden Admin Check:', 'hidden-admin-check' ) . '</strong> ';
		if ( $critical ) {
			echo esc_html(
				sprintf(
					/* translators: %d: number of critical findings. */
					_n( '%d critical finding needs your review (possible hidden administrator or backdoor).', '%d critical findings need your review (possible hidden administrators or backdoors).', $critical, 'hidden-admin-check' ),
					$critical
				)
			);
		} elseif ( $unreviewed ) {
			echo esc_html__( 'A new administrator event was logged and has not been reviewed yet.', 'hidden-admin-check' );
		}
		echo ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Open the Admin Audit', 'hidden-admin-check' ) . '</a></p></div>';
	}

	/**
	 * Format a unix timestamp as a site-local date/time.
	 *
	 * @param int $ts Timestamp (0 = unknown).
	 * @return string
	 */
	private static function format_time( $ts ) {
		if ( ! $ts ) {
			return '—';
		}
		if ( function_exists( 'wp_date' ) ) {
			return (string) wp_date( 'Y-m-d H:i', (int) $ts );
		}
		return gmdate( 'Y-m-d H:i', (int) $ts );
	}

	/**
	 * Render the Users → Admin Audit page.
	 */
	public static function render_audit_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'hidden-admin-check' ) );
		}

		$fresh = isset( $_GET['had-rescan'] ) && check_admin_referer( 'had_rescan' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- check_admin_referer is the verification.
		$scan  = self::run_scan( (bool) $fresh );

		$status        = $scan['status'];
		$counts        = $scan['counts'];
		$raw_admins    = $scan['raw_admins'];
		$ui_admin_ids  = $scan['ui_admin_ids'];
		$hidden_admins = $scan['hidden_admins'];

		echo '<div class="wrap">';
		echo '<h1>' . esc_html__( 'Admin Audit — Hidden Admin Check', 'hidden-admin-check' ) . '</h1>';
		echo '<p>' . esc_html__( 'This page reads the database directly — over a separate connection the plugin opens itself, when available — bypassing the filters malware uses to hide accounts. Detection and alerting only: this plugin never deletes users or files automatically.', 'hidden-admin-check' ) . '</p>';

		if ( isset( $_GET['had-reviewed'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display flag only, no state change.
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Alerts marked as reviewed.', 'hidden-admin-check' ) . '</p></div>';
		}

		// --- Status banner -------------------------------------------------
		if ( 'critical' === $status ) {
			echo '<div class="notice notice-error" style="padding:12px;"><strong>' .
				esc_html(
					sprintf(
						/* translators: %d: critical findings count. */
						__( 'CRITICAL: %d critical finding(s). Review the sections below immediately — this site may be compromised.', 'hidden-admin-check' ),
						(int) $scan['critical_count']
					)
				) . '</strong></div>';
		} elseif ( 'warnings' === $status ) {
			echo '<div class="notice notice-warning" style="padding:12px;"><strong>' .
				esc_html(
					sprintf(
						/* translators: %d: warnings count. */
						__( 'WARNINGS: %d item(s) to review below. No critical findings.', 'hidden-admin-check' ),
						(int) $scan['warning_count']
					)
				) . '</strong></div>';
		} else {
			echo '<div class="notice notice-success" style="padding:12px;"><strong>' . esc_html__( 'OK: no hidden admins, no known indicators of compromise, no settings risks found.', 'hidden-admin-check' ) . '</strong></div>';
		}

		$rescan_url = wp_nonce_url( admin_url( 'users.php?page=hidden-admin-check&had-rescan=1' ), 'had_rescan' );
		echo '<p><a class="button" href="' . esc_url( $rescan_url ) . '">' . esc_html__( 'Re-run scan now', 'hidden-admin-check' ) . '</a> ';
		echo esc_html(
			sprintf(
				/* translators: %s: scan time. */
				__( 'Last scan: %s (results are cached for 30 minutes).', 'hidden-admin-check' ),
				self::format_time( (int) $scan['time'] )
			)
		) . '</p>';

		// Background-scan transparency (v1.2): when the hourly scan last
		// ran, when it runs next, where the roster came from — and the
		// honest WP-Cron caveat, stated rather than hidden.
		$last_bg = (int) get_option( 'had_last_scheduled_scan', 0 );
		$next_bg = function_exists( 'wp_next_scheduled' ) ? (int) wp_next_scheduled( 'had_scheduled_scan' ) : 0;
		echo '<p>' . esc_html(
			sprintf(
				/* translators: 1: last background scan time, 2: next scheduled scan time, 3: roster source. */
				__( 'Last background scan: %1$s · Next scheduled: %2$s · Roster source: %3$s', 'hidden-admin-check' ),
				$last_bg ? self::format_time( $last_bg ) : __( 'not run yet', 'hidden-admin-check' ),
				$next_bg ? self::format_time( $next_bg ) : '—',
				'separate' === $scan['roster_source']
					? __( 'separate database connection', 'hidden-admin-check' )
					: __( '$wpdb fallback', 'hidden-admin-check' )
			)
		) . '</p>';
		echo '<p class="description" style="max-width:820px;">' . esc_html__( 'Background scans run hourly via WP-Cron and email the alert recipient the moment a NEW critical finding appears — for example a hidden administrator planted directly in the database, who never triggers the new-account hooks. WP-Cron only runs when the site receives traffic (or when a real server cron calls wp-cron.php), so this is not a real-time monitor: on a site with little or no traffic, also run the standalone verifier (standalone-check.php, from the plugin\'s GitHub repository) from your server cron for a check that does not depend on WordPress at all.', 'hidden-admin-check' ) . '</p>';

		// Standalone verifier: distributed via GitHub (it is not part of
		// the WordPress.org package). If a copy is present in this plugin
		// folder (e.g. installed from GitHub), show its local path;
		// otherwise point to the repository.
		$had_standalone = plugin_dir_path( HAD_PLUGIN_FILE ) . 'standalone-check.php';
		if ( is_file( $had_standalone ) ) {
			echo '<p>' . esc_html(
				sprintf(
					/* translators: %s: path to the standalone verifier file. */
					__( 'Standalone verifier found in this plugin folder: %s — run it from your server cron for a check that never loads WordPress.', 'hidden-admin-check' ),
					$had_standalone
				)
			) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'For a check that never loads WordPress, download the standalone verifier (standalone-check.php) from the plugin\'s GitHub repository: https://github.com/himel2017/hidden-admin-check', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Roster integrity -------------------------------------
		echo '<h2>' . esc_html__( 'Roster integrity', 'hidden-admin-check' ) . '</h2>';
		echo '<table class="widefat striped" style="max-width:720px;"><tbody>';
		echo '<tr><th>' . esc_html__( 'Total users in the database (raw)', 'hidden-admin-check' ) . '</th><td>' . esc_html( (string) $counts['raw_total'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Total users WordPress displays', 'hidden-admin-check' ) . '</th><td>' . esc_html( (string) $counts['displayed_total'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Administrators in the database (raw)', 'hidden-admin-check' ) . '</th><td>' . esc_html( (string) $counts['raw_admins'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Administrators in the normal user list', 'hidden-admin-check' ) . '</th><td>' . esc_html( (string) $counts['displayed_admins'] ) . '</td></tr>';
		echo '</tbody></table>';
		if ( $counts['raw_total'] !== $counts['displayed_total'] ) {
			echo '<p><strong>' . esc_html__( 'Count mismatch: the displayed user count differs from the database count. The December 2026 attack\'s mu-plugin decrements the displayed count exactly like this.', 'hidden-admin-check' ) . '</strong></p>';
		}

		// Roster source + database layer transparency.
		echo '<table class="widefat striped" style="max-width:720px;margin-top:10px;"><tbody>';
		echo '<tr><th>' . esc_html__( 'Roster source', 'hidden-admin-check' ) . '</th><td>' . esc_html(
			'separate' === $scan['roster_source']
				? __( 'Separate database connection opened by this plugin (raw SQL — never passes through the user-list filters)', 'hidden-admin-check' )
				: __( '$wpdb fallback (separate connection unavailable on this host)', 'hidden-admin-check' )
		) . '</td></tr>';
		$layer = $scan['db_layer'];
		echo '<tr><th>' . esc_html__( 'Database layer class ($wpdb)', 'hidden-admin-check' ) . '</th><td>' . esc_html( '' !== $layer['wpdb_class'] ? $layer['wpdb_class'] : '—' );
		if ( $layer['substituted'] ) {
			echo ' — ' . esc_html( $layer['explained']
				? __( 'substituted, but a known-good drop-in explains it (see below)', 'hidden-admin-check' )
				: __( 'SUBSTITUTED and not explained by a known-good drop-in — review db.php / object-cache.php below', 'hidden-admin-check' ) );
		}
		echo '</td></tr>';
		foreach ( array( 'db_php', 'object_cache_php' ) as $key ) {
			if ( $layer[ $key ] ) {
				echo '<tr><th>' . esc_html( $layer[ $key ]['file'] ) . '</th><td>' . esc_html(
					$layer[ $key ]['known_good']
						/* translators: %s: product name, e.g. HyperDB. */
						? sprintf( __( 'Known-good match: %s', 'hidden-admin-check' ), $layer[ $key ]['product'] )
						: __( 'Present, but not a recognised known-good product — REVIEW its contents', 'hidden-admin-check' )
				) . '</td></tr>';
			}
		}
		echo '</tbody></table>';

		if ( $scan['power_holders'] ) {
			echo '<h3>' . esc_html__( 'Power holders beyond the Administrator role', 'hidden-admin-check' ) . '</h3>';
			echo '<p>' . esc_html__( 'These accounts are NOT administrators, yet they hold capabilities that can own the site — granted directly in their user data or through a custom role. A harmless-looking role label can hide full admin power:', 'hidden-admin-check' ) . '</p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Username', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Email', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Assigned role(s)', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Powerful capabilities', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Severity', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['power_holders'] as $holder ) {
				$cap_list = array();
				foreach ( $holder['caps'] as $cap => $source ) {
					$cap_list[] = $cap . ' (' . $source . ')';
				}
				echo '<tr><td>' . esc_html( $holder['login'] ) . ' (ID ' . esc_html( (string) $holder['id'] ) . ')</td><td>' . esc_html( $holder['email'] ) . '</td><td>' . esc_html( $holder['roles'] ? implode( ', ', $holder['roles'] ) : '—' ) . '</td><td>' . esc_html( implode( '; ', $cap_list ) ) . '</td><td>' . esc_html( strtoupper( $holder['severity'] ) ) . '</td></tr>';
			}
			echo '</tbody></table>';
		}

		if ( is_multisite() && $scan['super_admin_logins'] ) {
			echo '<h3>' . esc_html__( 'Network super admins (site_admins option)', 'hidden-admin-check' ) . '</h3>';
			echo '<p>' . esc_html( implode( ', ', array_map( 'strval', $scan['super_admin_logins'] ) ) ) . '</p>';
			echo '<p>' . esc_html__( 'Every name here has full control of the whole network. Anyone you do not recognise is a critical finding.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Hidden admins / full roster ---------------------------
		echo '<h2>' . esc_html__( 'Administrator roster (from the database)', 'hidden-admin-check' ) . '</h2>';
		if ( $hidden_admins ) {
			echo '<p><strong>' . esc_html(
				sprintf(
					/* translators: %d: hidden admin count. */
					__( '%d administrator account(s) exist in the database but are HIDDEN from the normal user list. Unless you hid them yourself, treat this as a compromise.', 'hidden-admin-check' ),
					count( $hidden_admins )
				)
			) . '</strong></p>';
		}
		echo '<table class="widefat striped"><thead><tr>';
		echo '<th>' . esc_html__( 'Username', 'hidden-admin-check' ) . '</th>';
		echo '<th>' . esc_html__( 'Email', 'hidden-admin-check' ) . '</th>';
		echo '<th>' . esc_html__( 'Registered', 'hidden-admin-check' ) . '</th>';
		echo '<th>' . esc_html__( 'Flags', 'hidden-admin-check' ) . '</th>';
		echo '</tr></thead><tbody>';
		if ( $raw_admins ) {
			foreach ( $raw_admins as $id => $admin ) {
				$in_ui = isset( $ui_admin_ids[ $id ] );
				$flags = self::admin_flags( $admin, $in_ui );
				echo '<tr' . ( $in_ui ? '' : ' style="background:#fbeaea;"' ) . '>';
				echo '<td>' . esc_html( $admin['login'] ) . ' (ID ' . esc_html( (string) $id ) . ')</td>';
				echo '<td>' . esc_html( $admin['email'] ) . '</td>';
				echo '<td>' . esc_html( (string) $admin['registered'] ) . '</td>';
				echo '<td>' . ( $flags ? esc_html( implode( '; ', $flags ) ) : '—' ) . '</td>';
				echo '</tr>';
			}
		} else {
			echo '<tr><td colspan="4">' . esc_html__( 'No administrator accounts found in the database (unexpected — check your database connection).', 'hidden-admin-check' ) . '</td></tr>';
		}
		echo '</tbody></table>';

		// --- Section: mu-plugins & drop-ins ---------------------------------
		echo '<h2>' . esc_html__( 'Must-use plugins & drop-ins', 'hidden-admin-check' ) . '</h2>';
		if ( $scan['ioc_mu_hits'] ) {
			echo '<p><strong>' . esc_html__( 'CRITICAL — files matching the December 2026 attack pattern were found in mu-plugins:', 'hidden-admin-check' ) . '</strong></p>';
			echo '<ul style="list-style:disc;margin-left:20px;">';
			foreach ( $scan['ioc_mu_hits'] as $hit ) {
				echo '<li><code>' . esc_html( $hit['file'] ) . '</code></li>';
			}
			echo '</ul>';
		}
		if ( $scan['mu_plugins'] ) {
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'mu-plugin file', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Modified', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Assessment', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['mu_plugins'] as $mu ) {
				echo '<tr><td><code>' . esc_html( $mu['file'] ) . '</code></td><td>' . esc_html( self::format_time( (int) $mu['modified'] ) ) . '</td><td>' .
					( $mu['ioc_match']
						? '<strong>' . esc_html__( 'MATCHES ATTACK PATTERN — remove and investigate', 'hidden-admin-check' ) . '</strong>'
						: esc_html__( 'Not a known attack file — review it if you do not recognise it', 'hidden-admin-check' ) ) .
					'</td></tr>';
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No must-use plugins found. (Normal for many sites.)', 'hidden-admin-check' ) . '</p>';
		}

		if ( $scan['dropins'] ) {
			echo '<h3>' . esc_html__( 'Drop-ins present in wp-content', 'hidden-admin-check' ) . '</h3>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Drop-in', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Modified', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Usually installed by', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['dropins'] as $dropin ) {
				echo '<tr><td><code>' . esc_html( $dropin['file'] ) . '</code></td><td>' . esc_html( self::format_time( (int) $dropin['modified'] ) ) . '</td><td>' . esc_html( $dropin['known'] ) . '</td></tr>';
			}
			echo '</tbody></table>';
			echo '<p>' . esc_html__( 'Drop-ins run outside the plugin system. Any drop-in you did not install (or that changed recently without an update) deserves a manual review.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Plugins ------------------------------------------------
		echo '<h2>' . esc_html__( 'Plugins', 'hidden-admin-check' ) . '</h2>';
		if ( $scan['fake_plugins'] ) {
			foreach ( $scan['fake_plugins'] as $fake ) {
				echo '<p><strong>' . esc_html(
					sprintf(
						/* translators: %s: plugin file. */
						__( 'CRITICAL: a plugin calling itself "WP Object Cache Extension" is installed (%s). That name belongs to the December 2026 attack — the real WordPress core feature needs no such plugin. Remove it and investigate.', 'hidden-admin-check' ),
						$fake['file']
					)
				) . '</strong></p>';
			}
		}
		if ( $scan['affected_plugins'] ) {
			echo '<p><strong>' . esc_html__( 'These plugins are within the scope of the poisoned notification-feed attack and are at or below the vulnerable versions. Update them immediately (or remove them):', 'hidden-admin-check' ) . '</strong></p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Plugin', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Installed', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Vulnerable up to', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['affected_plugins'] as $affected ) {
				echo '<tr><td>' . esc_html( $affected['name'] ) . '</td><td>' . esc_html( $affected['installed'] ) . '</td><td>' . esc_html( $affected['vulnerable'] ) . '</td></tr>';
			}
			echo '</tbody></table>';
		}
		if ( $scan['active_issues'] ) {
			echo '<p><strong>' . esc_html__( 'Active-plugin inconsistencies (critical):', 'hidden-admin-check' ) . '</strong></p>';
			echo '<ul style="list-style:disc;margin-left:20px;">';
			foreach ( $scan['active_issues'] as $issue ) {
				echo '<li><code>' . esc_html( $issue['file'] ) . '</code> — ' . esc_html( $issue['problem'] ) . '</li>';
			}
			echo '</ul>';
		}
		if ( ! $scan['fake_plugins'] && ! $scan['affected_plugins'] && ! $scan['active_issues'] ) {
			echo '<p>' . esc_html__( 'No fake, vulnerable-scope or hidden active plugins detected.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Settings risks -----------------------------------------
		$s = $scan['settings'];
		echo '<h2>' . esc_html__( 'Settings risks', 'hidden-admin-check' ) . '</h2>';
		echo '<table class="widefat striped" style="max-width:820px;"><tbody>';
		echo '<tr><th>' . esc_html__( 'Anyone can register (users_can_register)', 'hidden-admin-check' ) . '</th><td>' . esc_html( $s['users_can_register'] ? __( 'ON', 'hidden-admin-check' ) : __( 'OFF', 'hidden-admin-check' ) ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Default role for new users', 'hidden-admin-check' ) . '</th><td>' . esc_html( $s['default_role'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Administration email address', 'hidden-admin-check' ) . '</th><td>' . esc_html( $s['admin_email'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Pending admin email change', 'hidden-admin-check' ) . '</th><td>' . esc_html( '' !== $s['new_admin_email'] ? $s['new_admin_email'] : '—' ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Site URL (siteurl)', 'hidden-admin-check' ) . '</th><td>' . esc_html( $s['siteurl'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Home URL (home)', 'hidden-admin-check' ) . '</th><td>' . esc_html( $s['home'] ) . '</td></tr>';
		echo '</tbody></table>';
		if ( $s['users_can_register'] && 'administrator' === $s['default_role'] ) {
			echo '<p><strong>' . esc_html__( 'CRITICAL: registration is open AND new users become administrators by default. Anyone on the internet can register and own this site. Turn off registration or change the default role now (Settings → General).', 'hidden-admin-check' ) . '</strong></p>';
		} elseif ( 'administrator' === $s['default_role'] ) {
			echo '<p><strong>' . esc_html__( 'Warning: the default role for new users is Administrator. Unless registration is fully closed and controlled, this is a standing backdoor setting.', 'hidden-admin-check' ) . '</strong></p>';
		}
		if ( '' !== $s['new_admin_email'] ) {
			echo '<p>' . esc_html__( 'Note: an admin-email change is pending confirmation. If you did not request it, cancel it in Settings → General — a changed admin email is a common account-takeover step.', 'hidden-admin-check' ) . '</p>';
		}
		if ( $s['siteurl'] !== $s['home'] ) {
			echo '<p>' . esc_html__( 'Note: Site URL and Home URL differ. That can be legitimate (WordPress in its own directory), but verify both point where you expect — URL changes are another takeover signal.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Salts & keys --------------------------------------------
		$salts = $scan['salts'];
		echo '<h2>' . esc_html__( 'Security keys & salts (wp-config.php)', 'hidden-admin-check' ) . '</h2>';
		if ( $salts['default_or_empty'] ) {
			echo '<p><strong>' . esc_html(
				sprintf(
					/* translators: %s: comma-separated constant names. */
					__( 'CRITICAL: these constants still hold the default placeholder value (or are empty): %s. Anyone can forge login cookies with public default salts. Replace them with fresh random values from the WordPress.org salt generator.', 'hidden-admin-check' ),
					implode( ', ', $salts['default_or_empty'] )
				)
			) . '</strong></p>';
		}
		if ( $salts['missing'] ) {
			echo '<p>' . esc_html(
				sprintf(
					/* translators: 1: comma-separated constant names, 2: optional note about a database-stored salt (may be empty). */
					__( 'Not defined in wp-config.php: %1$s. WordPress then falls back to salts stored in the database%2$s — anyone who gains database read access can read them too, so define the constants instead.', 'hidden-admin-check' ),
					implode( ', ', $salts['missing'] ),
					$salts['stored_in_db'] ? __( ' (a database-stored salt was found)', 'hidden-admin-check' ) : ''
				)
			) . '</p>';
		}
		if ( ! $salts['default_or_empty'] && ! $salts['missing'] ) {
			echo '<p>' . esc_html__( 'All eight keys and salts are defined and none uses the default placeholder value.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Application passwords ----------------------------------
		echo '<h2>' . esc_html__( 'Application passwords (administrators)', 'hidden-admin-check' ) . '</h2>';
		if ( $scan['app_passwords'] ) {
			echo '<p>' . esc_html__( 'Application passwords let an account authenticate to the REST API / XML-RPC without the real password, and they survive password changes. They are a known persistence method — revoke any you do not recognise (Users → Profile).', 'hidden-admin-check' ) . '</p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Admin', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'App password name', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Created', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Flags', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['app_passwords'] as $entry ) {
				foreach ( $entry['items'] as $item ) {
					echo '<tr><td>' . esc_html( $entry['login'] ) . '</td><td>' . esc_html( $item['name'] ) . '</td><td>' . esc_html( self::format_time( (int) $item['created'] ) ) . '</td><td>' . ( $item['is_new'] ? esc_html__( 'Created in the last 30 days', 'hidden-admin-check' ) : '—' ) . '</td></tr>';
				}
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No administrator account holds an application password.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Admin sessions -------------------------------------------
		echo '<h2>' . esc_html__( 'Active administrator sessions', 'hidden-admin-check' ) . '</h2>';
		if ( $scan['sessions'] ) {
			echo '<p>' . esc_html__( 'Every live logged-in session held by an administrator. A session from an IP address or device the admin does not recognise is an intruder in progress — reset that account\'s password to destroy all of its sessions.', 'hidden-admin-check' ) . '</p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Admin', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'IP address', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Device / browser (user agent)', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Logged in', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Expires', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['sessions'] as $entry ) {
				foreach ( $entry['sessions'] as $session ) {
					echo '<tr><td>' . esc_html( $entry['login'] ) . '</td><td>' . esc_html( $session['ip'] ) . '</td><td>' . esc_html( $session['ua'] ) . '</td><td>' . esc_html( self::format_time( (int) $session['login'] ) ) . '</td><td>' . esc_html( self::format_time( (int) $session['expiration'] ) ) . '</td></tr>';
				}
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No live administrator sessions found.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Database persistence --------------------------------------
		echo '<h2>' . esc_html__( 'Database persistence (triggers, events, routines)', 'hidden-admin-check' ) . '</h2>';
		$persistence = $scan['db_persistence'];
		if ( 'unavailable' === $persistence['status'] ) {
			echo '<p><strong>' . esc_html( $persistence['message'] ) . '</strong></p>';
		} elseif ( $persistence['items'] ) {
			echo '<p><strong>' . esc_html__( 'CRITICAL: database objects that touch the user tables were found. A trigger can silently re-create a rogue admin every time you delete it — remove these at the database level (phpMyAdmin / MySQL) or ask your host:', 'hidden-admin-check' ) . '</strong></p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Type', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Name', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Detail', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $persistence['items'] as $item ) {
				echo '<tr><td>' . esc_html( $item['kind'] ) . '</td><td><code>' . esc_html( $item['name'] ) . '</code></td><td>' . esc_html( $item['detail'] ) . '</td></tr>';
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No triggers, scheduled events or stored routines referencing the users/usermeta tables were found.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Callback origins -------------------------------------------
		echo '<h2>' . esc_html__( 'Filter callback origins', 'hidden-admin-check' ) . '</h2>';
		$callbacks = $scan['callback_origins'];
		echo '<p>' . esc_html(
			sprintf(
				/* translators: %d: number of callbacks inspected. */
				__( 'Inspected %d callback(s) registered on the hooks that can hide users, grant capabilities or intercept mail (pre_user_query, pre_get_users, user_has_cap, map_meta_cap, pre_count_users, views_users, rest_user_query, all_plugins, pre_wp_mail), and resolved each to its source file.', 'hidden-admin-check' ),
				count( $callbacks['all'] )
			)
		) . '</p>';
		if ( $callbacks['flagged'] ) {
			echo '<p><strong>' . esc_html__( 'HIGH findings — callbacks living in must-use plugins, drop-ins, the uploads folder or unidentifiable locations. Something there is actively filtering user lists, capabilities or mail:', 'hidden-admin-check' ) . '</strong></p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Hook', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Callback', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Source file', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Zone', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $callbacks['flagged'] as $item ) {
				echo '<tr><td><code>' . esc_html( $item['hook'] ) . '</code></td><td><code>' . esc_html( $item['callback'] ) . '</code></td><td><code>' . esc_html( '' !== $item['file'] ? $item['file'] : '—' ) . '</code></td><td>' . esc_html( $item['zone'] ) . '</td></tr>';
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No callbacks on those hooks resolve into must-use plugins, drop-ins, uploads or unknown locations.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Stored payload scan ------------------------------------------
		echo '<h2>' . esc_html__( 'Stored content scan (options & transients)', 'hidden-admin-check' ) . '</h2>';
		$payloads = $scan['stored_payloads'];
		if ( 'unavailable' === $payloads['status'] ) {
			echo '<p>' . esc_html__( 'The stored-content scan could not run on this host.', 'hidden-admin-check' ) . '</p>';
		} elseif ( $payloads['names'] ) {
			echo '<p>' . esc_html__( 'These stored option/transient values contain script-payload patterns (<script, javascript: URLs, or inline event handlers). The poisoned notification in the December 2026 attack was stored exactly like this. Names only are shown — review the owning plugin before deleting anything:', 'hidden-admin-check' ) . '</p>';
			echo '<ul style="list-style:disc;margin-left:20px;">';
			foreach ( $payloads['names'] as $name ) {
				echo '<li><code>' . esc_html( $name ) . '</code></li>';
			}
			echo '</ul>';
		} else {
			echo '<p>' . esc_html__( 'No stored option or transient values matched the script-payload patterns.', 'hidden-admin-check' ) . '</p>';
		}

		// --- Section: Event log + alert settings ------------------------------
		echo '<h2>' . esc_html__( 'Event log', 'hidden-admin-check' ) . '</h2>';
		$log = get_option( 'had_event_log', array() );
		if ( is_array( $log ) && $log ) {
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'When', 'hidden-admin-check' ) . '</th><th>' . esc_html__( 'Event', 'hidden-admin-check' ) . '</th></tr></thead><tbody>';
			foreach ( $log as $event ) {
				echo '<tr><td style="white-space:nowrap;">' . esc_html( self::format_time( isset( $event['time'] ) ? (int) $event['time'] : 0 ) ) . '</td><td>' . esc_html( isset( $event['message'] ) ? (string) $event['message'] : '' ) . '</td></tr>';
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No events logged yet. New administrator accounts, promotions and admin password changes will appear here.', 'hidden-admin-check' ) . '</p>';
		}

		if ( get_option( 'had_unreviewed_alert', 0 ) ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:10px;">';
			wp_nonce_field( 'had_mark_reviewed' );
			echo '<input type="hidden" name="action" value="had_mark_reviewed" />';
			echo '<button type="submit" class="button">' . esc_html__( 'Mark all alerts as reviewed', 'hidden-admin-check' ) . '</button>';
			echo '</form>';
		}

		echo '<h3>' . esc_html__( 'Alert settings', 'hidden-admin-check' ) . '</h3>';
		echo '<form method="post" action="options.php">';
		settings_fields( 'had_settings' );
		echo '<table class="form-table"><tbody>';
		echo '<tr><th scope="row">' . esc_html__( 'Email alerts', 'hidden-admin-check' ) . '</th><td><label><input type="checkbox" name="had_alerts_enabled" value="1" ' . checked( 1, (int) get_option( 'had_alerts_enabled', 1 ), false ) . ' /> ' . esc_html__( 'Email me when a new administrator appears, an account is promoted, or a background scan finds a new critical problem', 'hidden-admin-check' ) . '</label></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Alert recipient', 'hidden-admin-check' ) . '</th><td><input type="email" class="regular-text" name="had_alert_email" value="' . esc_attr( (string) get_option( 'had_alert_email', '' ) ) . '" placeholder="' . esc_attr( (string) get_option( 'admin_email' ) ) . '" /><p class="description">' . esc_html__( 'Leave empty to use the site admin email.', 'hidden-admin-check' ) . '</p></td></tr>';
		echo '</tbody></table>';
		submit_button();
		echo '</form>';

		// --- What to do if compromised ---------------------------------------
		echo '<h2>' . esc_html__( 'What to do if you find something', 'hidden-admin-check' ) . '</h2>';
		echo '<ol style="list-style:decimal;margin-left:20px;">';
		echo '<li>' . esc_html__( 'Delete administrator accounts you do not recognise (Users → All Users — if an account is hidden there, remove it from the database or with WP-CLI: wp user delete <id>).', 'hidden-admin-check' ) . '</li>';
		echo '<li>' . esc_html__( 'Delete any mu-plugin file you did not install, especially files matching the attack pattern listed above.', 'hidden-admin-check' ) . '</li>';
		echo '<li>' . esc_html__( 'Remove the fake "WP Object Cache Extension" plugin if present, and update or remove the vulnerable ExtendThemes plugins.', 'hidden-admin-check' ) . '</li>';
		echo '<li>' . esc_html__( 'Revoke application passwords you do not recognise, and check drop-ins for recent unexpected changes.', 'hidden-admin-check' ) . '</li>';
		echo '<li>' . esc_html__( 'Reset every administrator password and force-logout all sessions (change the security keys/salts in wp-config.php), then rotate API keys and other secrets.', 'hidden-admin-check' ) . '</li>';
		echo '<li>' . esc_html__( 'Read the disclosure and consider a full malware scan with a dedicated security plugin or professional help — this detector finds account and persistence anomalies, it is not a full malware scanner.', 'hidden-admin-check' ) . '</li>';
		echo '</ol>';
		echo '<p><a href="https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html" target="_blank" rel="noopener noreferrer">' . esc_html__( 'The Hacker News: Hackers Poison WordPress Plugin Notification Feeds to Plant Hidden Admin Accounts', 'hidden-admin-check' ) . '</a></p>';

		echo '</div>'; // .wrap
	}
}

Hidden_Admin_Detector::init();

register_activation_hook( HAD_PLUGIN_FILE, array( 'Hidden_Admin_Detector', 'activate' ) );
register_deactivation_hook( HAD_PLUGIN_FILE, array( 'Hidden_Admin_Detector', 'deactivate' ) );
register_uninstall_hook( HAD_PLUGIN_FILE, array( 'Hidden_Admin_Detector', 'uninstall' ) );
