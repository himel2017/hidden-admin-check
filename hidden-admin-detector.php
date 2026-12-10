<?php
/**
 * Plugin Name:       Hidden Admin Detector
 * Plugin URI:        https://github.com/himel2017/hidden-admin-detector
 * Description:       Detects hidden administrator accounts, rogue must-use plugins and other signs of the December 2026 ExtendThemes notification-feed compromise. Audit and alerting only — it never deletes users or files automatically.
 * Version:           1.0.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Md Rashedul Islam Siraji
 * Author URI:        https://profiles.wordpress.org/siraji2017/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       hidden-admin-detector
 * Domain Path:       /languages
 *
 * Hidden Admin Detector is free software: you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as published
 * by the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * @package HiddenAdminDetector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'HAD_VERSION', '1.0.0' );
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
	 * Source: The Hacker News / Wordfence disclosure, 9 December 2026.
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
	}

	/**
	 * Uninstall cleanup: remove every option this plugin owns.
	 */
	public static function uninstall() {
		delete_option( 'had_alerts_enabled' );
		delete_option( 'had_alert_email' );
		delete_option( 'had_event_log' );
		delete_option( 'had_unreviewed_alert' );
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
	 * Build the TRUE administrator roster by reading $wpdb directly.
	 *
	 * This deliberately bypasses WP_User_Query and the `pre_user_query`
	 * filter — the December 2026 mu-plugin hides the rogue account exactly
	 * there, so any list built through the normal API can lie.
	 *
	 * @return array<int,array<string,mixed>> Rows keyed by user ID with
	 *         login, email, registered, is_super_admin.
	 */
	public static function get_raw_admins() {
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
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$raw_total = (int) $wpdb->get_var( "SELECT COUNT(ID) FROM {$wpdb->users}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}

		$displayed_total = 0;
		if ( function_exists( 'count_users' ) ) {
			$counts = count_users();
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
			$flags[] = __( 'HIDDEN — in the database but missing from the normal user list', 'hidden-admin-detector' );
		}

		$registered_ts = strtotime( (string) $admin['registered'] );
		if ( false !== $registered_ts && $registered_ts >= ( time() - 30 * DAY_IN_SECONDS ) ) {
			$flags[] = __( 'New account (created in the last 30 days)', 'hidden-admin-detector' );
		}

		if ( preg_match( self::$suspicious_name_pattern, (string) $admin['login'] ) ) {
			$flags[] = __( 'Username resembles a support/service account name', 'hidden-admin-detector' );
		}

		if ( ! empty( $admin['is_super_admin'] ) ) {
			$flags[] = __( 'Super Admin (multisite)', 'hidden-admin-detector' );
		}

		return $flags;
	}

	/* ---------------------------------------------------------------------
	 * Direct capability grants (admin powers without the admin role)
	 * ------------------------------------------------------------------- */

	/**
	 * Find users who hold `manage_options` (or the administrator role's
	 * defining caps) through DIRECT capability grants in usermeta, while
	 * their assigned role is NOT administrator.
	 *
	 * A role screen can show such a user as e.g. "Editor" while the
	 * serialized capabilities silently make them a full admin — a classic
	 * persistence trick that role-based lists never reveal.
	 *
	 * @return array<int,array<string,mixed>> Rows: id, login, email, roles.
	 */
	public static function get_direct_cap_grants() {
		global $wpdb;

		$grants = array();
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return $grants;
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
			return $grants;
		}

		// Role names that legitimately carry manage_options on a stock site.
		$admin_roles = array( 'administrator' );

		foreach ( $rows as $row ) {
			$caps = maybe_unserialize( $row->caps );
			if ( ! is_array( $caps ) || empty( $caps['manage_options'] ) ) {
				continue;
			}
			// Separate actual role keys from individual capability grants:
			// role keys are the ones that exist as roles in $wp_roles.
			$roles = array();
			if ( isset( $GLOBALS['wp_roles'] ) && is_object( $GLOBALS['wp_roles'] ) && method_exists( $GLOBALS['wp_roles'], 'get_names' ) ) {
				$all_roles = array_keys( (array) $GLOBALS['wp_roles']->get_names() );
				foreach ( array_keys( $caps ) as $key ) {
					if ( in_array( $key, $all_roles, true ) && ! empty( $caps[ $key ] ) ) {
						$roles[] = $key;
					}
				}
			}
			$has_admin_role = (bool) array_intersect( $roles, $admin_roles );
			if ( ! $has_admin_role ) {
				$grants[] = array(
					'id'    => (int) $row->ID,
					'login' => (string) $row->user_login,
					'email' => (string) $row->user_email,
					'roles' => $roles,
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
					'problem' => __( 'Active in the database, but the plugin file no longer exists on disk.', 'hidden-admin-detector' ),
				);
			} elseif ( ! isset( $plugins[ $file ] ) ) {
				$issues[] = array(
					'file'    => $file,
					'problem' => __( 'Active in the database, but absent from the standard plugin list — something may be filtering it out of view.', 'hidden-admin-detector' ),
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
	 * Full scan aggregation
	 * ------------------------------------------------------------------- */

	/**
	 * Run every check and aggregate findings with severities.
	 *
	 * Severity model:
	 *  - critical: hidden admin, IOC mu-plugin, fake plugin, direct
	 *    manage_options grant, open registration defaulting to admin,
	 *    active plugin hidden/missing.
	 *  - warning: vulnerable affected plugin, unverified mu-plugin or
	 *    drop-in to review, default role = administrator on its own,
	 *    user-count mismatch, new app passwords.
	 *
	 * @param bool $fresh Force a fresh scan instead of the cached one.
	 * @return array<string,mixed>
	 */
	public static function run_scan( $fresh = false ) {
		if ( ! $fresh ) {
			$cached = get_transient( 'had_last_scan' );
			if ( is_array( $cached ) ) {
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

		$scan = array(
			'time'               => time(),
			'raw_admins'         => $raw_admins,
			'ui_admin_ids'       => $ui_admin_ids,
			'hidden_admins'      => $hidden_admins,
			'counts'             => $counts,
			'direct_cap_grants'  => self::get_direct_cap_grants(),
			'mu_plugins'         => $mu_plugins,
			'ioc_mu_hits'        => array_values( $ioc_hits ),
			'dropins'            => self::scan_dropins(),
			'fake_plugins'       => self::scan_fake_plugin( $plugins ),
			'affected_plugins'   => self::scan_affected_plugins( $plugins ),
			'active_issues'      => self::scan_active_plugins( $plugins ),
			'settings'           => $settings,
			'app_passwords'      => self::get_admin_app_passwords( $raw_admins ),
			'super_admin_logins' => is_multisite() && function_exists( 'get_super_admins' ) ? (array) get_super_admins() : array(),
		);

		$critical = 0;
		$critical += count( $scan['hidden_admins'] );
		$critical += count( $scan['ioc_mu_hits'] );
		$critical += count( $scan['fake_plugins'] );
		$critical += count( $scan['direct_cap_grants'] );
		$critical += count( $scan['active_issues'] );
		if ( $settings['users_can_register'] && 'administrator' === $settings['default_role'] ) {
			$critical += 1;
		}
		$scan['critical_count'] = $critical;

		$warnings = 0;
		$warnings += count( $scan['affected_plugins'] );
		$warnings += count( $scan['mu_plugins'] ) - count( $scan['ioc_mu_hits'] );
		$warnings += count( $scan['dropins'] );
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

		set_transient( 'had_last_scan', $scan, 30 * MINUTE_IN_SECONDS );
		return $scan;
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
	 */
	private static function send_alert( $subject_suffix, $message ) {
		if ( ! get_option( 'had_alerts_enabled', 1 ) ) {
			return;
		}
		$recipient = self::alert_recipient();
		if ( '' === $recipient || ! is_email( $recipient ) || ! function_exists( 'wp_mail' ) ) {
			return;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: 1: site name, 2: event label. */
		$subject = sprintf( __( '[%1$s] Hidden Admin Detector: %2$s', 'hidden-admin-detector' ), $site, $subject_suffix );
		$body    = $message . "\n\n" .
			__( 'Review it here:', 'hidden-admin-detector' ) . ' ' .
			admin_url( 'users.php?page=hidden-admin-detector' ) . "\n\n" .
			__( 'This alert was sent by the Hidden Admin Detector plugin. It never deletes users or files automatically — a human should review this event.', 'hidden-admin-detector' );
		wp_mail( $recipient, $subject, $body );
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
		/* translators: 1: username, 2: user ID, 3: how, 4: actor. */
		$message = sprintf(
			__( 'Administrator account "%1$s" (ID %2$d) appeared via %3$s. Triggered by: %4$s.', 'hidden-admin-detector' ),
			$user->user_login,
			(int) $user->ID,
			$how,
			$actor
		);
		self::log_event( 'new_admin', $message );
		self::send_alert( __( 'New administrator account', 'hidden-admin-detector' ), $message );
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
			/* translators: 1: username, 2: user ID. */
			self::log_event(
				'password_reset',
				sprintf( __( 'Password was reset for administrator "%1$s" (ID %2$d).', 'hidden-admin-detector' ), $user->user_login, (int) $user->ID )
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
			/* translators: 1: username, 2: user ID. */
			self::log_event(
				'password_change',
				sprintf( __( 'Password was changed for administrator "%1$s" (ID %2$d) via profile update.', 'hidden-admin-detector' ), $user->user_login, (int) $user->ID )
			);
		}
	}

	/**
	 * admin_post handler: mark all current alerts as reviewed.
	 */
	public static function handle_mark_reviewed() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'hidden-admin-detector' ) );
		}
		check_admin_referer( 'had_mark_reviewed' );
		update_option( 'had_unreviewed_alert', 0 );
		wp_safe_redirect( admin_url( 'users.php?page=hidden-admin-detector&had-reviewed=1' ) );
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
			__( 'Admin Audit', 'hidden-admin-detector' ),
			__( 'Admin Audit', 'hidden-admin-detector' ),
			'manage_options',
			'hidden-admin-detector',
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
		if ( $screen && 'users_page_hidden-admin-detector' === $screen->id ) {
			return; // The audit page itself shows the full picture.
		}

		$unreviewed = (bool) get_option( 'had_unreviewed_alert', 0 );
		$scan       = self::run_scan();
		$critical   = isset( $scan['critical_count'] ) ? (int) $scan['critical_count'] : 0;

		if ( ! $critical && ! $unreviewed ) {
			return;
		}

		$url = admin_url( 'users.php?page=hidden-admin-detector' );
		echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Hidden Admin Detector:', 'hidden-admin-detector' ) . '</strong> ';
		if ( $critical ) {
			echo esc_html(
				sprintf(
					/* translators: %d: number of critical findings. */
					_n( '%d critical finding needs your review (possible hidden administrator or backdoor).', '%d critical findings need your review (possible hidden administrators or backdoors).', $critical, 'hidden-admin-detector' ),
					$critical
				)
			);
		} elseif ( $unreviewed ) {
			echo esc_html__( 'A new administrator event was logged and has not been reviewed yet.', 'hidden-admin-detector' );
		}
		echo ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Open the Admin Audit', 'hidden-admin-detector' ) . '</a></p></div>';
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
			wp_die( esc_html__( 'You do not have permission to view this page.', 'hidden-admin-detector' ) );
		}

		$fresh = isset( $_GET['had-rescan'] ) && check_admin_referer( 'had_rescan' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- check_admin_referer is the verification.
		$scan  = self::run_scan( (bool) $fresh );

		$status        = $scan['status'];
		$counts        = $scan['counts'];
		$raw_admins    = $scan['raw_admins'];
		$ui_admin_ids  = $scan['ui_admin_ids'];
		$hidden_admins = $scan['hidden_admins'];

		echo '<div class="wrap">';
		echo '<h1>' . esc_html__( 'Admin Audit — Hidden Admin Detector', 'hidden-admin-detector' ) . '</h1>';
		echo '<p>' . esc_html__( 'This page reads the database directly, bypassing the filters malware uses to hide accounts. Detection and alerting only: this plugin never deletes users or files automatically.', 'hidden-admin-detector' ) . '</p>';

		if ( isset( $_GET['had-reviewed'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display flag only, no state change.
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Alerts marked as reviewed.', 'hidden-admin-detector' ) . '</p></div>';
		}

		// --- Status banner -------------------------------------------------
		if ( 'critical' === $status ) {
			echo '<div class="notice notice-error" style="padding:12px;"><strong>' .
				esc_html(
					sprintf(
						/* translators: %d: critical findings count. */
						__( 'CRITICAL: %d critical finding(s). Review the sections below immediately — this site may be compromised.', 'hidden-admin-detector' ),
						(int) $scan['critical_count']
					)
				) . '</strong></div>';
		} elseif ( 'warnings' === $status ) {
			echo '<div class="notice notice-warning" style="padding:12px;"><strong>' .
				esc_html(
					sprintf(
						/* translators: %d: warnings count. */
						__( 'WARNINGS: %d item(s) to review below. No critical findings.', 'hidden-admin-detector' ),
						(int) $scan['warning_count']
					)
				) . '</strong></div>';
		} else {
			echo '<div class="notice notice-success" style="padding:12px;"><strong>' . esc_html__( 'OK: no hidden admins, no known indicators of compromise, no settings risks found.', 'hidden-admin-detector' ) . '</strong></div>';
		}

		$rescan_url = wp_nonce_url( admin_url( 'users.php?page=hidden-admin-detector&had-rescan=1' ), 'had_rescan' );
		echo '<p><a class="button" href="' . esc_url( $rescan_url ) . '">' . esc_html__( 'Re-run scan now', 'hidden-admin-detector' ) . '</a> ';
		echo esc_html(
			sprintf(
				/* translators: %s: scan time. */
				__( 'Last scan: %s (results are cached for 30 minutes).', 'hidden-admin-detector' ),
				self::format_time( (int) $scan['time'] )
			)
		) . '</p>';

		// --- Section: Roster integrity -------------------------------------
		echo '<h2>' . esc_html__( 'Roster integrity', 'hidden-admin-detector' ) . '</h2>';
		echo '<table class="widefat striped" style="max-width:720px;"><tbody>';
		echo '<tr><th>' . esc_html__( 'Total users in the database (raw)', 'hidden-admin-detector' ) . '</th><td>' . esc_html( (string) $counts['raw_total'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Total users WordPress displays', 'hidden-admin-detector' ) . '</th><td>' . esc_html( (string) $counts['displayed_total'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Administrators in the database (raw)', 'hidden-admin-detector' ) . '</th><td>' . esc_html( (string) $counts['raw_admins'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Administrators in the normal user list', 'hidden-admin-detector' ) . '</th><td>' . esc_html( (string) $counts['displayed_admins'] ) . '</td></tr>';
		echo '</tbody></table>';
		if ( $counts['raw_total'] !== $counts['displayed_total'] ) {
			echo '<p><strong>' . esc_html__( 'Count mismatch: the displayed user count differs from the database count. The December 2026 attack\'s mu-plugin decrements the displayed count exactly like this.', 'hidden-admin-detector' ) . '</strong></p>';
		}

		if ( $scan['direct_cap_grants'] ) {
			echo '<h3>' . esc_html__( 'Direct capability grants (critical)', 'hidden-admin-detector' ) . '</h3>';
			echo '<p>' . esc_html__( 'These accounts hold manage_options through direct capability grants, without the Administrator role. Their role label can look harmless while they have full admin power:', 'hidden-admin-detector' ) . '</p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Username', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Email', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Assigned role(s)', 'hidden-admin-detector' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['direct_cap_grants'] as $grant ) {
				echo '<tr><td>' . esc_html( $grant['login'] ) . ' (ID ' . esc_html( (string) $grant['id'] ) . ')</td><td>' . esc_html( $grant['email'] ) . '</td><td>' . esc_html( $grant['roles'] ? implode( ', ', $grant['roles'] ) : '—' ) . '</td></tr>';
			}
			echo '</tbody></table>';
		}

		if ( is_multisite() && $scan['super_admin_logins'] ) {
			echo '<h3>' . esc_html__( 'Network super admins (site_admins option)', 'hidden-admin-detector' ) . '</h3>';
			echo '<p>' . esc_html( implode( ', ', array_map( 'strval', $scan['super_admin_logins'] ) ) ) . '</p>';
			echo '<p>' . esc_html__( 'Every name here has full control of the whole network. Anyone you do not recognise is a critical finding.', 'hidden-admin-detector' ) . '</p>';
		}

		// --- Section: Hidden admins / full roster ---------------------------
		echo '<h2>' . esc_html__( 'Administrator roster (from the database)', 'hidden-admin-detector' ) . '</h2>';
		if ( $hidden_admins ) {
			echo '<p><strong>' . esc_html(
				sprintf(
					/* translators: %d: hidden admin count. */
					__( '%d administrator account(s) exist in the database but are HIDDEN from the normal user list. Unless you hid them yourself, treat this as a compromise.', 'hidden-admin-detector' ),
					count( $hidden_admins )
				)
			) . '</strong></p>';
		}
		echo '<table class="widefat striped"><thead><tr>';
		echo '<th>' . esc_html__( 'Username', 'hidden-admin-detector' ) . '</th>';
		echo '<th>' . esc_html__( 'Email', 'hidden-admin-detector' ) . '</th>';
		echo '<th>' . esc_html__( 'Registered', 'hidden-admin-detector' ) . '</th>';
		echo '<th>' . esc_html__( 'Flags', 'hidden-admin-detector' ) . '</th>';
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
			echo '<tr><td colspan="4">' . esc_html__( 'No administrator accounts found in the database (unexpected — check your database connection).', 'hidden-admin-detector' ) . '</td></tr>';
		}
		echo '</tbody></table>';

		// --- Section: mu-plugins & drop-ins ---------------------------------
		echo '<h2>' . esc_html__( 'Must-use plugins & drop-ins', 'hidden-admin-detector' ) . '</h2>';
		if ( $scan['ioc_mu_hits'] ) {
			echo '<p><strong>' . esc_html__( 'CRITICAL — files matching the December 2026 attack pattern were found in mu-plugins:', 'hidden-admin-detector' ) . '</strong></p>';
			echo '<ul style="list-style:disc;margin-left:20px;">';
			foreach ( $scan['ioc_mu_hits'] as $hit ) {
				echo '<li><code>' . esc_html( $hit['file'] ) . '</code></li>';
			}
			echo '</ul>';
		}
		if ( $scan['mu_plugins'] ) {
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'mu-plugin file', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Modified', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Assessment', 'hidden-admin-detector' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['mu_plugins'] as $mu ) {
				echo '<tr><td><code>' . esc_html( $mu['file'] ) . '</code></td><td>' . esc_html( self::format_time( (int) $mu['modified'] ) ) . '</td><td>' .
					( $mu['ioc_match']
						? '<strong>' . esc_html__( 'MATCHES ATTACK PATTERN — remove and investigate', 'hidden-admin-detector' ) . '</strong>'
						: esc_html__( 'Not a known attack file — review it if you do not recognise it', 'hidden-admin-detector' ) ) .
					'</td></tr>';
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No must-use plugins found. (Normal for many sites.)', 'hidden-admin-detector' ) . '</p>';
		}

		if ( $scan['dropins'] ) {
			echo '<h3>' . esc_html__( 'Drop-ins present in wp-content', 'hidden-admin-detector' ) . '</h3>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Drop-in', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Modified', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Usually installed by', 'hidden-admin-detector' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['dropins'] as $dropin ) {
				echo '<tr><td><code>' . esc_html( $dropin['file'] ) . '</code></td><td>' . esc_html( self::format_time( (int) $dropin['modified'] ) ) . '</td><td>' . esc_html( $dropin['known'] ) . '</td></tr>';
			}
			echo '</tbody></table>';
			echo '<p>' . esc_html__( 'Drop-ins run outside the plugin system. Any drop-in you did not install (or that changed recently without an update) deserves a manual review.', 'hidden-admin-detector' ) . '</p>';
		}

		// --- Section: Plugins ------------------------------------------------
		echo '<h2>' . esc_html__( 'Plugins', 'hidden-admin-detector' ) . '</h2>';
		if ( $scan['fake_plugins'] ) {
			foreach ( $scan['fake_plugins'] as $fake ) {
				echo '<p><strong>' . esc_html(
					sprintf(
						/* translators: %s: plugin file. */
						__( 'CRITICAL: a plugin calling itself "WP Object Cache Extension" is installed (%s). That name belongs to the December 2026 attack — the real WordPress core feature needs no such plugin. Remove it and investigate.', 'hidden-admin-detector' ),
						$fake['file']
					)
				) . '</strong></p>';
			}
		}
		if ( $scan['affected_plugins'] ) {
			echo '<p><strong>' . esc_html__( 'These plugins are within the scope of the poisoned notification-feed attack and are at or below the vulnerable versions. Update them immediately (or remove them):', 'hidden-admin-detector' ) . '</strong></p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Plugin', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Installed', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Vulnerable up to', 'hidden-admin-detector' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['affected_plugins'] as $affected ) {
				echo '<tr><td>' . esc_html( $affected['name'] ) . '</td><td>' . esc_html( $affected['installed'] ) . '</td><td>' . esc_html( $affected['vulnerable'] ) . '</td></tr>';
			}
			echo '</tbody></table>';
		}
		if ( $scan['active_issues'] ) {
			echo '<p><strong>' . esc_html__( 'Active-plugin inconsistencies (critical):', 'hidden-admin-detector' ) . '</strong></p>';
			echo '<ul style="list-style:disc;margin-left:20px;">';
			foreach ( $scan['active_issues'] as $issue ) {
				echo '<li><code>' . esc_html( $issue['file'] ) . '</code> — ' . esc_html( $issue['problem'] ) . '</li>';
			}
			echo '</ul>';
		}
		if ( ! $scan['fake_plugins'] && ! $scan['affected_plugins'] && ! $scan['active_issues'] ) {
			echo '<p>' . esc_html__( 'No fake, vulnerable-scope or hidden active plugins detected.', 'hidden-admin-detector' ) . '</p>';
		}

		// --- Section: Settings risks -----------------------------------------
		$s = $scan['settings'];
		echo '<h2>' . esc_html__( 'Settings risks', 'hidden-admin-detector' ) . '</h2>';
		echo '<table class="widefat striped" style="max-width:820px;"><tbody>';
		echo '<tr><th>' . esc_html__( 'Anyone can register (users_can_register)', 'hidden-admin-detector' ) . '</th><td>' . esc_html( $s['users_can_register'] ? __( 'ON', 'hidden-admin-detector' ) : __( 'OFF', 'hidden-admin-detector' ) ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Default role for new users', 'hidden-admin-detector' ) . '</th><td>' . esc_html( $s['default_role'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Administration email address', 'hidden-admin-detector' ) . '</th><td>' . esc_html( $s['admin_email'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Pending admin email change', 'hidden-admin-detector' ) . '</th><td>' . esc_html( '' !== $s['new_admin_email'] ? $s['new_admin_email'] : '—' ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Site URL (siteurl)', 'hidden-admin-detector' ) . '</th><td>' . esc_html( $s['siteurl'] ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Home URL (home)', 'hidden-admin-detector' ) . '</th><td>' . esc_html( $s['home'] ) . '</td></tr>';
		echo '</tbody></table>';
		if ( $s['users_can_register'] && 'administrator' === $s['default_role'] ) {
			echo '<p><strong>' . esc_html__( 'CRITICAL: registration is open AND new users become administrators by default. Anyone on the internet can register and own this site. Turn off registration or change the default role now (Settings → General).', 'hidden-admin-detector' ) . '</strong></p>';
		} elseif ( 'administrator' === $s['default_role'] ) {
			echo '<p><strong>' . esc_html__( 'Warning: the default role for new users is Administrator. Unless registration is fully closed and controlled, this is a standing backdoor setting.', 'hidden-admin-detector' ) . '</strong></p>';
		}
		if ( '' !== $s['new_admin_email'] ) {
			echo '<p>' . esc_html__( 'Note: an admin-email change is pending confirmation. If you did not request it, cancel it in Settings → General — a changed admin email is a common account-takeover step.', 'hidden-admin-detector' ) . '</p>';
		}
		if ( $s['siteurl'] !== $s['home'] ) {
			echo '<p>' . esc_html__( 'Note: Site URL and Home URL differ. That can be legitimate (WordPress in its own directory), but verify both point where you expect — URL changes are another takeover signal.', 'hidden-admin-detector' ) . '</p>';
		}

		// --- Section: Application passwords ----------------------------------
		echo '<h2>' . esc_html__( 'Application passwords (administrators)', 'hidden-admin-detector' ) . '</h2>';
		if ( $scan['app_passwords'] ) {
			echo '<p>' . esc_html__( 'Application passwords let an account authenticate to the REST API / XML-RPC without the real password, and they survive password changes. They are a known persistence method — revoke any you do not recognise (Users → Profile).', 'hidden-admin-detector' ) . '</p>';
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Admin', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'App password name', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Created', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Flags', 'hidden-admin-detector' ) . '</th></tr></thead><tbody>';
			foreach ( $scan['app_passwords'] as $entry ) {
				foreach ( $entry['items'] as $item ) {
					echo '<tr><td>' . esc_html( $entry['login'] ) . '</td><td>' . esc_html( $item['name'] ) . '</td><td>' . esc_html( self::format_time( (int) $item['created'] ) ) . '</td><td>' . ( $item['is_new'] ? esc_html__( 'Created in the last 30 days', 'hidden-admin-detector' ) : '—' ) . '</td></tr>';
				}
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No administrator account holds an application password.', 'hidden-admin-detector' ) . '</p>';
		}

		// --- Section: Event log + alert settings ------------------------------
		echo '<h2>' . esc_html__( 'Event log', 'hidden-admin-detector' ) . '</h2>';
		$log = get_option( 'had_event_log', array() );
		if ( is_array( $log ) && $log ) {
			echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'When', 'hidden-admin-detector' ) . '</th><th>' . esc_html__( 'Event', 'hidden-admin-detector' ) . '</th></tr></thead><tbody>';
			foreach ( $log as $event ) {
				echo '<tr><td style="white-space:nowrap;">' . esc_html( self::format_time( isset( $event['time'] ) ? (int) $event['time'] : 0 ) ) . '</td><td>' . esc_html( isset( $event['message'] ) ? (string) $event['message'] : '' ) . '</td></tr>';
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No events logged yet. New administrator accounts, promotions and admin password changes will appear here.', 'hidden-admin-detector' ) . '</p>';
		}

		if ( get_option( 'had_unreviewed_alert', 0 ) ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:10px;">';
			wp_nonce_field( 'had_mark_reviewed' );
			echo '<input type="hidden" name="action" value="had_mark_reviewed" />';
			echo '<button type="submit" class="button">' . esc_html__( 'Mark all alerts as reviewed', 'hidden-admin-detector' ) . '</button>';
			echo '</form>';
		}

		echo '<h3>' . esc_html__( 'Alert settings', 'hidden-admin-detector' ) . '</h3>';
		echo '<form method="post" action="options.php">';
		settings_fields( 'had_settings' );
		echo '<table class="form-table"><tbody>';
		echo '<tr><th scope="row">' . esc_html__( 'Email alerts', 'hidden-admin-detector' ) . '</th><td><label><input type="checkbox" name="had_alerts_enabled" value="1" ' . checked( 1, (int) get_option( 'had_alerts_enabled', 1 ), false ) . ' /> ' . esc_html__( 'Email me when a new administrator appears or an account is promoted', 'hidden-admin-detector' ) . '</label></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Alert recipient', 'hidden-admin-detector' ) . '</th><td><input type="email" class="regular-text" name="had_alert_email" value="' . esc_attr( (string) get_option( 'had_alert_email', '' ) ) . '" placeholder="' . esc_attr( (string) get_option( 'admin_email' ) ) . '" /><p class="description">' . esc_html__( 'Leave empty to use the site admin email.', 'hidden-admin-detector' ) . '</p></td></tr>';
		echo '</tbody></table>';
		submit_button();
		echo '</form>';

		// --- What to do if compromised ---------------------------------------
		echo '<h2>' . esc_html__( 'What to do if you find something', 'hidden-admin-detector' ) . '</h2>';
		echo '<ol style="list-style:decimal;margin-left:20px;">';
		echo '<li>' . esc_html__( 'Delete administrator accounts you do not recognise (Users → All Users — if an account is hidden there, remove it from the database or with WP-CLI: wp user delete <id>).', 'hidden-admin-detector' ) . '</li>';
		echo '<li>' . esc_html__( 'Delete any mu-plugin file you did not install, especially files matching the attack pattern listed above.', 'hidden-admin-detector' ) . '</li>';
		echo '<li>' . esc_html__( 'Remove the fake "WP Object Cache Extension" plugin if present, and update or remove the vulnerable ExtendThemes plugins.', 'hidden-admin-detector' ) . '</li>';
		echo '<li>' . esc_html__( 'Revoke application passwords you do not recognise, and check drop-ins for recent unexpected changes.', 'hidden-admin-detector' ) . '</li>';
		echo '<li>' . esc_html__( 'Reset every administrator password and force-logout all sessions (change the security keys/salts in wp-config.php), then rotate API keys and other secrets.', 'hidden-admin-detector' ) . '</li>';
		echo '<li>' . esc_html__( 'Read the disclosure and consider a full malware scan with a dedicated security plugin or professional help — this detector finds account and persistence anomalies, it is not a full malware scanner.', 'hidden-admin-detector' ) . '</li>';
		echo '</ol>';
		echo '<p><a href="https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html" target="_blank" rel="noopener noreferrer">' . esc_html__( 'The Hacker News: Hackers Poison WordPress Plugin Notification Feeds to Plant Hidden Admin Accounts', 'hidden-admin-detector' ) . '</a></p>';

		echo '</div>'; // .wrap
	}
}

Hidden_Admin_Detector::init();

register_activation_hook( HAD_PLUGIN_FILE, array( 'Hidden_Admin_Detector', 'activate' ) );
register_uninstall_hook( HAD_PLUGIN_FILE, array( 'Hidden_Admin_Detector', 'uninstall' ) );
