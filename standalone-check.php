<?php
/**
 * Hidden Admin Check — standalone verification script.
 *
 * WHY THIS EXISTS
 * ---------------
 * The plugin runs INSIDE WordPress. On a truly compromised site the
 * attacker may control code that loads before, or filters, the plugin —
 * so "the plugin shows nothing" is not proof of a clean site. This
 * script is the out-of-band check: it does NOT load WordPress at all.
 * It parses wp-config.php for the database constants, connects with
 * mysqli directly, and prints the TRUE administrator roster plus a
 * database-trigger check.
 *
 * HOW TO RUN IT (command line — this is the intended use)
 * --------------------------------------------------------
 *   php standalone-check.php [/path/to/wp-config.php]
 *
 * The wp-config.php path argument is optional; by default the script
 * looks three directories above itself (the normal plugin location:
 * wp-content/plugins/hidden-admin-check/) and in the current
 * working directory.
 *
 * EXIT CODES
 * ----------
 *   0 — roster printed, no findings.
 *   1 — findings (database triggers touching the user tables).
 *   2 — could not run (wp-config not found, constants missing, or the
 *       database connection failed). "Could not run" is NOT "clean".
 *
 * DISTRIBUTION
 * ------------
 * This file is intentionally distributed via the plugin's GitHub
 * repository (https://github.com/himel2017/hidden-admin-check), NOT in
 * the WordPress.org plugin zip. It is a WordPress-free CLI tool: the
 * direct mysqli connection, fwrite() output and unescaped plain-text
 * printing that WordPress.org's automated Plugin Check flags are
 * correct and deliberate here, because this script's whole purpose is
 * to run where WordPress and its APIs cannot be trusted.
 *
 * WEB ACCESS
 * ----------
 * Do not leave this file web-accessible if you can avoid it: run it,
 * then delete it. As a safety net, when it is requested over HTTP it
 * refuses to run unless the server environment variable
 * HAD_STANDALONE_KEY is set AND the request passes the same value in
 * the `had_key` parameter. Without that, it dies immediately and
 * reveals nothing.
 *
 * @package HiddenAdminDetector
 */

// ---------------------------------------------------------------------
// Web-access guard: CLI is the intended environment.
// ---------------------------------------------------------------------
if ( 'cli' !== PHP_SAPI ) {
	$expected = getenv( 'HAD_STANDALONE_KEY' );
	$given    = isset( $_GET['had_key'] ) ? (string) $_GET['had_key'] : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Standalone script; the key IS the credential.
	if ( ! is_string( $expected ) || '' === $expected || '' === $given || ! hash_equals( $expected, $given ) ) {
		http_response_code( 403 );
		exit( 'Forbidden. This script is meant to be run from the command line: php standalone-check.php' );
	}
	header( 'Content-Type: text/plain; charset=utf-8' );
}

// ---------------------------------------------------------------------
// Locate and parse wp-config.php WITHOUT loading WordPress.
// ---------------------------------------------------------------------
$config_path = null;
if ( isset( $argv[1] ) && is_string( $argv[1] ) && is_file( $argv[1] ) ) {
	$config_path = $argv[1];
} else {
	$candidates = array(
		dirname( __DIR__, 3 ) . '/wp-config.php', // Normal plugin location.
		__DIR__ . '/wp-config.php',
		getcwd() . '/wp-config.php',
	);
	foreach ( $candidates as $candidate ) {
		if ( is_file( $candidate ) ) {
			$config_path = $candidate;
			break;
		}
	}
}

if ( null === $config_path ) {
	fwrite( STDERR, "ERROR: wp-config.php not found. Pass its path: php standalone-check.php /path/to/wp-config.php\n" );
	exit( 2 );
}

$config = file_get_contents( $config_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Standalone CLI tool, no WordPress loaded.
if ( false === $config ) {
	fwrite( STDERR, "ERROR: could not read {$config_path}\n" );
	exit( 2 );
}

/**
 * Extract a string constant defined with define() from wp-config text.
 *
 * @param string $source wp-config.php contents.
 * @param string $name   Constant name.
 * @return string|null
 */
function had_cfg_constant( $source, $name ) {
	$pattern = '/define\s*\(\s*([\'"])' . preg_quote( $name, '/' ) . '\1\s*,\s*([\'"])((?:\\\\.|(?!\2).)*)\2\s*\)/s';
	if ( preg_match( $pattern, $source, $m ) ) {
		return stripcslashes( $m[3] );
	}
	return null;
}

$db_name = had_cfg_constant( $config, 'DB_NAME' );
$db_user = had_cfg_constant( $config, 'DB_USER' );
$db_pass = had_cfg_constant( $config, 'DB_PASSWORD' );
$db_host = had_cfg_constant( $config, 'DB_HOST' );

$prefix = 'wp_';
if ( preg_match( '/\$table_prefix\s*=\s*([\'"])((?:\\\\.|(?!\1).)*)\1\s*;/', $config, $m ) ) {
	$prefix = stripcslashes( $m[2] );
}

if ( null === $db_name || null === $db_user || null === $db_host ) {
	fwrite( STDERR, "ERROR: DB_NAME / DB_USER / DB_HOST constants not found in {$config_path}\n" );
	exit( 2 );
}
if ( ! class_exists( 'mysqli' ) ) {
	fwrite( STDERR, "ERROR: the PHP mysqli extension is not available.\n" );
	exit( 2 );
}

// ---------------------------------------------------------------------
// Connect directly (host may be name, name:port, or name:/socket/path).
// ---------------------------------------------------------------------
mysqli_report( MYSQLI_REPORT_OFF );
$host   = $db_host;
$port   = null;
$socket = null;
if ( false !== strpos( $host, ':/' ) ) {
	$parts  = explode( ':', $host, 2 );
	$host   = $parts[0];
	$socket = $parts[1];
} elseif ( preg_match( '/^(.+):(\d+)$/', $host, $m ) ) {
	$host = $m[1];
	$port = (int) $m[2];
}

$conn = new mysqli( $host, $db_user, (string) $db_pass, $db_name, $port, $socket );
if ( $conn->connect_errno ) {
	fwrite( STDERR, 'ERROR: database connection failed: ' . $conn->connect_error . "\n" );
	exit( 2 );
}

$users_t = $prefix . 'users';
$meta_t  = $prefix . 'usermeta';
$cap_key = $prefix . 'capabilities';

echo "Hidden Admin Check — standalone check\n";
echo 'Config: ' . $config_path . "\n";
echo 'Table prefix: ' . $prefix . "\n\n";

// ---------------------------------------------------------------------
// The true administrator roster.
// ---------------------------------------------------------------------
$sql = "SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value AS caps
	 FROM `{$users_t}` AS u
	 INNER JOIN `{$meta_t}` AS m
	 ON m.user_id = u.ID AND m.meta_key = '" . $conn->real_escape_string( $cap_key ) . "'";

$result = $conn->query( $sql );
if ( ! $result ) {
	fwrite( STDERR, 'ERROR: roster query failed: ' . $conn->error . "\n" );
	exit( 2 );
}

$admins = array();
while ( $row = $result->fetch_assoc() ) {
	$caps = @unserialize( $row['caps'], array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- Reading WordPress's own serialized caps; classes disallowed.
	if ( is_array( $caps ) && ! empty( $caps['administrator'] ) ) {
		$admins[] = $row;
	}
}
$result->free();

echo 'TRUE ADMINISTRATOR ROSTER (' . count( $admins ) . " account(s))\n";
echo str_repeat( '-', 72 ) . "\n";
if ( ! $admins ) {
	echo "No administrator accounts found (unexpected — check the table prefix).\n";
}
foreach ( $admins as $admin ) {
	printf(
		"ID %-6s %-30s %-40s registered %s\n",
		$admin['ID'],
		$admin['user_login'],
		$admin['user_email'],
		$admin['user_registered']
	);
}

$count_result = $conn->query( "SELECT COUNT(ID) AS c FROM `{$users_t}`" );
if ( $count_result && ( $count_row = $count_result->fetch_assoc() ) ) {
	echo "\nTotal user accounts in the database: " . (int) $count_row['c'] . "\n";
	$count_result->free();
}

// ---------------------------------------------------------------------
// Database-trigger check: triggers touching the user tables can
// re-create a rogue admin after every cleanup.
// ---------------------------------------------------------------------
echo "\nDATABASE TRIGGER CHECK\n";
echo str_repeat( '-', 72 ) . "\n";

$findings = 0;
$triggers = $conn->query( 'SHOW TRIGGERS' );
if ( ! $triggers ) {
	echo 'Could not list triggers: ' . $conn->error . "\n";
	echo "Treat this check as NOT RUN, not as clean.\n";
	exit( 2 );
}
$trigger_count = 0;
while ( $row = $triggers->fetch_assoc() ) {
	$trigger_count++;
	$table = isset( $row['Table'] ) ? (string) $row['Table'] : '';
	$body  = isset( $row['Statement'] ) ? (string) $row['Statement'] : '';
	if ( $users_t === $table || $meta_t === $table
		|| false !== stripos( $body, $users_t )
		|| false !== stripos( $body, $meta_t )
	) {
		$findings++;
		printf(
			"FINDING: trigger '%s' (%s on %s) references the user tables.\n",
			isset( $row['Trigger'] ) ? $row['Trigger'] : '?',
			isset( $row['Event'] ) ? $row['Event'] : '?',
			'' !== $table ? $table : '?'
		);
	}
}
$triggers->free();

if ( 0 === $findings ) {
	echo "OK: {$trigger_count} trigger(s) exist, none reference the users/usermeta tables.\n";
} else {
	echo "\n{$findings} finding(s). Remove these triggers at the database level and investigate.\n";
}

$conn->close();
exit( $findings > 0 ? 1 : 0 );
