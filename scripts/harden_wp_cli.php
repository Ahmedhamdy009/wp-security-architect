<?php
/**
 * wp-security-architect: Read-Only WP-CLI Server Auditor
 *
 * Run via:
 *   wp eval-file scripts/harden_wp_cli.php
 *
 * Performs read-only checks on WordPress configuration, admin accounts,
 * plugins/themes hygiene, backup archives, and PHP files in uploads/.
 * Does NOT modify files, options, or database rows.
 */

if ( ! defined( 'ABSPATH' ) ) {
	fwrite( STDERR, "Run this script inside WordPress using: wp eval-file scripts/harden_wp_cli.php\n" );
	exit( 1 );
}

$findings = array();

$add = function ( $priority, $status, $title, $detail ) use ( &$findings ) {
	$findings[] = array(
		'priority' => $priority,
		'status'   => $status,
		'title'    => $title,
		'detail'   => $detail,
	);
};

// 1. Core version & constants
$wp_version = get_bloginfo( 'version' );
$add( 'INFO', 'INFO', 'WordPress Version', $wp_version );

$disallow_edit = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
$add( 'P2', $disallow_edit ? 'PASS' : 'WARN', 'DISALLOW_FILE_EDIT', $disallow_edit ? 'Enabled' : 'Disabled in wp-config.php' );

$debug_display = defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY;
$add( 'P2', $debug_display ? 'WARN' : 'PASS', 'WP_DEBUG_DISPLAY', $debug_display ? 'Enabled (may leak stack traces)' : 'Disabled' );

// 2. Administrator accounts
$admins = get_users( array( 'role' => 'administrator', 'fields' => array( 'user_login', 'user_email' ) ) );
$admin_logins = array_map( function ( $u ) { return $u->user_login; }, $admins );
$add( 'P2', count( $admins ) <= 2 ? 'PASS' : 'WARN', 'Administrator Count', count( $admins ) . ' (' . implode( ', ', $admin_logins ) . ')' );

// 3. Risky plugins check
if ( ! function_exists( 'get_plugins' ) ) {
	require_once ABSPATH . 'wp-admin/includes/plugin.php';
}
$all_plugins    = get_plugins();
$active_plugins = (array) get_option( 'active_plugins', array() );
$risky_slugs    = array( 'wp-file-manager', 'file-manager-advanced', 'filester', 'ari-adminer', 'adminer' );
$found_active   = array();
$found_inactive = array();

foreach ( array_keys( $all_plugins ) as $file ) {
	$slug = strtolower( strtok( $file, '/' ) );
	if ( in_array( $slug, $risky_slugs, true ) ) {
		if ( in_array( $file, $active_plugins, true ) ) {
			$found_active[] = $slug;
		} else {
			$found_inactive[] = $slug;
		}
	}
}

if ( ! empty( $found_active ) ) {
	$add( 'P1', 'FAIL', 'Active Risky Plugins', implode( ', ', $found_active ) );
} elseif ( ! empty( $found_inactive ) ) {
	$add( 'P2', 'WARN', 'Inactive Risky Plugins', implode( ', ', $found_inactive ) . ' (delete when unused)' );
} else {
	$add( 'P1', 'PASS', 'Risky File-Manager Plugins', 'None detected' );
}

// 4. PHP files inside wp-content/uploads
$upload_dir = wp_upload_dir();
$base_dir   = isset( $upload_dir['basedir'] ) ? $upload_dir['basedir'] : '';
$php_in_uploads = array();

if ( $base_dir && is_dir( $base_dir ) ) {
	$it = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator( $base_dir, FilesystemIterator::SKIP_DOTS )
	);
	foreach ( $it as $file ) {
		if ( $file->isFile() && preg_match( '/\.php[0-9]?$/i', $file->getFilename() ) ) {
			$php_in_uploads[] = $file->getPathname();
			if ( count( $php_in_uploads ) >= 20 ) {
				break;
			}
		}
	}
}

$add(
	'P1',
	empty( $php_in_uploads ) ? 'PASS' : 'FAIL',
	'PHP Files in uploads/',
	empty( $php_in_uploads ) ? 'None found' : count( $php_in_uploads ) . '+ found (first: ' . basename( $php_in_uploads[0] ) . ')'
);

// 5. Public backup directories check
$backup_dirs = array(
	WP_CONTENT_DIR . '/ai1wm-backups',
	WP_CONTENT_DIR . '/updraft',
	WP_CONTENT_DIR . '/backups',
);
$backup_hits = array();
foreach ( $backup_dirs as $dir ) {
	if ( is_dir( $dir ) ) {
		$files = glob( $dir . '/*.{zip,wpress,sql,gz,tar}', GLOB_BRACE );
		if ( ! empty( $files ) ) {
			$backup_hits[] = basename( $dir ) . ' (' . count( $files ) . ' archive(s))';
		}
	}
}

$add(
	'P2',
	empty( $backup_hits ) ? 'PASS' : 'WARN',
	'On-Disk Backup Archives',
	empty( $backup_hits ) ? 'None in standard public folders' : implode( ', ', $backup_hits ) . ' (verify directory access is blocked)'
);

// Output summary
echo "\n=== wp-security-architect: WP-CLI Read-Only Audit ===\n";
foreach ( $findings as $f ) {
	echo sprintf( "[%s] %-4s | %s: %s\n", $f['priority'], $f['status'], $f['title'], $f['detail'] );
}
echo "\n";
