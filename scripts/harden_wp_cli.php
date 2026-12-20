<?php
/**
 * wp-security-architect v1.4.0: Read-Only WP-CLI Server Auditor
 *
 * Run via:
 *   wp eval-file scripts/harden_wp_cli.php
 *   wp eval-file scripts/harden_wp_cli.php -- --report=json
 *
 * Performs read-only checks on WordPress configuration, file permissions,
 * admin accounts, plugins/themes hygiene, backup archives, PHP files in
 * uploads/, and optional LMS/WooCommerce security flags when active.
 * Does not modify existing files, options or rows; creates nothing.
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

if ( class_exists( 'WP_CLI' ) ) {
	$cs = WP_CLI::runcommand( 'core verify-checksums', array( 'return' => 'all', 'exit_error' => false ) );
	$pcs = WP_CLI::runcommand( 'plugin verify-checksums --all', array( 'return' => 'all', 'exit_error' => false ) );
	$cs_ok  = isset( $cs->return_code ) && 0 === (int) $cs->return_code;
	$pcs_ok = isset( $pcs->return_code ) && 0 === (int) $pcs->return_code;
	if ( $cs_ok && $pcs_ok ) {
		$add( 'P1', 'PASS', 'core_checksums', 'WordPress core and plugin checksums verified' );
	} else {
		$first_line = trim( strtok( (string) ( $cs_ok ? ( $pcs->stderr ?? $pcs->stdout ?? '' ) : ( $cs->stderr ?? $cs->stdout ?? '' ) ), "\n" ) );
		$add( 'P1', 'WARN', 'core_checksums', 'Checksum mismatch or unavailable: ' . ( $first_line ? $first_line : 'review manually' ) );
	}
}

$disallow_edit = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
$add( 'P2', $disallow_edit ? 'PASS' : 'WARN', 'DISALLOW_FILE_EDIT', $disallow_edit ? 'Enabled' : 'Disabled in wp-config.php' );

$wp_debug      = defined( 'WP_DEBUG' ) && WP_DEBUG;
$debug_display = defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY;
if ( $wp_debug && $debug_display ) {
	$add( 'P2', 'WARN', 'WP_DEBUG_DISPLAY', 'WP_DEBUG and WP_DEBUG_DISPLAY are both enabled (may leak stack traces)' );
} elseif ( ! $wp_debug && $debug_display ) {
	$add( 'P2', 'PASS', 'WP_DEBUG_DISPLAY', 'WP_DEBUG is false (set WP_DEBUG_DISPLAY false explicitly for defense in depth)' );
} else {
	$add( 'P2', 'PASS', 'WP_DEBUG_DISPLAY', 'Disabled' );
}

$wp_config_path = ABSPATH . 'wp-config.php';
if ( ! file_exists( $wp_config_path ) ) {
	$wp_config_path = dirname( ABSPATH ) . '/wp-config.php';
}
if ( file_exists( $wp_config_path ) ) {
	$perms = substr( sprintf( '%o', fileperms( $wp_config_path ) ), -3 );
	$world_readable = ( intval( substr( $perms, -1 ) ) >= 4 );
	$add(
		'P2',
		$world_readable ? 'WARN' : 'PASS',
		'wp-config.php Permissions',
		$world_readable ? "$perms (world-readable; recommend 640 or 600)" : "$perms (restricted)"
	);
}

// 2. Administrator accounts (count only — never print usernames or emails)
$admins = get_users( array( 'role' => 'administrator', 'fields' => array( 'ID' ) ) );
$add( 'P2', count( $admins ) <= 2 ? 'PASS' : 'WARN', 'Administrator Count', count( $admins ) . ' administrator account(s)' );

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

// 4. PHP files inside wp-content/uploads (create_dir=false to stay strictly read-only)
$upload_dir = wp_upload_dir( null, false );
$base_dir   = isset( $upload_dir['basedir'] ) ? $upload_dir['basedir'] : '';
$php_in_uploads = array();

if ( ! $base_dir || ! is_dir( $base_dir ) ) {
	$add( 'INFO', 'INFO', 'PHP Files in uploads/', 'uploads directory missing (skipped)' );
} else {
	$total_hits = 0;
	try {
		$it = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator( $base_dir, FilesystemIterator::SKIP_DOTS ),
			RecursiveIteratorIterator::SELF_FIRST,
			RecursiveIteratorIterator::CATCH_GET_CHILD
		);
		foreach ( $it as $file ) {
			if ( $file->isFile() && preg_match( '/\.(php|phtml|phar|php[0-9])$/i', $file->getFilename() ) ) {
				$total_hits++;
				if ( count( $php_in_uploads ) < 200 ) {
					$php_in_uploads[] = basename( $file->getPathname() );
				}
			}
		}
		$preview = implode( ', ', array_slice( $php_in_uploads, 0, 20 ) );
		$add(
			'P1',
			0 === $total_hits ? 'PASS' : 'FAIL',
			'PHP Files in uploads/',
			0 === $total_hits ? 'None found' : $total_hits . ' found (first: ' . $preview . ')'
		);
	} catch ( UnexpectedValueException $e ) {
		$add( 'P2', 'WARN', 'PHP Files in uploads/', 'Could not fully traverse uploads directory: ' . $e->getMessage() );
	}
}

// 5. Public backup directories check (avoid GLOB_BRACE for musl/Alpine portability)
$backup_dirs = array(
	WP_CONTENT_DIR . '/ai1wm-backups',
	WP_CONTENT_DIR . '/updraft',
	WP_CONTENT_DIR . '/wpvividbackups',
	WP_CONTENT_DIR . '/backups',
);
$backup_exts = array( 'zip', 'wpress', 'sql', 'gz', 'tar' );
$backup_hits = array();
foreach ( $backup_dirs as $dir ) {
	if ( is_dir( $dir ) ) {
		$files = array();
		foreach ( $backup_exts as $ext ) {
			$matched = glob( $dir . '/*.' . $ext );
			if ( is_array( $matched ) ) {
				$files = array_merge( $files, $matched );
			}
		}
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

// 6. Optional LMS / E-Commerce security snapshot (runs only when active)
if ( get_option( 'tutor_option' ) !== false ) {
	$tutor_opt = (array) get_option( 'tutor_option', array() );
	$pub_prof  = isset( $tutor_opt['enable_public_profile'] ) ? $tutor_opt['enable_public_profile'] : 'unset';
	$add( 'P3', ( 'off' === $pub_prof || empty( $pub_prof ) ) ? 'PASS' : 'INFO', 'LMS Public Profiles (Tutor LMS)', "enable_public_profile=$pub_prof" );
	$inst_reg  = isset( $tutor_opt['enable_become_instructor_btn'] ) ? $tutor_opt['enable_become_instructor_btn'] : 'unset';
	$add( 'P2', ( 'off' === $inst_reg || empty( $inst_reg ) ) ? 'PASS' : 'INFO', 'LMS Instructor Self-Signup', "enable_become_instructor_btn=$inst_reg" );
}

if ( class_exists( 'WooCommerce' ) ) {
	$guest_co = get_option( 'woocommerce_enable_guest_checkout', 'unset' );
	$add( 'P3', 'INFO', 'WooCommerce Guest Checkout', "woocommerce_enable_guest_checkout=$guest_co" );
}

$default_role = get_option( 'default_role', 'subscriber' );
$add( 'P1', ( 'subscriber' === $default_role || 'customer' === $default_role ) ? 'PASS' : 'WARN', 'Default User Role', $default_role );

// Output summary (supports optional -- --report=json)
$cli_args = isset( $args ) && is_array( $args ) ? $args : array();
$want_json = in_array( '--report=json', $cli_args, true );

if ( $want_json ) {
	echo wp_json_encode( array( 'findings' => $findings ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n";
} else {
	echo "\n=== wp-security-architect: WP-CLI Read-Only Audit ===\n";
	foreach ( $findings as $f ) {
		echo sprintf( "[%s] %-4s | %s: %s\n", $f['priority'], $f['status'], $f['title'], $f['detail'] );
	}
	echo "\n";
}

$has_p1_fail = false;
$has_fail    = false;
foreach ( $findings as $f ) {
	if ( 'FAIL' === $f['status'] ) {
		$has_fail = true;
		if ( 'P1' === $f['priority'] ) {
			$has_p1_fail = true;
		}
	}
}
if ( $has_p1_fail ) {
	exit( 2 );
}
if ( $has_fail ) {
	exit( 1 );
}
exit( 0 );
