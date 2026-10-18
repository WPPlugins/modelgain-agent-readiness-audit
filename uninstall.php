<?php
/**
 * Uninstall handler for ModelGain Agent Readiness Audit.
 *
 * @package ModelGainAgentReadinessAudit
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$modelgain_ara_delete_options = static function (): void {
	delete_option( 'modelgain_ara_latest_report' );
	delete_option( 'modelgain_ara_history' );
};

if ( is_multisite() ) {
	$modelgain_ara_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $modelgain_ara_site_ids as $modelgain_ara_site_id ) {
		switch_to_blog( (int) $modelgain_ara_site_id );
		$modelgain_ara_delete_options();
		restore_current_blog();
	}
} else {
	$modelgain_ara_delete_options();
}
