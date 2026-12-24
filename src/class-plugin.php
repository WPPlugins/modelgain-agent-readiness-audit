<?php
/**
 * Main plugin service.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Main plugin coordinator.
 */
final class Plugin {
	/**
	 * Singleton instance.
	 *
	 * @var Plugin|null
	 */
	private static ?Plugin $instance = null;

	/**
	 * Get the plugin instance.
	 *
	 * @return Plugin
	 */
	public static function instance(): Plugin {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Register plugin hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		$storage     = new Storage();
		$exporter    = new Exporter();
		$scorecard   = new Scorecard();
		$collector   = new Fact_Collector( new HTML_Analyzer(), new Ability_Analyzer() );
		$engine      = new Audit_Engine( $collector, new Rule_Evaluator(), new Scoring(), $storage );
		$admin       = new Admin_Page( $engine, $storage, $exporter, $scorecard );
		$site_health = new Site_Health( $storage );
		$cli         = new CLI_Command( $engine, $exporter );
		$abilities   = new Abilities( $engine, $storage );

		$admin->register();
		$site_health->register();
		$cli->register();
		$abilities->register();
	}

	/**
	 * Prevent direct construction.
	 */
	private function __construct() {}
}
