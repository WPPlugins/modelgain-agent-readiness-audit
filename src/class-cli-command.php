<?php
/**
 * WP-CLI integration.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Implements wp modelgain agent-readiness audit.
 */
final class CLI_Command {
	/**
	 * Audit engine.
	 *
	 * @var Audit_Engine
	 */
	private Audit_Engine $engine;

	/**
	 * Exporter.
	 *
	 * @var Exporter
	 */
	private Exporter $exporter;

	/**
	 * Constructor.
	 *
	 * @param Audit_Engine $engine Audit engine.
	 * @param Exporter     $exporter Exporter.
	 */
	public function __construct( Audit_Engine $engine, Exporter $exporter ) {
		$this->engine   = $engine;
		$this->exporter = $exporter;
	}

	/**
	 * Register the command when WP-CLI is present.
	 *
	 * @return void
	 */
	public function register(): void {
		if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) ) {
			\WP_CLI::add_command( 'modelgain agent-readiness', $this );
		}
	}

	/**
	 * Run an Agent Readiness Audit.
	 *
	 * ## OPTIONS
	 *
	 * [--profile=<profile>]
	 * : read, act, or manage. Default: read.
	 *
	 * [--format=<format>]
	 * : table, json, or markdown. Default: table.
	 *
	 * @param array<int,string>   $args Positional args.
	 * @param array<string,mixed> $assoc_args Associative args.
	 * @return void
	 */
	public function audit( array $args, array $assoc_args ): void {
		unset( $args );
		$profile = sanitize_key( (string) ( $assoc_args['profile'] ?? 'read' ) );
		if ( ! in_array( $profile, array( 'read', 'act', 'manage' ), true ) ) {
			\WP_CLI::error( 'Profile must be read, act, or manage.' );
		}
		$format = sanitize_key( (string) ( $assoc_args['format'] ?? 'table' ) );
		if ( ! in_array( $format, array( 'table', 'json', 'markdown' ), true ) ) {
			\WP_CLI::error( 'Format must be table, json, or markdown.' );
		}
		$report = $this->engine->run( $profile );
		if ( 'json' === $format ) {
			\WP_CLI::line( rtrim( $this->exporter->json( $report ) ) );
			return;
		}
		if ( 'markdown' === $format ) {
			\WP_CLI::line( rtrim( $this->exporter->markdown( $report ) ) );
			return;
		}

		$rows = array();
		foreach ( (array) ( $report['findings'] ?? array() ) as $finding ) {
			if ( ! is_array( $finding ) || 'Not Applicable' === (string) ( $finding['status'] ?? '' ) ) {
				continue;
			}
			$rows[] = array(
				'id'       => (string) ( $finding['id'] ?? '' ),
				'domain'   => (string) ( $finding['domain'] ?? '' ),
				'severity' => (string) ( $finding['severity'] ?? '' ),
				'status'   => (string) ( $finding['status'] ?? '' ),
				'title'    => (string) ( $finding['title'] ?? '' ),
			);
		}
		\WP_CLI\Utils\format_items( 'table', $rows, array( 'id', 'domain', 'severity', 'status', 'title' ) );
		$score   = isset( $report['score'] ) && is_array( $report['score'] ) ? $report['score'] : array();
		$overall = null === ( $score['overall'] ?? null ) ? 'N/A' : (string) $score['overall'] . '/100';
		\WP_CLI::line( 'Overall: ' . $overall . '; confidence: ' . (int) ( $score['confidence'] ?? 0 ) . '%' );
	}
}
