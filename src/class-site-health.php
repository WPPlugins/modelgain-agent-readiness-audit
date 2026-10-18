<?php
/**
 * WordPress Site Health integration.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Surfaces the stored result without triggering network probes.
 */
final class Site_Health {
	/**
	 * Storage.
	 *
	 * @var Storage
	 */
	private Storage $storage;

	/**
	 * Constructor.
	 *
	 * @param Storage $storage Storage.
	 */
	public function __construct( Storage $storage ) {
		$this->storage = $storage;
	}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_filter( 'site_status_tests', array( $this, 'tests' ) );
	}

	/**
	 * Register a direct Site Health test.
	 *
	 * @param array<string,mixed> $tests Existing tests.
	 * @return array<string,mixed>
	 */
	public function tests( array $tests ): array {
		if ( ! isset( $tests['direct'] ) || ! is_array( $tests['direct'] ) ) {
			$tests['direct'] = array();
		}
		$tests['direct']['modelgain_agent_readiness'] = array(
			'label' => __( 'Agent readiness summary', 'modelgain-agent-readiness-audit' ),
			'test'  => array( $this, 'result' ),
		);
		return $tests;
	}

	/**
	 * Return stored Site Health result.
	 *
	 * @return array<string,mixed>
	 */
	public function result(): array {
		$report = $this->storage->latest();
		if ( ! is_array( $report ) ) {
			return array(
				'label'       => __( 'Agent readiness has not been audited yet', 'modelgain-agent-readiness-audit' ),
				'status'      => 'recommended',
				'badge'       => array(
					'label' => __( 'Agent readiness', 'modelgain-agent-readiness-audit' ),
					'color' => 'blue',
				),
				'description' => '<p>' . esc_html__( 'Run the local Agent Readiness Audit to create an evidence-based baseline. Site Health does not run the network audit automatically.', 'modelgain-agent-readiness-audit' ) . '</p>',
				'actions'     => '<p><a href="' . esc_url( admin_url( 'tools.php?page=modelgain-agent-readiness' ) ) . '">' . esc_html__( 'Open Agent Readiness Audit', 'modelgain-agent-readiness-audit' ) . '</a></p>',
				'test'        => 'modelgain_agent_readiness',
			);
		}

		$score   = isset( $report['score'] ) && is_array( $report['score'] ) ? $report['score'] : array();
		$highest = $this->highest_priority_unresolved( (array) ( $report['findings'] ?? array() ) );
		$status  = 'good';
		if ( is_array( $highest ) ) {
			$status = in_array( (string) ( $highest['severity'] ?? '' ), array( 'Critical', 'High' ), true ) && 'Fail' === (string) ( $highest['status'] ?? '' ) ? 'critical' : 'recommended';
		}
		$overall = $score['overall'] ?? null;
		$label   = null === $overall
			? __( 'Agent readiness has insufficient score evidence', 'modelgain-agent-readiness-audit' )
			/* translators: %d: readiness score from 0 to 100. */
			: sprintf( __( 'Agent readiness score is %d/100', 'modelgain-agent-readiness-audit' ), (int) $overall );
		$detail = is_array( $highest )
			? (string) ( $highest['id'] ?? '' ) . ': ' . (string) ( $highest['title'] ?? '' )
			: __( 'No unresolved scored finding was detected in the latest stored audit.', 'modelgain-agent-readiness-audit' );

		return array(
			'label'       => $label,
			'status'      => $status,
			'badge'       => array(
				'label' => __( 'Agent readiness', 'modelgain-agent-readiness-audit' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html( $detail ) . '</p>',
			'actions'     => '<p><a href="' . esc_url( admin_url( 'tools.php?page=modelgain-agent-readiness' ) ) . '">' . esc_html__( 'Review stored evidence', 'modelgain-agent-readiness-audit' ) . '</a></p>',
			'test'        => 'modelgain_agent_readiness',
		);
	}

	/**
	 * Return highest-priority unresolved finding.
	 *
	 * A concrete Fail is more actionable than an Unknown or Warning, then
	 * severity breaks ties. This mirrors the admin report ordering and avoids a
	 * Critical Unknown masking a proven High failure in Site Health.
	 *
	 * @param array<int,mixed> $findings Findings.
	 * @return array<string,mixed>|null
	 */
	private function highest_priority_unresolved( array $findings ): ?array {
		$status_order   = array(
			'Fail'    => 0,
			'Warning' => 1,
			'Unknown' => 2,
		);
		$severity_order = array(
			'Critical' => 0,
			'High'     => 1,
			'Medium'   => 2,
			'Low'      => 3,
			'Info'     => 4,
		);
		$best           = null;
		foreach ( $findings as $finding ) {
			if ( ! is_array( $finding ) || ! in_array( (string) ( $finding['status'] ?? '' ), array( 'Fail', 'Warning', 'Unknown' ), true ) ) {
				continue;
			}
			$current_priority = array(
				$status_order[ (string) ( $finding['status'] ?? 'Unknown' ) ] ?? 9,
				$severity_order[ (string) ( $finding['severity'] ?? 'Info' ) ] ?? 9,
			);
			$best_priority    = null === $best
				? array( 99, 99 )
				: array(
					$status_order[ (string) ( $best['status'] ?? 'Unknown' ) ] ?? 9,
					$severity_order[ (string) ( $best['severity'] ?? 'Info' ) ] ?? 9,
				);
			if ( $current_priority < $best_priority ) {
				$best = $finding;
			}
		}
		return $best;
	}
}
