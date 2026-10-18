<?php
/**
 * Audit orchestration.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Runs collection, evaluation, scoring, comparison, and persistence.
 */
final class Audit_Engine {
	/**
	 * Fact collector.
	 *
	 * @var Fact_Collector
	 */
	private Fact_Collector $collector;

	/**
	 * Rule evaluator.
	 *
	 * @var Rule_Evaluator
	 */
	private Rule_Evaluator $evaluator;

	/**
	 * Scoring service.
	 *
	 * @var Scoring
	 */
	private Scoring $scoring;

	/**
	 * Storage service.
	 *
	 * @var Storage
	 */
	private Storage $storage;

	/**
	 * Constructor.
	 *
	 * @param Fact_Collector $collector Fact collector.
	 * @param Rule_Evaluator $evaluator Rule evaluator.
	 * @param Scoring        $scoring   Scoring.
	 * @param Storage        $storage   Storage.
	 */
	public function __construct( Fact_Collector $collector, Rule_Evaluator $evaluator, Scoring $scoring, Storage $storage ) {
		$this->collector = $collector;
		$this->evaluator = $evaluator;
		$this->scoring   = $scoring;
		$this->storage   = $storage;
	}

	/**
	 * Run a complete audit.
	 *
	 * @param string $profile read|act|manage.
	 * @return array<string,mixed>
	 */
	public function run( string $profile ): array {
		$profile  = $this->normalize_profile( $profile );
		$previous = $this->storage->previous_summary( $profile );
		$facts    = $this->collector->collect();
		$findings = $this->evaluator->evaluate( $facts, $profile );
		$score    = $this->scoring->score( $findings, $profile );

		$report = array(
			'schema_version'  => '1.0',
			'ruleset_version' => Rule_Evaluator::RULESET_VERSION,
			'plugin_version'  => MODELGAIN_AGENT_READINESS_AUDIT_VERSION,
			'generated_at'    => gmdate( 'c' ),
			'profile'         => $profile,
			'site'            => isset( $facts['site'] ) && is_array( $facts['site'] ) ? $facts['site'] : array(),
			'score'           => $score,
			'comparison'      => $this->comparison( $score, $previous ),
			'findings'        => $findings,
		);

		/**
		 * Filters the final report before persistence.
		 *
		 * @param array<string,mixed> $report Report.
		 * @param array<string,mixed> $facts  Facts.
		 */
		$report = (array) apply_filters( 'modelgain_agent_readiness_report', $report, $facts );
		$this->storage->save( $report );
		do_action( 'modelgain_agent_readiness_audit_completed', $report );
		return $report;
	}

	/**
	 * Normalize profile.
	 *
	 * @param string $profile Profile.
	 * @return string
	 */
	public function normalize_profile( string $profile ): string {
		return in_array( $profile, array( 'read', 'act', 'manage' ), true ) ? $profile : 'read';
	}

	/**
	 * Build current-vs-previous summary.
	 *
	 * @param array<string,mixed>      $score Current score.
	 * @param array<string,mixed>|null $previous Previous summary.
	 * @return array<string,mixed>|null
	 */
	private function comparison( array $score, ?array $previous ): ?array {
		if ( null === $previous ) {
			return null;
		}
		$current_overall  = $score['overall'] ?? null;
		$previous_overall = $previous['overall'] ?? null;
		return array(
			'previous_generated_at' => (string) ( $previous['generated_at'] ?? '' ),
			'previous_overall'      => $previous_overall,
			'overall_delta'         => is_numeric( $current_overall ) && is_numeric( $previous_overall ) ? (int) $current_overall - (int) $previous_overall : null,
			'previous_confidence'   => (int) ( $previous['confidence'] ?? 0 ),
			'confidence_delta'      => (int) ( $score['confidence'] ?? 0 ) - (int) ( $previous['confidence'] ?? 0 ),
		);
	}
}
