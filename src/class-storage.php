<?php
/**
 * Local report storage.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Stores the latest full report and five compact summaries.
 */
final class Storage {
	public const OPTION_LATEST  = 'modelgain_ara_latest_report';
	public const OPTION_HISTORY = 'modelgain_ara_history';

	/**
	 * Return the latest report.
	 *
	 * @return array<string,mixed>|null
	 */
	public function latest(): ?array {
		$value = get_option( self::OPTION_LATEST, null );
		return is_array( $value ) ? $value : null;
	}

	/**
	 * Return the most recent compact summary for a profile.
	 *
	 * @param string $profile Profile.
	 * @return array<string,mixed>|null
	 */
	public function previous_summary( string $profile ): ?array {
		$history = get_option( self::OPTION_HISTORY, array() );
		if ( ! is_array( $history ) ) {
			return null;
		}
		for ( $index = count( $history ) - 1; 0 <= $index; --$index ) {
			$item = $history[ $index ] ?? null;
			if ( is_array( $item ) && (string) ( $item['profile'] ?? '' ) === $profile ) {
				return $item;
			}
		}
		return null;
	}

	/**
	 * Save a report and append a compact history item.
	 *
	 * @param array<string,mixed> $report Report.
	 * @return void
	 */
	public function save( array $report ): void {
		update_option( self::OPTION_LATEST, $report, false );
		$history   = get_option( self::OPTION_HISTORY, array() );
		$history   = is_array( $history ) ? array_values( $history ) : array();
		$history[] = $this->summary( $report );

		/**
		 * Filters the compact history retention limit.
		 *
		 * @param int $limit History limit.
		 */
		$limit   = max( 1, min( 50, (int) apply_filters( 'modelgain_agent_readiness_history_limit', 5 ) ) );
		$history = array_slice( $history, -$limit );
		update_option( self::OPTION_HISTORY, $history, false );
	}

	/**
	 * Find a finding in the latest report.
	 *
	 * @param string $id Stable finding ID.
	 * @return array<string,mixed>|null
	 */
	public function finding( string $id ): ?array {
		$report = $this->latest();
		if ( ! is_array( $report ) || empty( $report['findings'] ) || ! is_array( $report['findings'] ) ) {
			return null;
		}
		foreach ( $report['findings'] as $finding ) {
			if ( is_array( $finding ) && (string) ( $finding['id'] ?? '' ) === $id ) {
				return $finding;
			}
		}
		return null;
	}

	/**
	 * Build a compact summary.
	 *
	 * @param array<string,mixed> $report Report.
	 * @return array<string,mixed>
	 */
	private function summary( array $report ): array {
		$score     = isset( $report['score'] ) && is_array( $report['score'] ) ? $report['score'] : array();
		$important = array();
		foreach ( (array) ( $report['findings'] ?? array() ) as $finding ) {
			if ( ! is_array( $finding ) || 'Fail' !== (string) ( $finding['status'] ?? '' ) || ! in_array( (string) ( $finding['severity'] ?? '' ), array( 'Critical', 'High' ), true ) ) {
				continue;
			}
			$important[] = (string) ( $finding['id'] ?? '' );
		}
		return array(
			'generated_at' => (string) ( $report['generated_at'] ?? '' ),
			'profile'      => (string) ( $report['profile'] ?? '' ),
			'overall'      => $score['overall'] ?? null,
			'confidence'   => (int) ( $score['confidence'] ?? 0 ),
			'domains'      => isset( $score['domains'] ) && is_array( $score['domains'] ) ? $score['domains'] : array(),
			'counts'       => isset( $score['counts'] ) && is_array( $score['counts'] ) ? $score['counts'] : array(),
			'important'    => array_values( array_filter( $important ) ),
		);
	}
}
