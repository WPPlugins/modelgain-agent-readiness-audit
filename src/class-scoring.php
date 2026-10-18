<?php
/**
 * Readiness and confidence scoring.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Applies domain weights, unknown handling, and safety caps.
 */
final class Scoring {
	/**
	 * Domain weights.
	 *
	 * @var array<string,int>
	 */
	private const DOMAIN_WEIGHTS = array(
		'Discoverability'     => 20,
		'Readability'         => 20,
		'Actionability'       => 25,
		'Safety & Governance' => 25,
		'Observability'       => 10,
	);

	/**
	 * Score findings.
	 *
	 * @param array<int,array<string,mixed>> $findings Findings.
	 * @param string                         $profile Profile.
	 * @return array<string,mixed>
	 */
	public function score( array $findings, string $profile ): array {
		$domain_scores = array();
		$weighted_sum  = 0.0;
		$weight_sum    = 0;
		$known         = 0;
		$unknown       = 0;
		$counts        = array(
			'Pass'           => 0,
			'Warning'        => 0,
			'Fail'           => 0,
			'Unknown'        => 0,
			'Not Applicable' => 0,
		);

		foreach ( $findings as $finding ) {
			$status = (string) ( $finding['status'] ?? 'Unknown' );
			if ( isset( $counts[ $status ] ) ) {
				++$counts[ $status ];
			}
		}

		foreach ( self::DOMAIN_WEIGHTS as $domain => $domain_weight ) {
			$points = 0.0;
			$items  = 0;
			foreach ( $findings as $finding ) {
				if ( (string) ( $finding['domain'] ?? '' ) !== $domain || 'Experimental' === (string) ( $finding['maturity'] ?? '' ) ) {
					continue;
				}
				$status = (string) ( $finding['status'] ?? 'Unknown' );
				if ( 'Not Applicable' === $status ) {
					continue;
				}
				if ( 'Unknown' === $status ) {
					++$unknown;
					continue;
				}
				++$known;
				++$items;
				$points += 'Pass' === $status ? 1.0 : ( 'Warning' === $status ? 0.5 : 0.0 );
			}

			if ( 0 === $items ) {
				$domain_scores[ $domain ] = null;
				continue;
			}

			$score                    = (int) round( 100 * $points / $items );
			$domain_scores[ $domain ] = $score;
			$weighted_sum            += $score * $domain_weight;
			$weight_sum              += $domain_weight;
		}

		$overall = $weight_sum > 0 ? (int) round( $weighted_sum / $weight_sum ) : null;
		$cap     = null;
		foreach ( $findings as $finding ) {
			if ( 'Fail' === (string) ( $finding['status'] ?? '' ) && 'Critical' === (string) ( $finding['severity'] ?? '' ) && 'Safety & Governance' === (string) ( $finding['domain'] ?? '' ) ) {
				$cap = 40;
				break;
			}
		}

		/**
		 * Filters the safety/policy score cap.
		 *
		 * @param int|null                       $cap      Cap, or null.
		 * @param array<int,array<string,mixed>> $findings Findings.
		 * @param string                         $profile  Profile.
		 */
		$cap = apply_filters( 'modelgain_agent_readiness_score_cap', $cap, $findings, $profile );
		if ( null !== $overall && is_numeric( $cap ) ) {
			$overall = min( $overall, max( 0, min( 100, (int) $cap ) ) );
		}

		$confidence_denominator = $known + $unknown;
		$confidence             = $confidence_denominator > 0 ? (int) round( 100 * $known / $confidence_denominator ) : 0;

		return array(
			'overall'    => $overall,
			'confidence' => $confidence,
			'domains'    => $domain_scores,
			'counts'     => $counts,
			'cap'        => is_numeric( $cap ) ? (int) $cap : null,
		);
	}
}
