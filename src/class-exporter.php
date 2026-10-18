<?php
/**
 * Report exporters.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Exports stable JSON and human-readable Markdown.
 */
final class Exporter {
	/**
	 * Export JSON.
	 *
	 * @param array<string,mixed> $report Report.
	 * @return string
	 */
	public function json( array $report ): string {
		$json = wp_json_encode( $report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
		return is_string( $json ) ? $json . "\n" : "{}\n";
	}

	/**
	 * Export Markdown.
	 *
	 * @param array<string,mixed> $report Report.
	 * @return string
	 */
	public function markdown( array $report ): string {
		$score = isset( $report['score'] ) && is_array( $report['score'] ) ? $report['score'] : array();
		$lines = array(
			'# ModelGain Agent Readiness Audit',
			'',
			'- Generated: ' . (string) ( $report['generated_at'] ?? '' ),
			'- Ruleset: ' . (string) ( $report['ruleset_version'] ?? '' ),
			'- Profile: ' . (string) ( $report['profile'] ?? '' ),
			'- Overall score: ' . ( null === ( $score['overall'] ?? null ) ? 'N/A' : (string) $score['overall'] . '/100' ),
			'- Confidence: ' . (string) ( $score['confidence'] ?? 0 ) . '%',
			'',
			'## Domain scores',
			'',
		);
		foreach ( (array) ( $score['domains'] ?? array() ) as $domain => $value ) {
			$lines[] = '- ' . (string) $domain . ': ' . ( null === $value ? 'N/A' : (string) $value . '/100' );
		}

		$lines[] = '';
		$lines[] = '## Findings';
		$lines[] = '';
		foreach ( (array) ( $report['findings'] ?? array() ) as $finding ) {
			if ( ! is_array( $finding ) ) {
				continue;
			}
			$lines[] = '### ' . (string) ( $finding['id'] ?? '' ) . ' — ' . (string) ( $finding['title'] ?? '' );
			$lines[] = '';
			$lines[] = '- Domain: ' . (string) ( $finding['domain'] ?? '' );
			$lines[] = '- Maturity: ' . (string) ( $finding['maturity'] ?? '' );
			$lines[] = '- Severity: ' . (string) ( $finding['severity'] ?? '' );
			$lines[] = '- Status: ' . (string) ( $finding['status'] ?? '' );
			$lines[] = '- Surface: ' . (string) ( $finding['affected_surface'] ?? '' );
			$lines[] = '';
			$lines[] = '**Evidence:** ' . $this->single_line( (string) ( $finding['evidence'] ?? '' ) );
			$lines[] = '';
			$lines[] = '**Why it matters:** ' . $this->single_line( (string) ( $finding['why_it_matters'] ?? '' ) );
			$lines[] = '';
			$lines[] = '**Remediation:** ' . $this->single_line( (string) ( $finding['remediation'] ?? '' ) );
			if ( ! empty( $finding['reference_url'] ) ) {
				$lines[] = '';
				$lines[] = '**Reference:** ' . (string) $finding['reference_url'];
			}
			$lines[] = '';
		}
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Generate a deterministic remediation prompt bundle without an AI call.
	 *
	 * @param array<string,mixed> $report Report.
	 * @return string
	 */
	public function remediation_prompt( array $report ): string {
		$lines = array(
			'Use the following evidence to remediate this WordPress site. Do not assume a failed rule is the root cause; verify each affected surface before changing production.',
			'',
		);
		foreach ( (array) ( $report['findings'] ?? array() ) as $finding ) {
			if ( ! is_array( $finding ) || ! in_array( (string) ( $finding['status'] ?? '' ), array( 'Fail', 'Warning', 'Unknown' ), true ) ) {
				continue;
			}
			$lines[] = '- [' . (string) ( $finding['id'] ?? '' ) . '] ' . (string) ( $finding['status'] ?? '' ) . ': ' . $this->single_line( (string) ( $finding['evidence'] ?? '' ) ) . ' Recommended: ' . $this->single_line( (string) ( $finding['remediation'] ?? '' ) );
		}
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Normalize a Markdown paragraph to one line.
	 *
	 * @param string $value Text.
	 * @return string
	 */
	private function single_line( string $value ): string {
		$normalized = preg_replace( '/\s+/u', ' ', trim( $value ) );
		return is_string( $normalized ) ? $normalized : trim( $value );
	}
}
