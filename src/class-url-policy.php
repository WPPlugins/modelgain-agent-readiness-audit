<?php
/**
 * Same-origin URL policy for bounded audit probes.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Restricts probes to the audited WordPress origin.
 */
final class URL_Policy {
	/**
	 * Determine whether a URL is on the exact same origin as the base URL.
	 *
	 * @param string $url  Candidate URL.
	 * @param string $base Base URL.
	 * @return bool
	 */
	public static function is_same_origin( string $url, string $base ): bool {
		$candidate = self::parts( $url );
		$origin    = self::parts( $base );

		if ( empty( $candidate['scheme'] ) || empty( $candidate['host'] ) || empty( $origin['scheme'] ) || empty( $origin['host'] ) ) {
			return false;
		}

		// Embedded URL credentials can cause an HTTP client to emit an
		// Authorization header. Audit probes must never carry credentials,
		// even when the host itself is otherwise same-origin.
		if ( isset( $candidate['user'] ) || isset( $candidate['pass'] ) || isset( $origin['user'] ) || isset( $origin['pass'] ) ) {
			return false;
		}

		return strtolower( (string) $candidate['scheme'] ) === strtolower( (string) $origin['scheme'] )
			&& strtolower( (string) $candidate['host'] ) === strtolower( (string) $origin['host'] )
			&& self::port( $candidate ) === self::port( $origin );
	}

	/**
	 * Determine whether an absolute or relative URL reference resolves on the
	 * same origin as the base URL.
	 *
	 * Relative references are same-origin by definition. Protocol-relative
	 * references are normalized to the base scheme before exact-origin
	 * comparison. References with an explicit non-network scheme are rejected.
	 *
	 * @param string $reference URL reference.
	 * @param string $base      Absolute base URL.
	 * @return bool
	 */
	public static function is_same_origin_reference( string $reference, string $base ): bool {
		$reference = trim( $reference );
		if ( '' === $reference ) {
			return false;
		}

		$parts = self::parts( $reference );
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return false;
		}

		if ( isset( $parts['scheme'] ) ) {
			return isset( $parts['host'] ) && self::is_same_origin( $reference, $base );
		}

		if ( isset( $parts['host'] ) ) {
			$base_parts = self::parts( $base );
			if ( empty( $base_parts['scheme'] ) ) {
				return false;
			}
			return self::is_same_origin( (string) $base_parts['scheme'] . ':' . $reference, $base );
		}

		return true;
	}

	/**
	 * Return a normalized port.
	 *
	 * @param array<string,mixed> $parts Parsed URL parts.
	 * @return int
	 */
	private static function port( array $parts ): int {
		if ( isset( $parts['port'] ) ) {
			return (int) $parts['port'];
		}

		return isset( $parts['scheme'] ) && 'https' === strtolower( (string) $parts['scheme'] ) ? 443 : 80;
	}

	/**
	 * Parse a URL without requiring WordPress in pure tests.
	 *
	 * @param string $url URL.
	 * @return array<string,mixed>
	 */
	private static function parts( string $url ): array {
		$parts = wp_parse_url( $url );
		return is_array( $parts ) ? $parts : array();
	}
}
