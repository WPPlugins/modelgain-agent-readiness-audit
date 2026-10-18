<?php
/**
 * WordPress Abilities API evidence collector.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Collects ability metadata and bounded permission evidence.
 */
final class Ability_Analyzer {
	/**
	 * Collect registered ability evidence.
	 *
	 * @return array<string,mixed>
	 */
	public function collect(): array {
		if ( ! function_exists( 'wp_get_abilities' ) ) {
			return array(
				'available' => false,
				'abilities' => array(),
			);
		}

		$items = array();
		foreach ( wp_get_abilities() as $ability ) {
			$name        = (string) $ability->get_name();
			$meta        = (array) $ability->get_meta();
			$annotations = isset( $meta['annotations'] ) && is_array( $meta['annotations'] ) ? $meta['annotations'] : array();
			if ( isset( $meta['mcp']['annotations'] ) && is_array( $meta['mcp']['annotations'] ) ) {
				$annotations = array_merge( $annotations, $meta['mcp']['annotations'] );
			}

			$is_public = ! empty( $meta['public'] )
				|| ! empty( $meta['show_in_rest'] )
				|| ( isset( $meta['mcp'] ) && is_array( $meta['mcp'] ) && ! empty( $meta['mcp']['public'] ) );

			$permission = $is_public
				? $this->anonymous_permission( $ability )
				: array(
					'status' => 'not-tested',
					'basis'  => 'not-public',
				);

			$item                   = array(
				'name'                 => $name,
				'label'                => (string) $ability->get_label(),
				'description'          => (string) $ability->get_description(),
				'category'             => (string) $ability->get_category(),
				'input_schema'         => (array) $ability->get_input_schema(),
				'output_schema'        => (array) $ability->get_output_schema(),
				'meta'                 => $meta,
				'annotations'          => $annotations,
				'public'               => $is_public,
				'anonymous_permission' => (string) $permission['status'],
				'permission_basis'     => (string) $permission['basis'],
			);
			$item['classification'] = $this->classify( $item );
			$items[]                = $item;
		}

		return array(
			'available' => true,
			'abilities' => $items,
		);
	}

	/**
	 * Check only a public ability's permission callback as an anonymous user.
	 *
	 * This does not execute the ability.
	 *
	 * @param \WP_Ability $ability Ability instance.
	 * WordPress execution normalizes and validates input before checking
	 * permissions. Mirror that ordering for a default/no-input sample. If a
	 * valid sample cannot be established, return unknown rather than inventing
	 * a permission conclusion from invalid input.
	 *
	 * @return array{status:string,basis:string}
	 */
	private function anonymous_permission( \WP_Ability $ability ): array {
		$current_user_id = get_current_user_id();
		try {
			$input = $ability->normalize_input( null );
			if ( is_wp_error( $input ) ) {
				return array(
					'status' => 'unknown',
					'basis'  => 'default-input-normalization-failed',
				);
			}

			$valid = $ability->validate_input( $input );
			if ( true !== $valid ) {
				return array(
					'status' => 'unknown',
					'basis'  => 'default-input-not-valid',
				);
			}

			wp_set_current_user( 0 );
			$result = $ability->check_permissions( $input );
			if ( true === $result ) {
				return array(
					'status' => 'granted',
					'basis'  => 'validated-default-or-null-input',
				);
			}
			return array(
				'status' => 'denied',
				'basis'  => 'validated-default-or-null-input',
			);
		} catch ( \Throwable $throwable ) {
			return array(
				'status' => 'unknown',
				'basis'  => 'permission-sample-error',
			);
		} finally {
			wp_set_current_user( $current_user_id );
		}
	}

	/**
	 * Classify behavior using annotations first and conservative heuristics second.
	 *
	 * @param array<string,mixed> $item Ability evidence.
	 * @return string read|write|destructive|privileged|ambiguous
	 */
	private function classify( array $item ): string {
		$annotations = isset( $item['annotations'] ) && is_array( $item['annotations'] ) ? $item['annotations'] : array();
		if ( true === ( $annotations['destructive'] ?? null ) ) {
			return 'destructive';
		}
		if ( true === ( $annotations['readonly'] ?? null ) ) {
			return 'read';
		}

		$haystack = strtolower( (string) ( $item['name'] ?? '' ) . ' ' . (string) ( $item['label'] ?? '' ) . ' ' . (string) ( $item['description'] ?? '' ) );
		if ( preg_match( '/\b(delete|remove|destroy|purge|erase|uninstall)\b/', $haystack ) ) {
			return 'destructive';
		}
		if ( preg_match( '/\b(admin|manage|plugin|theme|role|user|setting|option|permission)\b/', $haystack ) ) {
			return 'privileged';
		}
		if ( false === ( $annotations['readonly'] ?? null ) || preg_match( '/\b(create|update|edit|write|publish|send|submit|install|activate|deactivate)\b/', $haystack ) ) {
			return 'write';
		}
		if ( preg_match( '/\b(get|list|read|fetch|search|inspect|status|info|view)\b/', $haystack ) ) {
			return 'read';
		}
		return 'ambiguous';
	}
}
