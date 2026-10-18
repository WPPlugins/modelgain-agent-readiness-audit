<?php
/**
 * Deterministic HTML evidence extraction.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Extracts bounded, non-executing evidence from server-rendered HTML.
 */
final class HTML_Analyzer {
	/**
	 * Analyze HTML without executing scripts.
	 *
	 * @param string $html HTML body.
	 * @return array<string,mixed>
	 */
	public function analyze( string $html ): array {
		return array(
			'language'            => $this->language( $html ),
			'title'               => $this->title( $html ),
			'canonical'           => $this->canonical( $html ),
			'has_main_or_article' => 1 === preg_match( '/<(?:main|article)\b/i', $html ),
			'text_length'         => $this->text_length( $html ),
			'jsonld'              => $this->jsonld( $html ),
			'forms'               => $this->forms( $html ),
			'meta_robots'         => $this->meta_robots( $html ),
			'webmcp_signal_count' => $this->webmcp_signal_count( $html ),
		);
	}

	/**
	 * Extract document language.
	 *
	 * @param string $html HTML.
	 * @return string
	 */
	private function language( string $html ): string {
		if ( preg_match( '/<html\b[^>]*\blang\s*=\s*(["\'])(.*?)\1/is', $html, $matches ) ) {
			return trim( html_entity_decode( (string) $matches[2], ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
		}
		return '';
	}

	/**
	 * Extract title.
	 *
	 * @param string $html HTML.
	 * @return string
	 */
	private function title( string $html ): string {
		if ( preg_match( '/<title\b[^>]*>(.*?)<\/title>/is', $html, $matches ) ) {
			return trim( wp_strip_all_tags( html_entity_decode( (string) $matches[1], ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) );
		}
		return '';
	}

	/**
	 * Extract canonical URL.
	 *
	 * @param string $html HTML.
	 * @return string
	 */
	private function canonical( string $html ): string {
		if ( preg_match_all( '/<link\b[^>]*>/i', $html, $links ) ) {
			foreach ( $links[0] as $tag ) {
				if ( ! preg_match( '/\brel\s*=\s*(["\'])(.*?)\1/i', $tag, $rel ) ) {
					continue;
				}
				$rel_tokens = preg_split( '/\s+/u', strtolower( trim( (string) $rel[2] ) ) );
				$rel_tokens = is_array( $rel_tokens ) ? $rel_tokens : array();
				if ( ! in_array( 'canonical', $rel_tokens, true ) ) {
					continue;
				}
				if ( preg_match( '/\bhref\s*=\s*(["\'])(.*?)\1/i', $tag, $href ) ) {
					return trim( html_entity_decode( (string) $href[2], ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
				}
			}
		}
		return '';
	}

	/**
	 * Count meaningful server-rendered text.
	 *
	 * @param string $html HTML.
	 * @return int
	 */
	private function text_length( string $html ): int {
		$clean = preg_replace( '/<(script|style|noscript|svg)\b[^>]*>.*?<\/\1>/is', ' ', $html );
		$clean = is_string( $clean ) ? $clean : $html;
		$text  = html_entity_decode( wp_strip_all_tags( $clean ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		$text  = preg_replace( '/\s+/u', ' ', trim( $text ) );
		return is_string( $text ) ? strlen( $text ) : 0;
	}

	/**
	 * Analyze JSON-LD blocks for parseability only.
	 *
	 * @param string $html HTML.
	 * @return array<string,int>
	 */
	private function jsonld( string $html ): array {
		$total   = 0;
		$invalid = 0;
		if ( preg_match_all( '/<script\b[^>]*type\s*=\s*(["\'])application\/ld\+json\1[^>]*>(.*?)<\/script>/is', $html, $matches ) ) {
			foreach ( $matches[2] as $body ) {
				++$total;
				json_decode( trim( (string) $body ), true );
				if ( JSON_ERROR_NONE !== json_last_error() ) {
					++$invalid;
				}
			}
		}
		return array(
			'total'   => $total,
			'invalid' => $invalid,
		);
	}

	/**
	 * Analyze form control labeling without submitting anything.
	 *
	 * @param string $html HTML.
	 * @return array<string,int>
	 */
	private function forms( string $html ): array {
		$labels = array();
		if ( preg_match_all( '/<label\b[^>]*\bfor\s*=\s*(["\'])(.*?)\1/is', $html, $matches ) ) {
			foreach ( $matches[2] as $for ) {
				$labels[ trim( (string) $for ) ] = true;
			}
		}

		$total      = 0;
		$unlabelled = 0;
		if ( preg_match_all( '/<(input|select|textarea)\b[^>]*>/is', $html, $controls ) ) {
			foreach ( $controls[0] as $tag ) {
				if ( preg_match( '/\btype\s*=\s*(["\'])(hidden|submit|button|reset|image)\1/i', $tag ) ) {
					continue;
				}
				++$total;
				$has_name = preg_match( '/\b(?:name|aria-label|aria-labelledby)\s*=\s*(["\'])([^"\']+)\1/i', $tag );
				$id       = '';
				if ( preg_match( '/\bid\s*=\s*(["\'])(.*?)\1/i', $tag, $id_match ) ) {
					$id = trim( (string) $id_match[2] );
				}
				if ( ! $has_name && ( '' === $id || empty( $labels[ $id ] ) ) ) {
					++$unlabelled;
				}
			}
		}

		return array(
			'controls'   => $total,
			'unlabelled' => $unlabelled,
		);
	}

	/**
	 * Extract robots meta content.
	 *
	 * @param string $html HTML.
	 * @return string
	 */
	private function meta_robots( string $html ): string {
		if ( preg_match_all( '/<meta\b[^>]*>/i', $html, $tags ) ) {
			foreach ( $tags[0] as $tag ) {
				if ( ! preg_match( '/\bname\s*=\s*(["\'])robots\1/i', $tag ) ) {
					continue;
				}
				if ( preg_match( '/\bcontent\s*=\s*(["\'])(.*?)\1/i', $tag, $content ) ) {
					return strtolower( trim( (string) $content[2] ) );
				}
			}
		}
		return '';
	}

	/**
	 * Count server-rendered WebMCP-related tokens without claiming runtime support.
	 *
	 * @param string $html HTML.
	 * @return int
	 */
	private function webmcp_signal_count( string $html ): int {
		$count = preg_match_all( '/(?:webmcp|modelcontext|navigator\.modelContext)/i', $html, $matches );
		return false === $count ? 0 : $count;
	}
}
