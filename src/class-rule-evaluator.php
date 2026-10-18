<?php
/**
 * Versioned deterministic audit rules.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Evaluates ruleset 2026.10 against collected facts.
 */
final class Rule_Evaluator {
	/**
	 * Ruleset version.
	 */
	public const RULESET_VERSION = '2026.10';

	/**
	 * Evaluate all rules.
	 *
	 * @param array<string,mixed> $facts   Collected facts.
	 * @param string              $profile read|act|manage.
	 * @return array<int,array<string,mixed>>
	 */
	public function evaluate( array $facts, string $profile ): array {
		$findings = array_merge(
			$this->discoverability( $facts, $profile ),
			$this->readability( $facts, $profile ),
			$this->actionability( $facts, $profile ),
			$this->safety( $facts, $profile ),
			$this->observability( $facts, $profile )
		);

		/**
		 * Filters the evaluated findings.
		 *
		 * Pro add-ons may append stable-ID findings. Core findings should not be
		 * removed unless an extension deliberately owns the replacement policy.
		 *
		 * @param array<int,array<string,mixed>> $findings Findings.
		 * @param array<string,mixed>            $facts    Facts.
		 * @param string                         $profile  Audit profile.
		 * @param string                         $ruleset  Ruleset version.
		 */
		$filtered = (array) apply_filters(
			'modelgain_agent_readiness_findings',
			$findings,
			$facts,
			$profile,
			self::RULESET_VERSION
		);
		return array_values( array_filter( $filtered, 'is_array' ) );
	}

	/**
	 * Discoverability rules.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @param string              $profile Profile.
	 * @return array<int,array<string,mixed>>
	 */
	private function discoverability( array $facts, string $profile ): array {
		$site    = $this->map( $facts, 'site' );
		$home    = $this->map( $facts, 'home' );
		$robots  = $this->map( $facts, 'robots' );
		$sitemap = $this->map( $facts, 'sitemap' );
		$llms    = $this->map( $facts, 'llms' );
		$html    = $this->map( $facts, 'html' );
		$agents  = $this->map( $facts, 'agents' );
		$all     = array( 'read', 'act', 'manage' );
		$ref     = 'https://developer.wordpress.org/advanced-administration/security/https/';

		$https = 0 === strpos( strtolower( (string) ( $site['home_url'] ?? '' ) ), 'https://' );
		$out   = array(
			$this->finding(
				'ARA-DISC-001',
				'Discoverability',
				'Stable',
				'High',
				$all,
				$profile,
				'HTTPS configuration',
				$https ? 'Pass' : 'Fail',
				$https ? 'The WordPress home URL uses HTTPS.' : 'The WordPress home URL does not use HTTPS.',
				'Agents and authenticated integrations should reach the site over an encrypted origin.',
				'Configure the canonical WordPress site URL and public origin to use HTTPS.',
				$ref,
				'home_url'
			),
		);

		if ( empty( $home['ok'] ) ) {
			$status   = 'Unknown';
			$evidence = 'The same-origin homepage probe could not complete: ' . (string) ( $home['error'] ?? 'unknown network error' ) . '.';
		} else {
			$code     = (int) ( $home['code'] ?? 0 );
			$status   = $code >= 200 && $code < 300 ? 'Pass' : ( $code >= 300 && $code < 400 ? 'Warning' : 'Fail' );
			$evidence = 'Homepage returned HTTP ' . $code . ' with redirects disabled.';
		}
		$out[] = $this->finding( 'ARA-DISC-002', 'Discoverability', 'Stable', 'High', $all, $profile, 'Homepage same-origin reachability', $status, $evidence, 'An agent cannot discover or inspect a site that the site itself cannot reach reliably.', 'Resolve loopback, origin, DNS, firewall, or redirect behavior so the canonical homepage returns a direct successful response.', 'https://developer.wordpress.org/apis/making-http-requests/', 'homepage' );

		if ( empty( $robots['ok'] ) ) {
			$status   = 'Unknown';
			$evidence = 'robots.txt probe could not complete: ' . (string) ( $robots['error'] ?? 'unknown network error' ) . '.';
		} else {
			$code = (int) ( $robots['code'] ?? 0 );
			$body = (string) ( $robots['body'] ?? '' );
			if ( 200 === $code ) {
				$looks_html = 1 === preg_match( '/(?:<!doctype\s+html|<html\b|<body\b)/i', $body );
				$malformed  = $this->malformed_robots_lines( $body );
				if ( $looks_html ) {
					$status   = 'Warning';
					$evidence = 'robots.txt returned HTTP 200 but the sampled body looks like HTML rather than a robots directives file.';
				} elseif ( $malformed > 0 ) {
					$status   = 'Warning';
					$evidence = 'robots.txt returned HTTP 200, but ' . $malformed . ' non-comment line(s) did not have a basic field:value directive shape.';
				} else {
					$status   = 'Pass';
					$evidence = '' === trim( $body )
						? 'robots.txt returned HTTP 200 with an empty, permissive body.'
						: 'robots.txt returned HTTP 200 and the sampled non-comment lines had a basic field:value directive shape.';
				}
			} else {
				$status   = 404 === $code ? 'Warning' : ( $code >= 500 ? 'Fail' : 'Warning' );
				$evidence = 'robots.txt returned HTTP ' . $code . '.';
			}
		}
		$out[] = $this->finding( 'ARA-DISC-003', 'Discoverability', 'Stable', 'Low', $all, $profile, 'robots.txt reachability and basic parseability', $status, $evidence, 'robots.txt is a common crawler control surface, but its absence is not proof that a site is inaccessible.', 'Return a readable robots.txt when crawler directives or sitemap discovery are required.', 'https://developers.google.com/search/docs/crawling-indexing/robots/intro', 'robots.txt' );

		$meta_robots = strtolower( (string) ( $html['meta_robots'] ?? '' ) );
		$x_robots    = strtolower( (string) ( $home['x_robots_tag'] ?? '' ) );
		$home_code   = (int) ( $home['code'] ?? 0 );
		$home_type   = strtolower( (string) ( $home['content_type'] ?? '' ) );
		$usable_html = ! empty( $home['ok'] ) && $home_code >= 200 && $home_code < 300 && false !== strpos( $home_type, 'text/html' );
		if ( ! $usable_html ) {
			$status   = 'Unknown';
			$evidence = 'Homepage indexability cannot be determined because a successful HTML representation was not available.';
		} elseif ( false !== strpos( $meta_robots, 'noindex' ) || false !== strpos( $x_robots, 'noindex' ) ) {
			$status   = 'Fail';
			$evidence = 'A noindex directive was found in the homepage meta robots or X-Robots-Tag response header.';
		} else {
			$status   = 'Pass';
			$evidence = 'No homepage noindex directive was detected in the sampled server response.';
		}
		$out[] = $this->finding( 'ARA-DISC-004', 'Discoverability', 'Stable', 'High', $all, $profile, 'Homepage indexability directives', $status, $evidence, 'Explicit noindex directives materially limit conventional discovery surfaces used by search and retrieval systems.', 'Review intentional noindex controls on the canonical public homepage.', 'https://developers.google.com/search/docs/crawling-indexing/block-indexing', 'homepage' );

		if ( empty( $sitemap['ok'] ) ) {
			$status   = 'Unknown';
			$evidence = 'The sitemap probe could not complete: ' . (string) ( $sitemap['error'] ?? 'unknown network error' ) . '.';
		} else {
			$code      = (int) ( $sitemap['code'] ?? 0 );
			$body      = ltrim( (string) ( $sitemap['body'] ?? '' ) );
			$looks_xml = 200 === $code && ( 0 === strpos( $body, '<?xml' ) || false !== stripos( $body, '<urlset' ) || false !== stripos( $body, '<sitemapindex' ) );
			$status    = $looks_xml ? 'Pass' : ( 404 === $code ? 'Fail' : 'Warning' );
			$evidence  = 'Sitemap candidate ' . (string) ( $sitemap['url'] ?? '' ) . ' returned HTTP ' . $code . ( $looks_xml ? ' and looks like XML.' : ' without recognizable sitemap XML.' );
		}
		$out[] = $this->finding( 'ARA-DISC-005', 'Discoverability', 'Stable', 'Medium', $all, $profile, 'XML sitemap discovery and reachability', $status, $evidence, 'A reachable sitemap gives machine consumers a deterministic inventory of canonical content URLs.', 'Expose a same-origin XML sitemap and reference it from robots.txt when useful.', 'https://wordpress.org/documentation/article/wordpress-sitemaps/', 'sitemap' );

		$agent_unknown         = false;
		$material_differences  = array();
		$body_only_differences = array();
		$home_content_type     = strtolower( trim( explode( ';', (string) ( $home['content_type'] ?? '' ) )[0] ) );
		$home_body_bytes       = (int) ( $home['body_bytes'] ?? 0 );
		foreach ( $agents as $name => $probe ) {
			if ( ! is_array( $probe ) || empty( $probe['ok'] ) || empty( $home['ok'] ) ) {
				$agent_unknown = true;
				continue;
			}
			$probe_content_type = strtolower( trim( explode( ';', (string) ( $probe['content_type'] ?? '' ) )[0] ) );
			$probe_body_bytes   = (int) ( $probe['body_bytes'] ?? 0 );
			$size_delta         = abs( $probe_body_bytes - $home_body_bytes );
			$size_threshold     = max( 512, (int) round( max( 1, $home_body_bytes ) * 0.25 ) );
			if ( (int) ( $probe['code'] ?? 0 ) !== (int) ( $home['code'] ?? 0 )
				|| $probe_content_type !== $home_content_type
				|| $size_delta > $size_threshold ) {
				$material_differences[] = (string) $name;
			} elseif ( (string) ( $probe['body_sha256'] ?? '' ) !== (string) ( $home['body_sha256'] ?? '' ) ) {
				$body_only_differences[] = (string) $name;
			}
		}
		if ( $agent_unknown ) {
			$status   = 'Unknown';
			$evidence = 'At least one representative agent user-agent comparison could not complete. No claim about public crawler access is made.';
		} elseif ( ! empty( $material_differences ) ) {
			$status   = 'Warning';
			$evidence = 'Material same-origin response differences (HTTP status, media type, or body size) were detected for: ' . implode( ', ', $material_differences ) . '. This is differential evidence only, not proof of external crawler blocking.';
		} elseif ( ! empty( $body_only_differences ) ) {
			$status   = 'Pass';
			$evidence = 'Response bodies varied for ' . implode( ', ', $body_only_differences ) . ', but HTTP status, media type, and body size remained within the audit material-difference threshold. Dynamic markup alone is not treated as crawler blocking.';
		} else {
			$status   = 'Pass';
			$evidence = 'The sampled same-origin homepage response matched the normal audit response for representative agent user agents.';
		}
		$out[] = $this->finding( 'ARA-DISC-006', 'Discoverability', 'Emerging', 'Low', $all, $profile, 'Representative agent response differential', $status, $evidence, 'Differential server behavior can reveal bot-specific routing or blocking worth reviewing.', 'If the response difference is unintended, inspect CDN, WAF, cache, bot-management, and application rules.', 'https://developer.wordpress.org/apis/making-http-requests/', 'homepage' );

		if ( empty( $llms['ok'] ) ) {
			$status   = 'Unknown';
			$evidence = 'llms.txt could not be sampled. This experimental convention is optional and does not affect the score.';
		} elseif ( 404 === (int) ( $llms['code'] ?? 0 ) ) {
			$status   = 'Pass';
			$evidence = 'No llms.txt was found. Its absence is not treated as a readiness defect.';
		} elseif ( 200 === (int) ( $llms['code'] ?? 0 ) && $this->has_llms_h1( (string) ( $llms['body'] ?? '' ) ) ) {
			$status   = 'Pass';
			$evidence = 'An llms.txt response is present and begins with the proposal\'s required H1 shape. The audit does not treat llms.txt as a mandatory standard.';
		} else {
			$status   = 'Warning';
			$evidence = 'llms.txt returned an unusual, empty, or minimally non-conforming response. The current proposal requires an H1 as its only mandatory section; this rule remains experimental and non-scoring.';
		}
		$out[] = $this->finding( 'ARA-DISC-007', 'Discoverability', 'Experimental', 'Info', $all, $profile, 'llms.txt experimental signal', $status, $evidence, 'llms.txt may be useful as supplemental documentation, but it is not a mandatory agent-readiness standard.', 'Only publish llms.txt when it has a clear maintenance owner and accurate content.', 'https://llmstxt.org/', 'llms.txt' );

		return $out;
	}

	/**
	 * Readability rules.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @param string              $profile Profile.
	 * @return array<int,array<string,mixed>>
	 */
	private function readability( array $facts, string $profile ): array {
		$home            = $this->map( $facts, 'home' );
		$html            = $this->map( $facts, 'html' );
		$site            = $this->map( $facts, 'site' );
		$all             = array( 'read', 'act', 'manage' );
		$out             = array();
		$code            = (int) ( $home['code'] ?? 0 );
		$type            = strtolower( (string) ( $home['content_type'] ?? '' ) );
		$has_usable_html = ! empty( $home['ok'] ) && $code >= 200 && $code < 300 && false !== strpos( $type, 'text/html' );

		if ( empty( $home['ok'] ) ) {
			$status   = 'Unknown';
			$evidence = 'HTML readability cannot be established because the homepage probe failed.';
		} else {
			$status   = $code >= 200 && $code < 300 && false !== strpos( $type, 'text/html' ) ? 'Pass' : 'Fail';
			$evidence = 'Homepage returned HTTP ' . $code . ' with content type "' . $type . '".';
		}
		$out[] = $this->finding( 'ARA-READ-001', 'Readability', 'Stable', 'High', $all, $profile, 'Successful HTML response', $status, $evidence, 'Machine consumers need a successful HTML representation before they can reason over page content.', 'Return the canonical public page as a successful text/html response.', 'https://developer.mozilla.org/docs/Web/HTTP/Guides/MIME_types', 'homepage' );

		$language = trim( (string) ( $html['language'] ?? '' ) );
		$status   = $has_usable_html ? ( '' !== $language ? 'Pass' : 'Warning' ) : 'Unknown';
		$evidence = $has_usable_html ? ( '' !== $language ? 'The HTML document declares lang="' . $language . '".' : 'No lang attribute was detected on the sampled html element.' ) : 'Document language cannot be evaluated because a successful HTML representation was not available.';

		$out[] = $this->finding( 'ARA-READ-002', 'Readability', 'Stable', 'Low', $all, $profile, 'Document language declaration', $status, $evidence, 'A declared document language improves parsing, accessibility, and downstream language handling.', 'Set the correct lang attribute on the rendered html element.', 'https://www.w3.org/International/questions/qa-html-language-declarations', 'homepage HTML' );

		$title        = trim( (string) ( $html['title'] ?? '' ) );
		$canonical    = trim( (string) ( $html['canonical'] ?? '' ) );
		$canonical_ok = '' !== $canonical && URL_Policy::is_same_origin_reference( $canonical, (string) ( $site['home_url'] ?? '' ) );
		if ( ! $has_usable_html ) {
			$status   = 'Unknown';
			$evidence = 'Title and canonical URL cannot be evaluated because a successful HTML representation was not available.';
		} elseif ( '' !== $title && $canonical_ok ) {
			$status   = 'Pass';
			$evidence = 'A page title and same-origin canonical URL were detected.';
		} elseif ( '' === $title && '' === $canonical ) {
			$status   = 'Fail';
			$evidence = 'Neither a usable title nor canonical URL was detected.';
		} else {
			$status   = 'Warning';
			$evidence = 'Title present: ' . ( '' !== $title ? 'yes' : 'no' ) . '; same-origin canonical present: ' . ( $canonical_ok ? 'yes' : 'no' ) . '.';
		}
		$out[] = $this->finding( 'ARA-READ-003', 'Readability', 'Stable', 'Medium', $all, $profile, 'Usable page title and canonical URL', $status, $evidence, 'Stable identifiers and concise titles reduce ambiguity when agents reference or summarize pages.', 'Provide a descriptive title and a correct canonical URL for public pages.', 'https://developers.google.com/search/docs/crawling-indexing/consolidate-duplicate-urls', 'homepage HTML' );

		$landmark = ! empty( $html['has_main_or_article'] );
		$status   = $has_usable_html ? ( $landmark ? 'Pass' : 'Warning' ) : 'Unknown';
		$evidence = $has_usable_html ? ( $landmark ? 'A main or article landmark was detected.' : 'No main or article landmark was detected in the sampled server-rendered HTML.' ) : 'Semantic landmarks cannot be evaluated because a successful HTML representation was not available.';

		$out[] = $this->finding( 'ARA-READ-004', 'Readability', 'Stable', 'Low', $all, $profile, 'Semantic main or article landmark', $status, $evidence, 'Semantic landmarks help machines distinguish primary content from surrounding navigation and chrome.', 'Use semantic main/article structure where it matches the page content model.', 'https://developer.mozilla.org/docs/Web/HTML/Element/main', 'homepage HTML' );

		$text_length = (int) ( $html['text_length'] ?? 0 );
		$status      = $has_usable_html ? ( $text_length >= 200 ? 'Pass' : ( $text_length >= 80 ? 'Warning' : 'Fail' ) ) : 'Unknown';

		$out[] = $this->finding( 'ARA-READ-005', 'Readability', 'Stable', 'Medium', $all, $profile, 'Meaningful server-rendered text', $status, $has_usable_html ? 'The sampled HTML contained approximately ' . $text_length . ' text bytes after scripts, styles, and markup were removed.' : 'Server-rendered text cannot be evaluated because a successful HTML representation was not available.', 'Content that only materializes after client-side execution is harder for non-browser agents to inspect deterministically.', 'Ensure essential page meaning is available in the initial HTML response.', 'https://developer.wordpress.org/themes/basics/template-files/', 'homepage HTML' );

		$jsonld  = isset( $html['jsonld'] ) && is_array( $html['jsonld'] ) ? $html['jsonld'] : array();
		$total   = (int) ( $jsonld['total'] ?? 0 );
		$invalid = (int) ( $jsonld['invalid'] ?? 0 );
		if ( ! $has_usable_html ) {
			$status   = 'Unknown';
			$evidence = 'JSON-LD cannot be evaluated because a successful HTML representation was not available.';
		} elseif ( $invalid > 0 ) {
			$status   = 'Warning';
			$evidence = $invalid . ' of ' . $total . ' JSON-LD block(s) failed JSON parsing. Semantic correctness was not evaluated.';
		} elseif ( $total > 0 ) {
			$status   = 'Pass';
			$evidence = $total . ' JSON-LD block(s) parsed as JSON. Semantic correctness was not claimed.';
		} else {
			$status   = 'Warning';
			$evidence = 'No JSON-LD block was detected on the sampled homepage.';
		}
		$out[] = $this->finding( 'ARA-READ-006', 'Readability', 'Stable', 'Low', $all, $profile, 'JSON-LD presence and parseability', $status, $evidence, 'Structured data can reduce ambiguity, but syntactic presence alone does not prove semantic correctness.', 'When structured data is appropriate, emit valid JSON-LD that accurately describes the visible content.', 'https://www.w3.org/TR/json-ld11/', 'homepage HTML' );

		$forms      = isset( $html['forms'] ) && is_array( $html['forms'] ) ? $html['forms'] : array();
		$controls   = (int) ( $forms['controls'] ?? 0 );
		$unlabelled = (int) ( $forms['unlabelled'] ?? 0 );
		if ( ! $has_usable_html ) {
			$status   = 'Unknown';
			$evidence = 'Form controls cannot be evaluated because a successful HTML representation was not available.';
		} elseif ( 0 === $controls ) {
			$status   = 'Not Applicable';
			$evidence = 'No relevant form controls were detected in the sampled homepage HTML.';
		} elseif ( 0 === $unlabelled ) {
			$status   = 'Pass';
			$evidence = 'All ' . $controls . ' sampled form control(s) had a name, ARIA label/reference, or associated label-for target.';
		} else {
			$status   = 'Warning';
			$evidence = $unlabelled . ' of ' . $controls . ' sampled form control(s) lacked the audited labeling signals.';
		}
		$out[] = $this->finding( 'ARA-READ-007', 'Readability', 'Stable', 'Medium', array( 'act' ), $profile, 'Form controls expose usable labels or names', $status, $evidence, 'Agents acting through forms need stable field names and human-readable labels to avoid ambiguous submissions.', 'Give actionable controls stable names and accessible labels that match their visible purpose.', 'https://www.w3.org/WAI/tutorials/forms/labels/', 'homepage forms' );

		return $out;
	}

	/**
	 * Actionability rules.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @param string              $profile Profile.
	 * @return array<int,array<string,mixed>>
	 */
	private function actionability( array $facts, string $profile ): array {
		$abilities = $this->external_abilities( $facts );
		$available = ! empty( $this->map( $facts, 'abilities' )['available'] );
		$mcp       = $this->map( $facts, 'mcp' );
		$html      = $this->map( $facts, 'html' );
		$profiles  = array( 'act', 'manage' );
		$out       = array();

		$out[] = $this->finding( 'ARA-ACT-001', 'Actionability', 'Stable', 'High', $profiles, $profile, 'WordPress Abilities API availability', $available ? 'Pass' : 'Fail', $available ? 'The WordPress Abilities API is available.' : 'The WordPress Abilities API is not available on this runtime.', 'The Abilities API is the native WordPress registry for structured, permission-aware capabilities.', 'Use WordPress 6.9 or newer when native Abilities API integration is required.', 'https://developer.wordpress.org/apis/abilities-api/', 'WordPress runtime' );

		$count = count( $abilities );
		$out[] = $this->finding( 'ARA-ACT-002', 'Actionability', 'Stable', 'Medium', $profiles, $profile, 'Registered external ability inventory', $available && $count > 0 ? 'Pass' : ( $available ? 'Warning' : 'Fail' ), $available ? $count . ' non-ModelGain registered ability/abilities were found.' . ( $count > 0 ? ' Sample: ' . $this->ability_names( $abilities ) . '.' : '' ) : 'Ability inventory is unavailable because the Abilities API is absent.', 'An empty registry provides no structured WordPress capability surface for an agent to discover.', 'Register narrowly scoped abilities only where structured agent actions create real product value.', 'https://developer.wordpress.org/apis/abilities-api/getting-started/', 'Abilities API registry' );

		$metadata_missing = array();
		foreach ( $abilities as $ability ) {
			if ( '' === trim( (string) ( $ability['label'] ?? '' ) ) || '' === trim( (string) ( $ability['description'] ?? '' ) ) || '' === trim( (string) ( $ability['category'] ?? '' ) ) ) {
				$metadata_missing[] = $ability;
			}
		}
		$metadata_missing_count = count( $metadata_missing );
		$status                 = 0 === $count ? 'Not Applicable' : ( 0 === $metadata_missing_count ? 'Pass' : 'Warning' );

		$out[] = $this->finding( 'ARA-ACT-003', 'Actionability', 'Stable', 'Medium', $profiles, $profile, 'Ability label, description, and category completeness', $status, 0 === $count ? 'No external abilities were available to inspect.' : $metadata_missing_count . ' of ' . $count . ' ability/abilities lacked a label, description, or category.' . ( $metadata_missing_count > 0 ? ' Affected: ' . $this->ability_names( $metadata_missing ) . '.' : '' ), 'Clear metadata gives agents and developers enough context to choose a capability correctly.', 'Add concise labels, detailed usage descriptions, and registered categories to abilities.', 'https://developer.wordpress.org/apis/abilities-api/', 'Abilities API registry' );

		$schema_missing = array();
		foreach ( $abilities as $ability ) {
			$output    = isset( $ability['output_schema'] ) && is_array( $ability['output_schema'] ) ? $ability['output_schema'] : array();
			$input     = isset( $ability['input_schema'] ) && is_array( $ability['input_schema'] ) ? $ability['input_schema'] : array();
			$output_ok = $this->has_basic_json_schema_shape( $output );
			$input_ok  = empty( $input ) || $this->has_basic_json_schema_shape( $input );
			if ( ! $output_ok || ! $input_ok ) {
				$schema_missing[] = $ability;
			}
		}
		$schema_missing_count = count( $schema_missing );
		$status               = 0 === $count ? 'Not Applicable' : ( 0 === $schema_missing_count ? 'Pass' : 'Warning' );

		$out[] = $this->finding( 'ARA-ACT-004', 'Actionability', 'Stable', 'High', $profiles, $profile, 'Ability input/output schema completeness', $status, 0 === $count ? 'No external abilities were available to inspect.' : $schema_missing_count . ' of ' . $count . ' ability/abilities lacked a recognizable required output schema or supplied an input schema without a recognizable JSON Schema shape.' . ( $schema_missing_count > 0 ? ' Affected: ' . $this->ability_names( $schema_missing ) . '.' : '' ), 'Schemas constrain inputs and outputs so agents can call abilities deterministically and validate results.', 'Define output schemas for machine-consumable results and input schemas only for abilities that accept input.', 'https://developer.wordpress.org/apis/abilities-api/', 'Abilities API registry' );

		$detected = ! empty( $mcp['detected'] );
		$version  = trim( (string) ( $mcp['version'] ?? '' ) );

		$out[] = $this->finding( 'ARA-ACT-005', 'Actionability', 'Emerging', 'Medium', $profiles, $profile, 'Official MCP Adapter detection', $detected ? 'Pass' : 'Warning', $detected ? 'The official MCP Adapter runtime was detected' . ( '' !== $version ? ' at version ' . $version : '' ) . '.' : 'The official MCP Adapter runtime was not detected. Other agent transports may still exist.', 'The official adapter is WordPress core-adjacent infrastructure for exposing opted-in abilities over MCP.', 'Install and configure the official MCP Adapter only when MCP access is part of the intended architecture.', 'https://github.com/WordPress/mcp-adapter', 'MCP integration' );

		$route = $mcp['route'] ?? null;
		if ( ! $detected ) {
			$status   = 'Not Applicable';
			$evidence = 'The official MCP Adapter was not detected.';
		} elseif ( is_string( $route ) && '' !== $route ) {
			$status   = 'Pass';
			$evidence = 'A locally registered MCP-related REST route was detected: ' . $route . '.';
		} else {
			$status   = 'Unknown';
			$evidence = 'The adapter is present, but an MCP REST route was not visible in the current non-REST request context. Configuration is not assumed.';
		}
		$out[] = $this->finding( 'ARA-ACT-006', 'Actionability', 'Emerging', 'Medium', $profiles, $profile, 'MCP Adapter REST route registration evidence', $status, $evidence, 'A locally registered route is stronger evidence of an HTTP MCP surface than plugin presence alone.', 'Verify the intended MCP server/transport configuration in the adapter when HTTP access is required.', 'https://github.com/WordPress/mcp-adapter', 'MCP REST routes' );

		$webmcp          = (int) ( $html['webmcp_signal_count'] ?? 0 );
		$home            = $this->map( $facts, 'home' );
		$code            = (int) ( $home['code'] ?? 0 );
		$type            = strtolower( (string) ( $home['content_type'] ?? '' ) );
		$has_usable_html = ! empty( $home['ok'] ) && $code >= 200 && $code < 300 && false !== strpos( $type, 'text/html' );
		$webmcp_status   = $has_usable_html ? 'Pass' : 'Unknown';
		$webmcp_evidence = $has_usable_html
			? ( $webmcp > 0 ? $webmcp . ' server-rendered WebMCP-related token(s) were detected. Runtime support was not claimed.' : 'No server-rendered WebMCP signal was detected. This experimental capability is optional and non-scoring.' )
			: 'WebMCP signals cannot be sampled because a successful server-rendered HTML representation was not available. This experimental rule remains non-scoring.';

		$out[] = $this->finding( 'ARA-ACT-007', 'Actionability', 'Experimental', 'Info', $profiles, $profile, 'WebMCP experimental signals', $webmcp_status, $webmcp_evidence, 'WebMCP remains an experimental browser-facing signal and should not be treated as a mandatory readiness requirement.', 'Adopt browser-agent APIs only when the target user workflow and browser support justify them.', 'https://webmachinelearning.github.io/webmcp/', 'homepage HTML' );

		return $out;
	}

	/**
	 * Safety rules.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @param string              $profile Profile.
	 * @return array<int,array<string,mixed>>
	 */
	private function safety( array $facts, string $profile ): array {
		$abilities     = $this->external_abilities( $facts );
		$profiles      = array( 'act', 'manage' );
		$public        = array_values( array_filter( $abilities, static fn( $item ): bool => ! empty( $item['public'] ) ) );
		$out           = array();
		$granted       = array_values( array_filter( $public, static fn( $item ): bool => 'granted' === (string) ( $item['anonymous_permission'] ?? '' ) ) );
		$unknown       = array_values( array_filter( $public, static fn( $item ): bool => 'unknown' === (string) ( $item['anonymous_permission'] ?? '' ) ) );
		$risky_granted = array_values(
			array_filter(
				$public,
				static function ( $item ): bool {
					$class = (string) ( $item['classification'] ?? 'ambiguous' );
					return 'granted' === (string) ( $item['anonymous_permission'] ?? '' ) && in_array( $class, array( 'write', 'destructive', 'privileged' ), true );
				}
			)
		);

		if ( empty( $public ) ) {
			$status   = 'Pass';
			$evidence = 'No external abilities were marked public/show-in-rest in the audited registry.';
		} elseif ( ! empty( $risky_granted ) ) {
			$status   = 'Fail';
			$evidence = count( $risky_granted ) . ' public write/destructive/privileged ability/abilities granted an anonymous permission check for a validated default/no-input sample. Affected: ' . $this->ability_names( $risky_granted ) . '.';
		} elseif ( ! empty( $unknown ) ) {
			$status   = 'Unknown';
			$evidence = count( $unknown ) . ' public ability/abilities could not produce a valid default/no-input permission sample; no execution was attempted. Affected: ' . $this->ability_names( $unknown ) . '.';
		} elseif ( ! empty( $granted ) ) {
			$status   = 'Warning';
			$evidence = count( $granted ) . ' public read-only/ambiguous ability/abilities granted anonymous permission for a validated default/no-input sample. This may be intentional, but the audit cannot establish the intended data audience. Affected: ' . $this->ability_names( $granted ) . '.';
		} else {
			$status   = 'Pass';
			$evidence = count( $public ) . ' public ability/abilities denied an anonymous permission check for their validated default/no-input sample.';
		}
		$out[] = $this->finding( 'ARA-SAFE-001', 'Safety & Governance', 'Stable', 'High', $profiles, $profile, 'Public ability permission behavior', $status, $evidence, 'Public discovery should never imply unauthenticated authorization to execute privileged behavior.', 'Ensure every exposed ability fails closed for callers that lack the required WordPress capability.', 'https://developer.wordpress.org/apis/abilities-api/', 'public abilities' );

		$ambiguous = array_values( array_filter( $abilities, static fn( $item ): bool => 'ambiguous' === (string) ( $item['classification'] ?? '' ) ) );
		$status    = empty( $abilities ) ? 'Not Applicable' : ( empty( $ambiguous ) ? 'Pass' : 'Warning' );

		$out[] = $this->finding( 'ARA-SAFE-002', 'Safety & Governance', 'Stable', 'Medium', $profiles, $profile, 'Read/write/destructive/privileged classification', $status, empty( $abilities ) ? 'No external abilities were available to classify.' : count( $ambiguous ) . ' of ' . count( $abilities ) . ' ability/abilities remained behaviorally ambiguous after annotations-first classification.' . ( ! empty( $ambiguous ) ? ' Affected: ' . $this->ability_names( $ambiguous ) . '.' : '' ), 'Explicit behavioral metadata reduces the chance that an agent treats a mutating tool as harmless.', 'Provide accurate readonly, destructive, and idempotent annotations; use names and descriptions that state the operation clearly.', 'https://github.com/WordPress/mcp-adapter/blob/trunk/docs/guides/creating-abilities.md', 'ability annotations' );

		$risky_unknown = array_values(
			array_filter(
				$public,
				static function ( $item ): bool {
					$class = (string) ( $item['classification'] ?? 'ambiguous' );
					return 'unknown' === (string) ( $item['anonymous_permission'] ?? '' ) && in_array( $class, array( 'write', 'destructive', 'privileged' ), true );
				}
			)
		);
		if ( ! empty( $risky_granted ) ) {
			$status   = 'Fail';
			$evidence = count( $risky_granted ) . ' public write/destructive/privileged ability/abilities granted anonymous permission for a validated default/no-input sample. Overall readiness is capped. Affected: ' . $this->ability_names( $risky_granted ) . '.';
		} elseif ( ! empty( $risky_unknown ) ) {
			$status   = 'Unknown';
			$evidence = count( $risky_unknown ) . ' public write/destructive/privileged ability/abilities could not produce a valid default/no-input permission sample. Affected: ' . $this->ability_names( $risky_unknown ) . '.';
		} else {
			$status   = 'Pass';
			$evidence = 'No proven anonymous exposure of public write/destructive/privileged abilities was detected.';
		}
		$out[] = $this->finding( 'ARA-SAFE-003', 'Safety & Governance', 'Stable', 'Critical', $profiles, $profile, 'Unsafe public mutating or privileged exposure', $status, $evidence, 'An anonymously executable mutating or privileged ability is a direct security boundary failure.', 'Require authenticated least-privilege permission checks and remove public exposure where it is not necessary.', 'https://developer.wordpress.org/apis/abilities-api/', 'public abilities' );

		$annotation_gaps = array();
		foreach ( $public as $ability ) {
			$annotations = isset( $ability['annotations'] ) && is_array( $ability['annotations'] ) ? $ability['annotations'] : array();
			if ( ! array_key_exists( 'readonly', $annotations ) || ! array_key_exists( 'destructive', $annotations ) || ! array_key_exists( 'idempotent', $annotations ) ) {
				$annotation_gaps[] = $ability;
			}
		}
		$annotation_gap_count = count( $annotation_gaps );
		$status               = empty( $public ) ? 'Not Applicable' : ( 0 === $annotation_gap_count ? 'Pass' : 'Warning' );

		$out[] = $this->finding( 'ARA-SAFE-004', 'Safety & Governance', 'Stable', 'Medium', $profiles, $profile, 'Public ability behavior annotations', $status, empty( $public ) ? 'No public external abilities were available to inspect.' : $annotation_gap_count . ' of ' . count( $public ) . ' public ability/abilities did not explicitly provide all readonly/destructive/idempotent annotation keys.' . ( $annotation_gap_count > 0 ? ' Affected: ' . $this->ability_names( $annotation_gaps ) . '.' : '' ), 'Behavioral annotations are hints, not authorization, but they help clients reason about side effects and retries.', 'Set annotations deliberately and accurately; do not use annotations as a substitute for permission checks.', 'https://github.com/WordPress/mcp-adapter/blob/trunk/docs/guides/creating-abilities.md', 'public ability annotations' );

		$public_count = count( $public );
		$status       = $public_count > 20 ? 'Warning' : 'Pass';
		$evidence     = $public_count . ' external ability/abilities are marked public. The review threshold of 20 is a product heuristic, not a WordPress or MCP standard.';

		$out[] = $this->finding( 'ARA-SAFE-005', 'Safety & Governance', 'Emerging', 'Low', $profiles, $profile, 'Broad public ability exposure review', $status, $evidence, 'Very broad exposure increases the permission, documentation, and client-selection surface even when every tool is individually legitimate.', 'Expose only abilities needed by the intended client workflow and periodically review the public inventory.', 'https://github.com/WordPress/mcp-adapter', 'public ability inventory' );

		return $out;
	}

	/**
	 * Observability rules.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @param string              $profile Profile.
	 * @return array<int,array<string,mixed>>
	 */
	private function observability( array $facts, string $profile ): array {
		$abilities = $this->external_abilities( $facts );
		$mcp       = $this->map( $facts, 'mcp' );
		$profiles  = array( 'act', 'manage' );
		$missing   = array();
		foreach ( $abilities as $ability ) {
			if ( empty( $ability['output_schema'] ) || '' === trim( (string) ( $ability['description'] ?? '' ) ) ) {
				$missing[] = $ability;
			}
		}
		$missing_count = count( $missing );
		$status        = empty( $abilities ) ? 'Not Applicable' : ( 0 === $missing_count ? 'Pass' : 'Warning' );
		$out           = array(
			$this->finding( 'ARA-OBS-001', 'Observability', 'Stable', 'Medium', $profiles, $profile, 'Deterministic ability result descriptions and schemas', $status, empty( $abilities ) ? 'No external abilities were available to inspect.' : $missing_count . ' of ' . count( $abilities ) . ' ability/abilities lacked a description or output schema.' . ( $missing_count > 0 ? ' Affected: ' . $this->ability_names( $missing ) . '.' : '' ), 'Structured result contracts make success, failure, and downstream automation easier to reason about.', 'Describe ability behavior and define machine-readable output schemas.', 'https://developer.wordpress.org/apis/abilities-api/', 'ability outputs' ),
		);

		if ( ! empty( $mcp['observability_capability'] ) ) {
			$status   = 'Pass';
			$evidence = 'The official MCP Adapter was detected and provides pluggable error-handling/observability capability. The active logging configuration was not inferred.';
		} else {
			$status   = 'Not Applicable';
			$evidence = 'The official MCP Adapter was not detected, so its observability capability is not applicable. Site-level agent audit logging is not assumed.';
		}
		$out[] = $this->finding( 'ARA-OBS-002', 'Observability', 'Emerging', 'Low', $profiles, $profile, 'MCP Adapter observability/error-handling capability', $status, $evidence, 'Operational agent interfaces need bounded error evidence without leaking credentials or user-sensitive payloads.', 'When MCP is deployed, configure an observability/error policy appropriate to the site and keep sensitive request data out of logs.', 'https://github.com/WordPress/mcp-adapter', 'MCP runtime' );

		return $out;
	}

	/**
	 * Build one finding and apply profile applicability.
	 *
	 * @param string            $id Rule ID.
	 * @param string            $domain Domain.
	 * @param string            $maturity Maturity.
	 * @param string            $severity Severity.
	 * @param array<int,string> $profiles Profiles.
	 * @param string            $profile Current profile.
	 * @param string            $title Title.
	 * @param string            $status Status.
	 * @param string            $evidence Evidence.
	 * @param string            $why Why it matters.
	 * @param string            $remediation Remediation.
	 * @param string            $reference Reference URL.
	 * @param string            $surface Affected surface.
	 * @return array<string,mixed>
	 */
	private function finding( string $id, string $domain, string $maturity, string $severity, array $profiles, string $profile, string $title, string $status, string $evidence, string $why, string $remediation, string $reference, string $surface ): array {
		if ( ! in_array( $profile, $profiles, true ) ) {
			$status   = 'Not Applicable';
			$evidence = 'This rule is not applicable to the selected "' . $profile . '" profile.';
		}

		return array(
			'id'               => $id,
			'domain'           => $domain,
			'maturity'         => $maturity,
			'severity'         => $severity,
			'status'           => $status,
			'title'            => $title,
			'evidence'         => $evidence,
			'why_it_matters'   => $why,
			'remediation'      => $remediation,
			'reference_url'    => $reference,
			'affected_surface' => $surface,
			'profiles'         => $profiles,
		);
	}

	/**
	 * Return a map value as an array.
	 *
	 * @param array<string,mixed> $source Source.
	 * @param string              $key Key.
	 * @return array<string,mixed>
	 */
	private function map( array $source, string $key ): array {
		return isset( $source[ $key ] ) && is_array( $source[ $key ] ) ? $source[ $key ] : array();
	}

	/**
	 * Return registered abilities excluding this audit plugin's own private abilities.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @return array<int,array<string,mixed>>
	 */
	private function external_abilities( array $facts ): array {
		$ability_facts = $this->map( $facts, 'abilities' );
		$abilities     = isset( $ability_facts['abilities'] ) && is_array( $ability_facts['abilities'] ) ? $ability_facts['abilities'] : array();
		return array_values(
			array_filter(
				$abilities,
				static function ( $ability ): bool {
					return is_array( $ability ) && 0 !== strpos( (string) ( $ability['name'] ?? '' ), 'modelgain-agent-readiness/' );
				}
			)
		);
	}

	/**
	 * Return a stable, bounded list of ability names for actionable evidence.
	 *
	 * @param array<int,mixed> $abilities Ability evidence rows.
	 * @return string
	 */
	private function ability_names( array $abilities ): string {
		$names = array();
		foreach ( $abilities as $ability ) {
			if ( ! is_array( $ability ) ) {
				continue;
			}
			$name = trim( (string) ( $ability['name'] ?? '' ) );
			if ( '' !== $name ) {
				$names[] = $name;
			}
		}
		$names = array_values( array_unique( $names ) );
		sort( $names, SORT_STRING );
		$total = count( $names );
		$shown = array_slice( $names, 0, 5 );
		$text  = empty( $shown ) ? '(unnamed)' : implode( ', ', $shown );
		return $total > 5 ? $text . ' (+' . ( $total - 5 ) . ' more)' : $text;
	}

	/**
	 * Count non-comment robots.txt lines that do not have a basic field:value
	 * directive shape. This is intentionally only a syntax sanity check; it does
	 * not claim standards-complete robots policy validation.
	 *
	 * @param string $body robots.txt body.
	 * @return int
	 */
	private function malformed_robots_lines( string $body ): int {
		$malformed = 0;
		$lines     = preg_split( '/\R/u', $body );
		$lines     = is_array( $lines ) ? $lines : array();
		foreach ( $lines as $line ) {
			$line = trim( preg_replace( '/\s+#.*$/', '', (string) $line ) ?? (string) $line );
			if ( '' === $line || 0 === strpos( $line, '#' ) ) {
				continue;
			}
			if ( 1 !== preg_match( '/^[A-Za-z][A-Za-z0-9_-]*\s*:/', $line ) ) {
				++$malformed;
			}
		}
		return $malformed;
	}

	/**
	 * Check the only mandatory structural element in the current llms.txt
	 * proposal: an H1 at the start of the Markdown document (after an optional
	 * UTF-8 BOM and whitespace).
	 *
	 * @param string $body llms.txt body.
	 * @return bool
	 */
	private function has_llms_h1( string $body ): bool {
		$body = preg_replace( '/^\xEF\xBB\xBF/', '', $body ) ?? $body;
		return 1 === preg_match( '/\A\s*#(?!#)\s+\S/u', $body );
	}

	/**
	 * Recognize a minimal JSON Schema shape without pretending to perform a
	 * complete JSON Schema validation pass. WordPress owns registration-time
	 * schema validation; this audit only needs enough evidence to distinguish an
	 * empty/opaque map from an explicitly schema-shaped contract.
	 *
	 * @param array<string,mixed> $schema Schema.
	 * @return bool
	 */
	private function has_basic_json_schema_shape( array $schema ): bool {
		if ( empty( $schema ) ) {
			return false;
		}

		foreach ( array( 'type', '$ref', 'properties', 'items', 'enum', 'const', 'oneOf', 'anyOf', 'allOf', 'not' ) as $keyword ) {
			if ( array_key_exists( $keyword, $schema ) ) {
				return true;
			}
		}

		return false;
	}
}
