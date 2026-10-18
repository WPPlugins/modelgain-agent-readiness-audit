<?php
/**
 * Shared audit fact collector.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Collects facts once so rules do not repeat probes.
 */
final class Fact_Collector {
	/**
	 * HTML analyzer.
	 *
	 * @var HTML_Analyzer
	 */
	private HTML_Analyzer $html_analyzer;

	/**
	 * Ability analyzer.
	 *
	 * @var Ability_Analyzer
	 */
	private Ability_Analyzer $ability_analyzer;

	/**
	 * Constructor.
	 *
	 * @param HTML_Analyzer    $html_analyzer    HTML analyzer.
	 * @param Ability_Analyzer $ability_analyzer Ability analyzer.
	 */
	public function __construct( HTML_Analyzer $html_analyzer, Ability_Analyzer $ability_analyzer ) {
		$this->html_analyzer    = $html_analyzer;
		$this->ability_analyzer = $ability_analyzer;
	}

	/**
	 * Collect bounded site facts.
	 *
	 * @return array<string,mixed>
	 */
	public function collect(): array {
		$home_url = home_url( '/' );
		$home     = $this->request( $home_url, 'ModelGain-Agent-Readiness-Audit/' . MODELGAIN_AGENT_READINESS_AUDIT_VERSION );
		$html     = ! empty( $home['body'] ) ? $this->html_analyzer->analyze( (string) $home['body'] ) : array();
		$robots   = $this->request( home_url( '/robots.txt' ), 'ModelGain-Agent-Readiness-Audit/' . MODELGAIN_AGENT_READINESS_AUDIT_VERSION );
		$sitemap  = $this->sitemap( $robots, $home_url );
		$llms     = $this->request( home_url( '/llms.txt' ), 'ModelGain-Agent-Readiness-Audit/' . MODELGAIN_AGENT_READINESS_AUDIT_VERSION );

		$facts = array(
			'site'      => array(
				'home_url'  => $home_url,
				'site_url'  => site_url( '/' ),
				'wordpress' => get_bloginfo( 'version' ),
				'php'       => PHP_VERSION,
			),
			'home'      => $home,
			'robots'    => $robots,
			'sitemap'   => $sitemap,
			'llms'      => $llms,
			'html'      => $html,
			'agents'    => $this->agent_differential( $home_url, $home ),
			'abilities' => $this->ability_analyzer->collect(),
			'mcp'       => $this->mcp_facts(),
		);

		/**
		 * Filters collected audit facts before rule evaluation.
		 *
		 * Extensions must preserve the core keys they do not own.
		 *
		 * @param array<string,mixed> $facts Collected facts.
		 */
		return (array) apply_filters( 'modelgain_agent_readiness_facts', $facts );
	}

	/**
	 * Execute a bounded same-origin GET without redirects or credentials.
	 *
	 * @param string $url        URL.
	 * @param string $user_agent User agent.
	 * @return array<string,mixed>
	 */
	private function request( string $url, string $user_agent ): array {
		if ( ! URL_Policy::is_same_origin( $url, home_url( '/' ) ) ) {
			return array(
				'url'   => $url,
				'ok'    => false,
				'error' => 'blocked_cross_origin',
			);
		}

		$args = array(
			'timeout'             => 3,
			'redirection'         => 0,
			'limit_response_size' => 524288,
			'user-agent'          => $user_agent,
			'headers'             => array(
				'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5',
			),
		);
		$args = (array) apply_filters( 'modelgain_agent_readiness_http_args', $args, $url );
		unset( $args['cookies'], $args['body'], $args['filename'] );
		$args['method']              = 'GET';
		$args['headers']             = array(
			'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5',
		);
		$args['redirection']         = 0;
		$args['limit_response_size'] = min( 524288, max( 1024, (int) ( $args['limit_response_size'] ?? 524288 ) ) );
		$args['timeout']             = min( 5, max( 1, (int) ( $args['timeout'] ?? 3 ) ) );
		$args['user-agent']          = $user_agent;
		$args['blocking']            = true;
		$args['stream']              = false;
		$args['sslverify']           = true;

		$response = wp_remote_get( $url, $args );
		if ( is_wp_error( $response ) ) {
			return array(
				'url'   => $url,
				'ok'    => false,
				'error' => $response->get_error_code(),
			);
		}

		$body = (string) wp_remote_retrieve_body( $response );
		return array(
			'url'          => $url,
			'ok'           => true,
			'code'         => (int) wp_remote_retrieve_response_code( $response ),
			'content_type' => strtolower( (string) wp_remote_retrieve_header( $response, 'content-type' ) ),
			'x_robots_tag' => strtolower( (string) wp_remote_retrieve_header( $response, 'x-robots-tag' ) ),
			'location'     => (string) wp_remote_retrieve_header( $response, 'location' ),
			'body'         => $body,
			'body_sha256'  => hash( 'sha256', $body ),
			'body_bytes'   => strlen( $body ),
		);
	}

	/**
	 * Discover one same-origin sitemap candidate and probe it.
	 *
	 * @param array<string,mixed> $robots   Robots response.
	 * @param string              $home_url Site origin.
	 * @return array<string,mixed>
	 */
	private function sitemap( array $robots, string $home_url ): array {
		$candidate = home_url( '/wp-sitemap.xml' );
		if ( 200 === (int) ( $robots['code'] ?? 0 ) && ! empty( $robots['body'] ) && preg_match_all( '/^\s*Sitemap:\s*(\S+)\s*$/im', (string) $robots['body'], $matches ) ) {
			foreach ( $matches[1] as $url ) {
				if ( URL_Policy::is_same_origin( (string) $url, $home_url ) ) {
					$candidate = (string) $url;
					break;
				}
			}
		}
		return $this->request( $candidate, 'ModelGain-Agent-Readiness-Audit/' . MODELGAIN_AGENT_READINESS_AUDIT_VERSION );
	}

	/**
	 * Collect same-origin response differences for representative agent user agents.
	 *
	 * @param string              $home_url Home URL.
	 * @param array<string,mixed> $baseline Baseline homepage response.
	 * @return array<string,array<string,mixed>>
	 */
	private function agent_differential( string $home_url, array $baseline ): array {
		if ( empty( $baseline['ok'] ) ) {
			$unknown = array(
				'url'   => $home_url,
				'ok'    => false,
				'error' => 'baseline_unavailable',
			);
			return array(
				'chatgpt-user' => $unknown,
				'claudebot'    => $unknown,
			);
		}

		return array(
			'chatgpt-user' => $this->request( $home_url, 'ChatGPT-User/1.0' ),
			'claudebot'    => $this->request( $home_url, 'ClaudeBot/1.0' ),
		);
	}

	/**
	 * Collect local MCP Adapter evidence without making MCP requests.
	 *
	 * @return array<string,mixed>
	 */
	private function mcp_facts(): array {
		$detected = class_exists( '\\WP\\MCP\\Core\\McpAdapter' );
		$route    = null;
		if ( $detected && function_exists( 'rest_get_server' ) ) {
			foreach ( array_keys( rest_get_server()->get_routes() ) as $path ) {
				if ( false !== strpos( (string) $path, '/mcp/' ) || false !== strpos( (string) $path, 'mcp-adapter' ) ) {
					$route = (string) $path;
					break;
				}
			}
		}

		return array(
			'detected'                 => $detected,
			'version'                  => defined( 'WP_MCP_VERSION' ) ? (string) constant( 'WP_MCP_VERSION' ) : '',
			'route'                    => $route,
			'observability_capability' => $detected,
		);
	}
}
