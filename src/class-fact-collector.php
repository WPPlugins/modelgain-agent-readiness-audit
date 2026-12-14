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
		// robots.txt only applies at the root of the host (RFC 9309), also when
		// WordPress runs in a subfolder; the policy is judged for the home path.
		$robots                = $this->request( self::origin_root( $home_url ) . 'robots.txt', 'ModelGain-Agent-Readiness-Audit/' . MODELGAIN_AGENT_READINESS_AUDIT_VERSION );
		$home_path             = (string) wp_parse_url( $home_url, PHP_URL_PATH );
		$robots['policy_path'] = '' === $home_path ? '/' : $home_path;
		$sitemap               = $this->sitemap( $robots, $home_url );
		$llms                  = $this->request( home_url( '/llms.txt' ), 'ModelGain-Agent-Readiness-Audit/' . MODELGAIN_AGENT_READINESS_AUDIT_VERSION );

		$facts = array(
			'site'          => array(
				'home_url'  => $home_url,
				'site_url'  => site_url( '/' ),
				'wordpress' => get_bloginfo( 'version' ),
				'php'       => PHP_VERSION,
			),
			'home'          => $home,
			'robots'        => $robots,
			'sitemap'       => $sitemap,
			'llms'          => $llms,
			'html'          => $html,
			'agents'        => $this->agent_differential( $home_url, $home ),
			'abilities'     => $this->ability_analyzer->collect(),
			'mcp'           => $this->mcp_facts(),
			'app_passwords' => $this->app_password_facts(),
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
	 * Scheme, host and port of a URL, ending in a slash.
	 *
	 * @param string $url URL.
	 * @return string
	 */
	private static function origin_root( string $url ): string {
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
			return trailingslashit( $url );
		}
		$scheme = isset( $parts['scheme'] ) ? $parts['scheme'] : 'https';
		$port   = isset( $parts['port'] ) ? ':' . (int) $parts['port'] : '';
		return $scheme . '://' . $parts['host'] . $port . '/';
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
			'routes'                   => $this->mcp_routes(),
		);
	}

	/**
	 * Inspect registered MCP-style REST routes without calling them.
	 *
	 * Covers the official adapter and third-party MCP server plugins: every
	 * route whose namespace or path has an "mcp" segment. Only the WordPress
	 * permission layer is inspected: each endpoint's permission callback is run
	 * once as a logged-out visitor, with no request sent and no route handler
	 * run. A callback that fails or cannot be run is reported as unchecked.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function mcp_routes(): array {
		if ( ! function_exists( 'rest_get_server' ) ) {
			return array();
		}
		$out = array();
		foreach ( rest_get_server()->get_routes() as $path => $endpoints ) {
			$path = (string) $path;
			if ( 1 !== preg_match( '/(?:^|[\/_-])mcp(?:$|[\/_-])/i', $path ) ) {
				continue;
			}
			$open      = 0;
			$unchecked = 0;
			$total     = 0;
			foreach ( (array) $endpoints as $endpoint ) {
				if ( ! is_array( $endpoint ) ) {
					continue;
				}
				++$total;
				$verdict = $this->anonymous_permission( $endpoint, $path );
				if ( 'open' === $verdict ) {
					++$open;
				} elseif ( 'unchecked' === $verdict ) {
					++$unchecked;
				}
			}
			$out[] = array(
				'path'                => $path,
				'endpoints'           => $total,
				'open_endpoints'      => $open,
				'unchecked_endpoints' => $unchecked,
			);
		}
		return $out;
	}

	/**
	 * Whether WordPress lets a logged-out visitor past one endpoint's permission check.
	 *
	 * @param array<string,mixed> $endpoint Endpoint definition.
	 * @param string              $path     Route path.
	 * @return string open, closed or unchecked.
	 */
	private function anonymous_permission( array $endpoint, string $path ): string {
		$callback = $endpoint['permission_callback'] ?? null;
		if ( null === $callback || '__return_true' === $callback ) {
			return 'open';
		}
		if ( '__return_false' === $callback ) {
			return 'closed';
		}
		if ( ! is_callable( $callback ) || ! class_exists( '\\WP_REST_Request' ) ) {
			return 'unchecked';
		}
		$methods = isset( $endpoint['methods'] ) && is_array( $endpoint['methods'] ) ? array_keys( array_filter( $endpoint['methods'] ) ) : array();
		if ( empty( $methods ) ) {
			$methods = array( 'GET' );
		}
		// Every method of the endpoint is checked: one open method makes the endpoint open.
		$verdict = 'closed';
		$user_id = get_current_user_id();
		wp_set_current_user( 0 );
		try {
			foreach ( $methods as $method ) {
				try {
					$result = call_user_func( $callback, new \WP_REST_Request( strtoupper( (string) $method ), $path ) );
				} catch ( \Throwable $e ) {
					$result = null;
				}
				if ( true === $result ) {
					$verdict = 'open';
					break;
				}
				if ( false !== $result && ! is_wp_error( $result ) ) {
					$verdict = 'unchecked';
				}
			}
		} finally {
			wp_set_current_user( $user_id );
		}
		return $verdict;
	}

	/**
	 * Count administrator Application Passwords without storing names.
	 *
	 * @return array<string,mixed>
	 */
	private function app_password_facts(): array {
		$available = function_exists( 'wp_is_application_passwords_available' ) && wp_is_application_passwords_available() && class_exists( '\\WP_Application_Passwords' );
		$facts     = array(
			'available'    => $available,
			'admins'       => 0,
			'admins_total' => 0,
			'admins_with'  => 0,
			'passwords'    => 0,
			'stale'        => 0,
			'stale_days'   => 90,
		);
		if ( ! $available ) {
			return $facts;
		}
		$cutoff                = time() - 90 * DAY_IN_SECONDS;
		$query                 = new \WP_User_Query(
			array(
				'role'        => 'administrator',
				'fields'      => 'ID',
				'number'      => 500,
				'count_total' => true,
			)
		);
		$ids                   = $query->get_results();
		$facts['admins_total'] = (int) $query->get_total();
		foreach ( (array) $ids as $user_id ) {
			++$facts['admins'];
			$passwords = \WP_Application_Passwords::get_user_application_passwords( (int) $user_id );
			if ( empty( $passwords ) ) {
				continue;
			}
			++$facts['admins_with'];
			foreach ( $passwords as $item ) {
				++$facts['passwords'];
				$last = isset( $item['last_used'] ) ? (int) $item['last_used'] : 0;
				if ( $last <= 0 || $last < $cutoff ) {
					++$facts['stale'];
				}
			}
		}
		return $facts;
	}
}
