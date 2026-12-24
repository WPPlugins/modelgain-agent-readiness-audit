<?php
/**
 * Redacted, shareable Agent Readiness Scorecard generator.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Builds redacted scorecard view models, standalone HTML, and text summaries.
 */
final class Scorecard {
	/**
	 * Canonical WordPress.org directory URL.
	 */
	public const WPORG_URL = 'https://wordpress.org/plugins/modelgain-agent-readiness-audit/';

	/**
	 * Canonical product homepage URL.
	 */
	public const PRODUCT_URL = 'https://modelgain.com/products/agent-readiness-audit/';

	/**
	 * Maximum priority findings shown on a compact scorecard.
	 */
	public const MAX_HIGHLIGHTS = 5;

	/**
	 * Domain weights matching Scoring::DOMAIN_WEIGHTS.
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
	 * Build a strictly redacted scorecard view model from a stored report.
	 *
	 * Raw evidence text, internal REST routes, sitemap URLs, ability names,
	 * site_url paths, and WordPress/PHP versions are never included.
	 *
	 * @param array<string,mixed> $report              Stored audit report.
	 * @param bool                $include_host        Whether to include the sanitized site host.
	 * @param bool                $include_attribution Whether to include opt-in ModelGain attribution and how-to-run instructions.
	 * @return array<string,mixed>
	 */
	public function build( array $report, bool $include_host = false, bool $include_attribution = false ): array {
		$score      = isset( $report['score'] ) && is_array( $report['score'] ) ? $report['score'] : array();
		$site       = isset( $report['site'] ) && is_array( $report['site'] ) ? $report['site'] : array();
		$comparison = isset( $report['comparison'] ) && is_array( $report['comparison'] ) ? $report['comparison'] : null;
		$raw_counts = isset( $score['counts'] ) && is_array( $score['counts'] ) ? $score['counts'] : array();
		$raw_domain = isset( $score['domains'] ) && is_array( $score['domains'] ) ? $score['domains'] : array();

		$profile = strtolower( (string) ( $report['profile'] ?? 'read' ) );
		if ( ! in_array( $profile, array( 'read', 'act', 'manage' ), true ) ) {
			$profile = 'read';
		}

		$overall    = isset( $score['overall'] ) && is_numeric( $score['overall'] ) ? max( 0, min( 100, (int) $score['overall'] ) ) : null;
		$confidence = max( 0, min( 100, (int) ( $score['confidence'] ?? 0 ) ) );
		$cap        = isset( $score['cap'] ) && is_numeric( $score['cap'] ) ? max( 0, min( 100, (int) $score['cap'] ) ) : null;

		$counts = array(
			'Fail'           => max( 0, (int) ( $raw_counts['Fail'] ?? 0 ) ),
			'Warning'        => max( 0, (int) ( $raw_counts['Warning'] ?? 0 ) ),
			'Unknown'        => max( 0, (int) ( $raw_counts['Unknown'] ?? 0 ) ),
			'Pass'           => max( 0, (int) ( $raw_counts['Pass'] ?? 0 ) ),
			'Not Applicable' => max( 0, (int) ( $raw_counts['Not Applicable'] ?? 0 ) ),
		);

		$domains = array();
		foreach ( self::DOMAIN_WEIGHTS as $name => $weight ) {
			$value     = array_key_exists( $name, $raw_domain ) && is_numeric( $raw_domain[ $name ] )
				? max( 0, min( 100, (int) $raw_domain[ $name ] ) )
				: null;
			$domains[] = array(
				'name'   => $name,
				'weight' => $weight,
				'score'  => $value,
				'tone'   => $this->score_tone( $value, null ),
			);
		}

		$actionable = $this->prioritized_highlights( isset( $report['findings'] ) && is_array( $report['findings'] ) ? $report['findings'] : array() );
		$highlights = array_slice( $actionable, 0, self::MAX_HIGHLIGHTS );
		$remaining  = max( 0, count( $actionable ) - count( $highlights ) );

		$site_host = $include_host ? $this->extract_host( (string) ( $site['home_url'] ?? '' ) ) : '';

		$generated_at   = (string) ( $report['generated_at'] ?? '' );
		$generated_date = $this->format_utc_date( $generated_at );

		$delta = null;
		if ( is_array( $comparison ) ) {
			$overall_delta    = isset( $comparison['overall_delta'] ) && is_numeric( $comparison['overall_delta'] ) ? (int) $comparison['overall_delta'] : null;
			$confidence_delta = isset( $comparison['confidence_delta'] ) && is_numeric( $comparison['confidence_delta'] ) ? (int) $comparison['confidence_delta'] : null;
			if ( null !== $overall_delta || null !== $confidence_delta ) {
				$delta = array(
					'overall'    => $overall_delta,
					'confidence' => $confidence_delta,
				);
			}
		}

		$redaction_note = $include_host && '' !== $site_host
			? 'Site host included by choice. Server versions, internal routes, sitemap paths, and ability names are omitted.'
			: 'Site identity, server versions, internal routes, sitemap paths, and ability names are omitted.';

		$attribution = $include_attribution
			? array(
				'plugin_name' => 'ModelGain Agent Readiness Audit',
				'wporg_url'   => self::WPORG_URL,
				'product_url' => self::PRODUCT_URL,
				'cli_command' => 'wp modelgain agent-readiness audit --profile=' . $profile,
				'how_to_run'  => 'Install "ModelGain Agent Readiness Audit" from WordPress.org, then open Tools > Agent Readiness.',
			)
			: null;

		return array(
			'profile'              => $profile,
			'profile_label'        => ucfirst( $profile ),
			'ruleset_version'      => $this->clean_token( (string) ( $report['ruleset_version'] ?? '' ) ),
			'generated_at'         => $generated_at,
			'generated_date'       => $generated_date,
			'include_host'         => $include_host && '' !== $site_host,
			'site_host'            => $site_host,
			'overall'              => $overall,
			'tone'                 => $this->score_tone( $overall, $cap ),
			'tone_caption'         => $this->tone_caption( $overall, $cap ),
			'confidence'           => $confidence,
			'cap'                  => $cap,
			'delta'                => $delta,
			'domains'              => $domains,
			'counts'               => $counts,
			'highlights'           => $highlights,
			'remaining_highlights' => $remaining,
			'redaction_note'       => $redaction_note,
			'scope_notice'         => 'Point-in-time local diagnostic snapshot — not a certification or compliance attestation.',
			'include_attribution'  => $include_attribution,
			'attribution'          => $attribution,
		);
	}

	/**
	 * Extract a clean hostname without scheme, credentials, port, path, or query.
	 *
	 * @param string $url URL.
	 * @return string
	 */
	public function extract_host( string $url ): string {
		$host = wp_parse_url( $url, PHP_URL_HOST );
		if ( ! is_string( $host ) || '' === trim( $host ) ) {
			return '';
		}
		$clean = preg_replace( '/[^a-z0-9.\-]/', '', strtolower( trim( $host ) ) );
		return is_string( $clean ) ? trim( $clean, '.' ) : '';
	}

	/**
	 * Build a self-contained, zero-network, accessible HTML scorecard document.
	 *
	 * @param array<string,mixed> $report              Stored audit report.
	 * @param bool                $include_host        Include sanitized site host.
	 * @param bool                $include_attribution Include opt-in ModelGain attribution and how-to-run link.
	 * @return string
	 */
	public function html( array $report, bool $include_host = false, bool $include_attribution = false ): string {
		$data  = $this->build( $report, $include_host, $include_attribution );
		$title = $data['include_host'] && '' !== $data['site_host']
			? $data['site_host'] . ' — AI Agent Readiness Scorecard (' . $data['profile_label'] . ')'
			: 'AI Agent Readiness Scorecard (' . $data['profile_label'] . ')';

		$card = $this->render_card( $data, false );
		$css  = $this->standalone_css();

		$lines = array(
			'<!DOCTYPE html>',
			'<html lang="en">',
			'<head>',
			'<meta charset="utf-8">',
			'<meta name="viewport" content="width=device-width, initial-scale=1">',
			'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\';">',
			'<title>' . esc_html( $title ) . '</title>',
			'<style>' . $css . '</style>',
			'</head>',
			'<body>',
			'<main class="ara-sc-page">',
			$card,
			'</main>',
			'</body>',
			'</html>',
		);

		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Build a concise, redacted plain-text / Markdown scorecard summary.
	 *
	 * @param array<string,mixed> $report              Stored audit report.
	 * @param bool                $include_host        Include sanitized site host.
	 * @param bool                $include_attribution Include opt-in ModelGain attribution and how-to-run link.
	 * @return string
	 */
	public function text_summary( array $report, bool $include_host = false, bool $include_attribution = false ): string {
		$data  = $this->build( $report, $include_host, $include_attribution );
		$title = $data['include_host'] && '' !== $data['site_host']
			? 'AI Agent Readiness Scorecard — ' . $data['site_host'] . ' (' . $data['profile_label'] . ' profile)'
			: 'AI Agent Readiness Scorecard — ' . $data['profile_label'] . ' profile';

		$overall = null === $data['overall'] ? 'N/A' : (string) $data['overall'] . '/100';
		$meta    = 'Overall: ' . $overall . ' | Confidence: ' . (int) $data['confidence'] . '%';
		if ( null !== $data['cap'] ) {
			$meta .= ' | Safety cap: ' . (int) $data['cap'];
		}
		if ( '' !== $data['ruleset_version'] ) {
			$meta .= ' | Ruleset ' . $data['ruleset_version'];
		}
		if ( '' !== $data['generated_date'] ) {
			$meta .= ' | ' . $data['generated_date'];
		}

		$lines = array(
			$title,
			$meta,
			'',
			'Domains:',
		);

		foreach ( $data['domains'] as $domain ) {
			$score_text = null === $domain['score'] ? 'N/A' : (string) $domain['score'] . '/100';
			$lines[]    = '- ' . (string) $domain['name'] . ' (' . (int) $domain['weight'] . '%): ' . $score_text;
		}

		$counts  = $data['counts'];
		$lines[] = '';
		$lines[] = sprintf(
			'Checks: Fail %d | Warning %d | Unknown %d | Pass %d | N/A %d',
			(int) $counts['Fail'],
			(int) $counts['Warning'],
			(int) $counts['Unknown'],
			(int) $counts['Pass'],
			(int) $counts['Not Applicable']
		);

		if ( ! empty( $data['highlights'] ) ) {
			$lines[] = '';
			$lines[] = 'Priority items (redacted):';
			foreach ( $data['highlights'] as $item ) {
				$lines[] = sprintf(
					'- [%s] %s (%s) — %s',
					(string) $item['id'],
					(string) $item['status'],
					(string) $item['severity'],
					(string) $item['title']
				);
			}
			if ( (int) $data['remaining_highlights'] > 0 ) {
				$lines[] = '- +' . (int) $data['remaining_highlights'] . ' more finding(s) in full local audit';
			}
		} else {
			$lines[] = '';
			$lines[] = 'Priority items: None (no Fail, Warning, or Unknown findings in applicable rules).';
		}

		$lines[] = '';
		$lines[] = (string) $data['scope_notice'];
		$lines[] = (string) $data['redaction_note'];

		if ( $data['include_attribution'] && is_array( $data['attribution'] ) ) {
			$lines[] = '';
			$lines[] = 'Audited locally with ' . (string) $data['attribution']['plugin_name'];
			$lines[] = 'Run this free read-only audit on your WordPress site: ' . (string) $data['attribution']['wporg_url'];
		}

		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Render the scorecard HTML card (used in both admin preview and standalone HTML).
	 *
	 * When $is_preview is true, optional host and attribution blocks are rendered
	 * with hidden attributes so the authenticated admin preview can toggle them
	 * immediately without DOM string injection. In exported HTML ($is_preview = false),
	 * disabled sections are completely omitted from the output.
	 *
	 * @param array<string,mixed> $data          Scorecard view model from build().
	 * @param bool                $is_preview    Whether rendering inside wp-admin live preview.
	 * @param string              $preview_host  Sanitized host available when admin toggles include_host in preview.
	 * @return string
	 */
	public function render_card( array $data, bool $is_preview = false, string $preview_host = '' ): string {
		$overall       = $data['overall'];
		$tone          = (string) ( $data['tone'] ?? 'neutral' );
		$confidence    = (int) ( $data['confidence'] ?? 0 );
		$cap           = $data['cap'];
		$profile_label = (string) ( $data['profile_label'] ?? 'Read' );
		$profile_slug  = (string) ( $data['profile'] ?? 'read' );
		$ruleset       = (string) ( $data['ruleset_version'] ?? '' );
		$date_label    = (string) ( $data['generated_date'] ?? '' );
		$counts        = isset( $data['counts'] ) && is_array( $data['counts'] ) ? $data['counts'] : array();
		$domains       = isset( $data['domains'] ) && is_array( $data['domains'] ) ? $data['domains'] : array();
		$highlights    = isset( $data['highlights'] ) && is_array( $data['highlights'] ) ? $data['highlights'] : array();
		$remaining     = (int) ( $data['remaining_highlights'] ?? 0 );
		$delta         = isset( $data['delta'] ) && is_array( $data['delta'] ) ? $data['delta'] : null;

		$radius        = 48;
		$circumference = 2 * M_PI * $radius;
		$progress      = null === $overall ? 0.0 : ( $overall / 100.0 );
		$dash_offset   = $circumference * ( 1.0 - $progress );
		$score_text    = null === $overall ? '—' : (string) $overall;
		$aria_score    = null === $overall
			? 'Overall readiness score unavailable'
			: sprintf( 'Overall readiness score %d out of 100', (int) $overall );

		$show_host = ! empty( $data['include_host'] ) && '' !== (string) ( $data['site_host'] ?? '' );
		$host_text = $show_host ? (string) $data['site_host'] : $preview_host;

		$show_attr   = ! empty( $data['include_attribution'] ) && is_array( $data['attribution'] );
		$attr_plugin = 'ModelGain Agent Readiness Audit';
		$attr_url    = self::WPORG_URL;
		$attr_howto  = 'Install "ModelGain Agent Readiness Audit" from WordPress.org, then open Tools > Agent Readiness (or run: wp modelgain agent-readiness audit --profile=' . $profile_slug . ').';

		ob_start();
		?>
		<article class="ara-sc" aria-label="<?php echo esc_attr( 'AI Agent Readiness Scorecard' ); ?>">
			<header class="ara-sc__header">
				<div class="ara-sc__title-group">
					<div class="ara-sc__kicker">AI Agent Readiness Scorecard</div>
					<h3 class="ara-sc__title">
						<?php if ( $is_preview ) : ?>
							<span class="ara-sc__host-prefix" data-ara-sc-host-prefix <?php echo $show_host ? '' : 'hidden'; ?>><?php echo esc_html( $host_text ); ?> — </span>
						<?php elseif ( $show_host ) : ?>
							<span class="ara-sc__host-prefix"><?php echo esc_html( $host_text ); ?> — </span>
						<?php endif; ?>
						<span><?php echo esc_html( $profile_label . ' Profile Snapshot' ); ?></span>
					</h3>
				</div>
				<dl class="ara-sc__meta">
					<div>
						<dt>Date</dt>
						<dd><?php echo esc_html( '' !== $date_label ? $date_label : '—' ); ?></dd>
					</div>
					<div>
						<dt>Ruleset</dt>
						<dd><?php echo esc_html( '' !== $ruleset ? $ruleset : '—' ); ?></dd>
					</div>
					<div>
						<dt>Scope</dt>
						<dd>Local diagnostic · Not a certification</dd>
					</div>
				</dl>
			</header>

			<section class="ara-sc__summary" aria-label="Score and evidence summary">
				<div class="ara-sc__gauge-block">
					<svg class="ara-sc__ring ara-sc__ring--<?php echo esc_attr( $tone ); ?>" viewBox="0 0 120 120" width="112" height="112" role="img" aria-label="<?php echo esc_attr( $aria_score ); ?>">
						<circle class="ara-sc__ring-track" cx="60" cy="60" r="<?php echo esc_attr( (string) $radius ); ?>" fill="none" stroke-width="10" />
						<circle class="ara-sc__ring-fill" cx="60" cy="60" r="<?php echo esc_attr( (string) $radius ); ?>" fill="none" stroke-width="10" stroke-linecap="round" stroke-dasharray="<?php echo esc_attr( sprintf( '%.2f', $circumference ) ); ?>" stroke-dashoffset="<?php echo esc_attr( sprintf( '%.2f', $dash_offset ) ); ?>" transform="rotate(-90 60 60)" />
						<text class="ara-sc__ring-value" x="60" y="58" text-anchor="middle"><?php echo esc_html( $score_text ); ?></text>
						<text class="ara-sc__ring-sub" x="60" y="76" text-anchor="middle">/ 100</text>
					</svg>
					<div class="ara-sc__gauge-copy">
						<div class="ara-sc__label">Overall Readiness</div>
						<div class="ara-sc__tone-label ara-sc__tone-label--<?php echo esc_attr( $tone ); ?>"><?php echo esc_html( $this->tone_caption( $overall, $cap ) ); ?></div>
						<?php if ( null !== $cap ) : ?>
							<div class="ara-sc__cap">Capped at <?php echo esc_html( (string) $cap ); ?> due to a Critical safety failure</div>
						<?php endif; ?>
						<?php if ( is_array( $delta ) && null !== $delta['overall'] ) : ?>
							<div class="ara-sc__delta">vs previous <?php echo esc_html( $profile_label ); ?> run: <?php echo esc_html( $this->signed( (int) $delta['overall'] ) ); ?> pts</div>
						<?php endif; ?>
					</div>
				</div>

				<div class="ara-sc__evidence-block">
					<div class="ara-sc__confidence-row">
						<span class="ara-sc__label">Evidence Confidence</span>
						<strong class="ara-sc__num"><?php echo esc_html( $confidence . '%' ); ?></strong>
					</div>
					<div class="ara-sc__bar" aria-hidden="true">
						<span class="ara-sc__bar-fill ara-sc__bar-fill--accent" style="width: <?php echo esc_attr( (string) $confidence ); ?>%;"></span>
					</div>
					<p class="ara-sc__hint">Unknown checks are excluded from the score denominator and lower confidence instead of counting as failures.</p>

					<ul class="ara-sc__ledger" aria-label="Rule status counts">
						<?php
						$ledger = array(
							'Fail'           => array( 'Fail', 'fail' ),
							'Warning'        => array( 'Warning', 'warning' ),
							'Unknown'        => array( 'Unknown', 'unknown' ),
							'Pass'           => array( 'Pass', 'pass' ),
							'Not Applicable' => array( 'N/A', 'na' ),
						);
						foreach ( $ledger as $key => $meta ) :
							?>
							<li class="ara-sc__ledger-item">
								<span class="ara-sc__dot ara-sc__dot--<?php echo esc_attr( $meta[1] ); ?>" aria-hidden="true"></span>
								<span><?php echo esc_html( $meta[0] ); ?></span>
								<strong class="ara-sc__num"><?php echo esc_html( (string) (int) ( $counts[ $key ] ?? 0 ) ); ?></strong>
							</li>
						<?php endforeach; ?>
					</ul>
				</div>
			</section>

			<section class="ara-sc__domains" aria-label="Domain breakdown">
				<h4 class="ara-sc__section-title">Domain Breakdown</h4>
				<div class="ara-sc__domain-list">
					<?php foreach ( $domains as $domain ) : ?>
						<?php
						$d_score = $domain['score'];
						$d_tone  = (string) ( $domain['tone'] ?? 'neutral' );
						$d_width = null === $d_score ? 0 : (int) $d_score;
						?>
						<div class="ara-sc__domain-row">
							<div class="ara-sc__domain-name">
								<span><?php echo esc_html( (string) $domain['name'] ); ?></span>
								<span class="ara-sc__domain-weight"><?php echo esc_html( (int) $domain['weight'] . '% wt' ); ?></span>
							</div>
							<div class="ara-sc__bar ara-sc__bar--domain" aria-hidden="true">
								<span class="ara-sc__bar-fill ara-sc__bar-fill--<?php echo esc_attr( $d_tone ); ?>" style="width: <?php echo esc_attr( (string) $d_width ); ?>%;"></span>
							</div>
							<div class="ara-sc__domain-val ara-sc__num"><?php echo esc_html( null === $d_score ? 'N/A' : (string) $d_score . '/100' ); ?></div>
						</div>
					<?php endforeach; ?>
				</div>
			</section>

			<section class="ara-sc__highlights" aria-label="Priority findings">
				<div class="ara-sc__section-head">
					<h4 class="ara-sc__section-title">Priority Findings</h4>
					<span class="ara-sc__section-sub">Rule IDs and titles only · sensitive paths omitted</span>
				</div>
				<?php if ( empty( $highlights ) ) : ?>
					<p class="ara-sc__empty">No Fail, Warning, or Unknown findings in applicable rules for this profile.</p>
				<?php else : ?>
					<ul class="ara-sc__finding-list">
						<?php foreach ( $highlights as $item ) : ?>
							<?php $st_class = strtolower( str_replace( ' ', '-', (string) $item['status'] ) ); ?>
							<li class="ara-sc__finding-row">
								<code class="ara-sc__finding-id"><?php echo esc_html( (string) $item['id'] ); ?></code>
								<span class="ara-sc__status ara-sc__status--<?php echo esc_attr( $st_class ); ?>"><?php echo esc_html( (string) $item['status'] ); ?></span>
								<span class="ara-sc__finding-title"><?php echo esc_html( (string) $item['title'] ); ?></span>
								<span class="ara-sc__finding-meta"><?php echo esc_html( (string) $item['severity'] . ' · ' . (string) $item['domain'] ); ?></span>
							</li>
						<?php endforeach; ?>
					</ul>
					<?php if ( $remaining > 0 ) : ?>
						<p class="ara-sc__more">+<?php echo esc_html( (string) $remaining ); ?> additional non-pass finding(s) available in the full local report.</p>
					<?php endif; ?>
				<?php endif; ?>
			</section>

			<footer class="ara-sc__footer">
				<p class="ara-sc__disclaimer">
					<strong>Diagnostic scope:</strong> <?php echo esc_html( (string) $data['scope_notice'] ); ?>
					<span data-ara-sc-redaction><?php echo esc_html( (string) $data['redaction_note'] ); ?></span>
				</p>
				<?php if ( $is_preview || $show_attr ) : ?>
					<div class="ara-sc__attribution" data-ara-sc-attribution <?php echo $show_attr ? '' : 'hidden'; ?>>
						<div class="ara-sc__attr-title">Audited locally with <?php echo esc_html( $attr_plugin ); ?></div>
						<div class="ara-sc__attr-copy">
							Run this free read-only audit on your own WordPress site:
							<a href="<?php echo esc_url( $attr_url ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( str_replace( 'https://', '', $attr_url ) ); ?></a>
							— <?php echo esc_html( $attr_howto ); ?>
						</div>
					</div>
				<?php endif; ?>
			</footer>
		</article>
		<?php
		$output = ob_get_clean();
		return is_string( $output ) ? trim( $output ) : '';
	}

	/**
	 * Return prioritized actionable findings with only safe, redacted fields.
	 *
	 * @param array<int,mixed> $findings Raw findings.
	 * @return array<int,array<string,string>>
	 */
	private function prioritized_highlights( array $findings ): array {
		$status_order   = array(
			'Fail'    => 0,
			'Warning' => 1,
			'Unknown' => 2,
		);
		$severity_order = array(
			'Critical' => 0,
			'High'     => 1,
			'Medium'   => 2,
			'Low'      => 3,
			'Info'     => 4,
		);

		$filtered = array();
		foreach ( $findings as $finding ) {
			if ( ! is_array( $finding ) ) {
				continue;
			}
			$status = (string) ( $finding['status'] ?? '' );
			if ( ! isset( $status_order[ $status ] ) ) {
				continue;
			}
			$filtered[] = array(
				'id'       => $this->clean_token( (string) ( $finding['id'] ?? '' ) ),
				'domain'   => (string) ( $finding['domain'] ?? '' ),
				'severity' => (string) ( $finding['severity'] ?? 'Info' ),
				'status'   => $status,
				'title'    => (string) ( $finding['title'] ?? '' ),
			);
		}

		usort(
			$filtered,
			static function ( array $left, array $right ) use ( $status_order, $severity_order ): int {
				$ls = $status_order[ $left['status'] ];
				$rs = $status_order[ $right['status'] ];
				if ( $ls !== $rs ) {
					return $ls <=> $rs;
				}
				$lsev = $severity_order[ $left['severity'] ] ?? 9;
				$rsev = $severity_order[ $right['severity'] ] ?? 9;
				if ( $lsev !== $rsev ) {
					return $lsev <=> $rsev;
				}
				return strcmp( $left['id'], $right['id'] );
			}
		);

		return $filtered;
	}

	/**
	 * Determine semantic tone for a numeric score.
	 *
	 * @param int|null $score Score.
	 * @param int|null $cap   Optional safety cap.
	 * @return string
	 */
	private function score_tone( ?int $score, ?int $cap ): string {
		if ( null === $score ) {
			return 'neutral';
		}
		if ( null !== $cap || $score < 50 ) {
			return 'critical';
		}
		if ( $score < 80 ) {
			return 'caution';
		}
		return 'good';
	}

	/**
	 * Short honest score caption (never claims certification).
	 *
	 * @param int|null $score Score.
	 * @param int|null $cap   Cap.
	 * @return string
	 */
	private function tone_caption( ?int $score, ?int $cap ): string {
		if ( null === $score ) {
			return 'Insufficient scored evidence';
		}
		if ( null !== $cap ) {
			return 'Safety-capped — action required';
		}
		if ( $score >= 80 ) {
			return 'Strong baseline signals';
		}
		if ( $score >= 50 ) {
			return 'Review recommended';
		}
		return 'Material gaps detected';
	}

	/**
	 * Format an ISO timestamp in UTC for portable scorecards.
	 *
	 * @param string $iso Timestamp.
	 * @return string
	 */
	private function format_utc_date( string $iso ): string {
		$ts = strtotime( $iso );
		return false === $ts ? '' : gmdate( 'Y-m-d H:i', $ts ) . ' UTC';
	}

	/**
	 * Clean short identifier token.
	 *
	 * @param string $value Token.
	 * @return string
	 */
	private function clean_token( string $value ): string {
		$clean = preg_replace( '/[^A-Za-z0-9._\-]/', '', trim( $value ) );
		return is_string( $clean ) ? $clean : '';
	}

	/**
	 * Format a signed integer delta.
	 *
	 * @param int $value Delta.
	 * @return string
	 */
	private function signed( int $value ): string {
		return $value > 0 ? '+' . $value : (string) $value;
	}

	/**
	 * Self-contained light-first CSS for the exported standalone HTML scorecard.
	 *
	 * @return string
	 */
	private function standalone_css(): string {
		return <<<'CSS'
:root{color-scheme:light;--bg:#f4f6f8;--card:#ffffff;--ink:#0f172a;--muted:#475569;--line:#dbe2ea;--accent:#1d4ed8;--good:#15803d;--good-bg:#ecfdf5;--good-ink:#166534;--caution:#b45309;--caution-bg:#fffbeb;--caution-ink:#92400e;--critical:#b91c1c;--critical-bg:#fef2f2;--critical-ink:#991b1b;--unknown-bg:#eef2ff;--unknown-ink:#3730a3}
*{box-sizing:border-box}
body{margin:0;padding:28px 16px;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,"Helvetica Neue",sans-serif;line-height:1.45;-webkit-font-smoothing:antialiased}
.ara-sc-page{max-width:860px;margin:0 auto}
.ara-sc{background:var(--card);border:1px solid var(--line);border-top:4px solid var(--accent);border-radius:10px;padding:28px;box-shadow:0 1px 2px rgba(15,23,42,.05)}
.ara-sc__header{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;padding-bottom:20px;border-bottom:1px solid var(--line)}
.ara-sc__kicker{font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--accent)}
.ara-sc__title{margin:6px 0 0;font-size:22px;line-height:1.25;font-weight:700;color:var(--ink)}
.ara-sc__meta{margin:0;flex:0 0 auto;display:grid;gap:4px;text-align:right;font-size:12px;color:var(--muted);white-space:nowrap}
.ara-sc__meta div{display:flex;justify-content:flex-end;gap:8px}
.ara-sc__meta dt{font-weight:600;color:var(--ink)}
.ara-sc__meta dd{margin:0;font-variant-numeric:tabular-nums}
.ara-sc__summary{display:grid;grid-template-columns:minmax(240px,1fr) minmax(260px,1.25fr);gap:24px;padding:22px 0;border-bottom:1px solid var(--line);align-items:center}
.ara-sc__gauge-block{display:flex;align-items:center;gap:18px}
.ara-sc__ring{flex:0 0 auto}
.ara-sc__ring-track{stroke:#e5e9f0}
.ara-sc__ring--good .ara-sc__ring-fill{stroke:var(--good)}
.ara-sc__ring--caution .ara-sc__ring-fill{stroke:var(--caution)}
.ara-sc__ring--critical .ara-sc__ring-fill{stroke:var(--critical)}
.ara-sc__ring--neutral .ara-sc__ring-fill{stroke:#94a3b8}
.ara-sc__ring-value{font-size:30px;font-weight:750;fill:var(--ink);font-variant-numeric:tabular-nums}
.ara-sc__ring-sub{font-size:12px;font-weight:600;fill:var(--muted)}
.ara-sc__label{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.ara-sc__tone-label{margin-top:4px;font-size:15px;font-weight:700}
.ara-sc__tone-label--good{color:var(--good-ink)}
.ara-sc__tone-label--caution{color:var(--caution-ink)}
.ara-sc__tone-label--critical{color:var(--critical-ink)}
.ara-sc__tone-label--neutral{color:var(--muted)}
.ara-sc__cap{margin-top:6px;display:inline-block;padding:3px 8px;border-radius:4px;background:var(--critical-bg);color:var(--critical-ink);font-size:12px;font-weight:600}
.ara-sc__delta{margin-top:6px;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.ara-sc__confidence-row{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px}
.ara-sc__num{font-variant-numeric:tabular-nums}
.ara-sc__bar{height:8px;background:#e8edf3;border-radius:999px;overflow:hidden}
.ara-sc__bar-fill{display:block;height:100%;border-radius:999px}
.ara-sc__bar-fill--accent{background:var(--accent)}
.ara-sc__bar-fill--good{background:var(--good)}
.ara-sc__bar-fill--caution{background:var(--caution)}
.ara-sc__bar-fill--critical{background:var(--critical)}
.ara-sc__bar-fill--neutral{background:#cbd5e1}
.ara-sc__hint{margin:8px 0 14px;font-size:12px;color:var(--muted)}
.ara-sc__ledger{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:10px 16px;font-size:13px}
.ara-sc__ledger-item{display:inline-flex;align-items:center;gap:6px;color:var(--muted)}
.ara-sc__ledger-item strong{color:var(--ink)}
.ara-sc__dot{width:8px;height:8px;border-radius:50%;display:inline-block}
.ara-sc__dot--fail{background:var(--critical)}
.ara-sc__dot--warning{background:var(--caution)}
.ara-sc__dot--unknown{background:#4f46e5}
.ara-sc__dot--pass{background:var(--good)}
.ara-sc__dot--na{background:#94a3b8}
.ara-sc__domains,.ara-sc__highlights{padding:20px 0;border-bottom:1px solid var(--line)}
.ara-sc__section-head{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
.ara-sc__section-title{margin:0 0 12px;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--ink)}
.ara-sc__section-sub{font-size:12px;color:var(--muted)}
.ara-sc__domain-list{display:grid;gap:10px}
.ara-sc__domain-row{display:grid;grid-template-columns:minmax(180px,220px) 1fr 64px;align-items:center;gap:14px;font-size:13px}
.ara-sc__domain-name{display:flex;justify-content:space-between;gap:8px;font-weight:600;color:var(--ink)}
.ara-sc__domain-weight{font-weight:400;color:var(--muted);font-size:12px}
.ara-sc__domain-val{text-align:right;font-weight:700;color:var(--ink)}
.ara-sc__finding-list{list-style:none;margin:0;padding:0;display:grid;gap:8px}
.ara-sc__finding-row{display:grid;grid-template-columns:112px 78px minmax(180px,1fr) auto;align-items:center;gap:10px;padding:8px 10px;background:#f8fafc;border:1px solid #e6ecf2;border-radius:6px;font-size:13px}
.ara-sc__finding-id{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12px;color:var(--ink)}
.ara-sc__status{display:inline-block;text-align:center;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700}
.ara-sc__status--fail{background:var(--critical-bg);color:var(--critical-ink)}
.ara-sc__status--warning{background:var(--caution-bg);color:var(--caution-ink)}
.ara-sc__status--unknown{background:var(--unknown-bg);color:var(--unknown-ink)}
.ara-sc__finding-title{font-weight:600;color:var(--ink)}
.ara-sc__finding-meta{font-size:12px;color:var(--muted);text-align:right}
.ara-sc__empty,.ara-sc__more{margin:8px 0 0;font-size:13px;color:var(--muted)}
.ara-sc__footer{padding-top:16px;font-size:12px;color:var(--muted)}
.ara-sc__disclaimer{margin:0}
.ara-sc__disclaimer strong{color:var(--ink)}
.ara-sc__attribution{margin-top:14px;padding-top:12px;border-top:1px dashed var(--line);color:var(--ink)}
.ara-sc__attr-title{font-weight:700;margin-bottom:3px}
.ara-sc__attr-copy{color:var(--muted)}
.ara-sc__attr-copy a{color:var(--accent);font-weight:600;text-decoration:underline}
[hidden]{display:none !important}
@media (max-width:700px){
body{padding:12px}
.ara-sc{padding:18px}
.ara-sc__header{flex-direction:column}
.ara-sc__meta{text-align:left;white-space:normal}
.ara-sc__meta div{justify-content:flex-start}
.ara-sc__summary{grid-template-columns:1fr}
.ara-sc__domain-row{grid-template-columns:1fr 56px}
.ara-sc__bar--domain{grid-column:1 / -1;order:3}
.ara-sc__finding-row{grid-template-columns:1fr auto;gap:6px 10px}
.ara-sc__status{justify-self:end}
.ara-sc__finding-title,.ara-sc__finding-meta{grid-column:1 / -1;text-align:left}
}
@media print{
@page{margin:12mm}
body{background:#fff;padding:0}
.ara-sc{box-shadow:none;border-color:#cbd5e1;break-inside:avoid}
}
CSS;
	}
}
