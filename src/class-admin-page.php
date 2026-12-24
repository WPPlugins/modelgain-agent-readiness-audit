<?php
/**
 * Tools → Agent Readiness admin product UI.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Admin dashboard and authenticated actions.
 */
final class Admin_Page {
	private const PAGE_SLUG = 'modelgain-agent-readiness';

	/**
	 * Audit engine.
	 *
	 * @var Audit_Engine
	 */
	private Audit_Engine $engine;

	/**
	 * Storage.
	 *
	 * @var Storage
	 */
	private Storage $storage;

	/**
	 * Exporter.
	 *
	 * @var Exporter
	 */
	private Exporter $exporter;

	/**
	 * Scorecard renderer.
	 *
	 * @var Scorecard
	 */
	private Scorecard $scorecard;

	/**
	 * Page hook.
	 *
	 * @var string
	 */
	private string $hook_suffix = '';

	/**
	 * Constructor.
	 *
	 * @param Audit_Engine   $engine    Audit engine.
	 * @param Storage        $storage   Storage.
	 * @param Exporter       $exporter  Exporter.
	 * @param Scorecard|null $scorecard Scorecard renderer.
	 */
	public function __construct( Audit_Engine $engine, Storage $storage, Exporter $exporter, ?Scorecard $scorecard = null ) {
		$this->engine    = $engine;
		$this->storage   = $storage;
		$this->exporter  = $exporter;
		$this->scorecard = $scorecard ?? new Scorecard();
	}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'admin_menu', array( $this, 'add_page' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_modelgain_ara_run', array( $this, 'run_audit' ) );
		add_action( 'admin_post_modelgain_ara_export_json', array( $this, 'export_json' ) );
		add_action( 'admin_post_modelgain_ara_export_markdown', array( $this, 'export_markdown' ) );
		add_action( 'admin_post_modelgain_ara_export_prompt', array( $this, 'export_prompt' ) );
		add_action( 'admin_post_modelgain_ara_export_scorecard', array( $this, 'export_scorecard' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( MODELGAIN_AGENT_READINESS_AUDIT_FILE ), array( $this, 'action_links' ) );
	}

	/**
	 * Add Tools page.
	 *
	 * @return void
	 */
	public function add_page(): void {
		$hook = add_management_page(
			__( 'Agent Readiness', 'modelgain-agent-readiness-audit' ),
			__( 'Agent Readiness', 'modelgain-agent-readiness-audit' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render' )
		);
		if ( is_string( $hook ) ) {
			$this->hook_suffix = $hook;
		}
	}

	/**
	 * Plugin action link.
	 *
	 * @param array<int,string> $links Existing links.
	 * @return array<int,string>
	 */
	public function action_links( array $links ): array {
		if ( ! current_user_can( 'manage_options' ) ) {
			return $links;
		}
		array_unshift(
			$links,
			sprintf(
				'<a href="%1$s">%2$s</a>',
				esc_url( admin_url( 'tools.php?page=' . self::PAGE_SLUG ) ),
				esc_html__( 'Audit', 'modelgain-agent-readiness-audit' )
			)
		);
		return $links;
	}

	/**
	 * Enqueue page CSS only on this screen.
	 *
	 * @param string $hook_suffix Current hook suffix.
	 * @return void
	 */
	public function enqueue_assets( string $hook_suffix ): void {
		if ( '' === $this->hook_suffix || $hook_suffix !== $this->hook_suffix ) {
			return;
		}
		wp_enqueue_style(
			'modelgain-agent-readiness-admin',
			plugins_url( 'assets/admin.css', MODELGAIN_AGENT_READINESS_AUDIT_FILE ),
			array(),
			MODELGAIN_AGENT_READINESS_AUDIT_VERSION
		);
		wp_enqueue_script(
			'modelgain-agent-readiness-scorecard',
			plugins_url( 'assets/scorecard.js', MODELGAIN_AGENT_READINESS_AUDIT_FILE ),
			array(),
			MODELGAIN_AGENT_READINESS_AUDIT_VERSION,
			true
		);
	}

	/**
	 * Run an audit from an authenticated POST.
	 *
	 * @return void
	 */
	public function run_audit(): void {
		$this->require_admin();
		check_admin_referer( 'modelgain_ara_run' );
		$profile = isset( $_POST['profile'] ) ? sanitize_key( wp_unslash( $_POST['profile'] ) ) : 'read';
		$profile = $this->engine->normalize_profile( $profile );
		$this->engine->run( $profile );
		wp_safe_redirect( admin_url( 'tools.php?page=' . self::PAGE_SLUG . '&profile=' . rawurlencode( $profile ) . '&audited=1' ) );
		exit;
	}

	/**
	 * Download JSON.
	 *
	 * @return void
	 */
	public function export_json(): void {
		$this->require_admin();
		check_admin_referer( 'modelgain_ara_export_json' );
		$this->download( 'agent-readiness-report.json', 'application/json; charset=utf-8', $this->exporter->json( $this->required_report() ) );
	}

	/**
	 * Download Markdown.
	 *
	 * @return void
	 */
	public function export_markdown(): void {
		$this->require_admin();
		check_admin_referer( 'modelgain_ara_export_markdown' );
		$this->download( 'agent-readiness-report.md', 'text/markdown; charset=utf-8', $this->exporter->markdown( $this->required_report() ) );
	}

	/**
	 * Download deterministic remediation prompt.
	 *
	 * @return void
	 */
	public function export_prompt(): void {
		$this->require_admin();
		check_admin_referer( 'modelgain_ara_export_prompt' );
		$this->download( 'agent-readiness-remediation.txt', 'text/plain; charset=utf-8', $this->exporter->remediation_prompt( $this->required_report() ) );
	}

	/**
	 * Download self-contained, redacted HTML scorecard.
	 *
	 * @return void
	 */
	public function export_scorecard(): void {
		$this->require_admin();
		check_admin_referer( 'modelgain_ara_export_scorecard' );
		$include_host        = isset( $_POST['include_host'] ) && '1' === sanitize_key( wp_unslash( $_POST['include_host'] ) );
		$include_attribution = isset( $_POST['include_attribution'] ) && '1' === sanitize_key( wp_unslash( $_POST['include_attribution'] ) );
		$report              = $this->required_report();
		$profile             = $this->engine->normalize_profile( (string) ( $report['profile'] ?? 'read' ) );
		$filename            = 'agent-readiness-scorecard-' . $profile . '.html';
		$this->download(
			$filename,
			'text/html; charset=utf-8',
			$this->scorecard->html( $report, $include_host, $include_attribution ),
			"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';"
		);
	}

	/**
	 * Render the admin page.
	 *
	 * @return void
	 */
	public function render(): void {
		$this->require_admin();
		$report = $this->storage->latest();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only profile selection; no state changes occur here.
		$profile = isset( $_GET['profile'] ) ? $this->engine->normalize_profile( sanitize_key( wp_unslash( $_GET['profile'] ) ) ) : ( is_array( $report ) ? (string) ( $report['profile'] ?? 'read' ) : 'read' );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only redirect status marker; no state changes occur here.
		$audited = isset( $_GET['audited'] ) && '1' === sanitize_key( wp_unslash( $_GET['audited'] ) );
		?>
		<div class="wrap ara-wrap">
			<div class="ara-heading">
				<div>
					<h1><?php esc_html_e( 'Agent Readiness Audit', 'modelgain-agent-readiness-audit' ); ?></h1>
					<p class="description"><?php esc_html_e( 'Local, read-only evidence for whether this WordPress site is discoverable, understandable, and safely operable by AI agents.', 'modelgain-agent-readiness-audit' ); ?></p>
				</div>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="ara-run-form">
					<input type="hidden" name="action" value="modelgain_ara_run">
					<?php wp_nonce_field( 'modelgain_ara_run' ); ?>
					<label for="ara-profile" class="screen-reader-text"><?php esc_html_e( 'Audit profile', 'modelgain-agent-readiness-audit' ); ?></label>
					<select id="ara-profile" name="profile">
						<option value="read" <?php selected( $profile, 'read' ); ?>><?php esc_html_e( 'Read', 'modelgain-agent-readiness-audit' ); ?></option>
						<option value="act" <?php selected( $profile, 'act' ); ?>><?php esc_html_e( 'Act', 'modelgain-agent-readiness-audit' ); ?></option>
						<option value="manage" <?php selected( $profile, 'manage' ); ?>><?php esc_html_e( 'Manage', 'modelgain-agent-readiness-audit' ); ?></option>
					</select>
					<button type="submit" class="button button-primary"><?php esc_html_e( 'Run audit', 'modelgain-agent-readiness-audit' ); ?></button>
				</form>
			</div>

			<p class="description ara-profile-help">
				<?php esc_html_e( 'Profiles: Read checks public discovery and understanding; Act focuses on user-facing forms and structured actions; Manage focuses on administrative and operational agent capabilities.', 'modelgain-agent-readiness-audit' ); ?>
			</p>
			<p class="description ara-boundary-help">
				<?php esc_html_e( 'The plugin does not mutate WordPress content or settings and never calls third-party ability execute callbacks. Network probes are bounded GET requests to this site\'s exact origin without credentials or request bodies. For public abilities, an anonymous permission callback may be checked only after a default/no-input sample validates.', 'modelgain-agent-readiness-audit' ); ?>
			</p>

			<?php if ( $audited ) : ?>
				<div class="notice notice-success inline is-dismissible"><p><?php esc_html_e( 'Agent Readiness Audit completed and the report was stored locally.', 'modelgain-agent-readiness-audit' ); ?></p></div>
			<?php endif; ?>

			<?php if ( ! is_array( $report ) ) : ?>
				<div class="notice notice-info inline"><p><?php esc_html_e( 'No audit has been stored yet. Choose a profile and run the first audit.', 'modelgain-agent-readiness-audit' ); ?></p></div>
			<?php else : ?>
				<?php $this->render_report( $report ); ?>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Render report summary and findings.
	 *
	 * @param array<string,mixed> $report Report.
	 * @return void
	 */
	private function render_report( array $report ): void {
		$score      = isset( $report['score'] ) && is_array( $report['score'] ) ? $report['score'] : array();
		$site       = isset( $report['site'] ) && is_array( $report['site'] ) ? $report['site'] : array();
		$domains    = isset( $score['domains'] ) && is_array( $score['domains'] ) ? $score['domains'] : array();
		$counts     = isset( $score['counts'] ) && is_array( $score['counts'] ) ? $score['counts'] : array();
		$findings   = isset( $report['findings'] ) && is_array( $report['findings'] ) ? $report['findings'] : array();
		$comparison = isset( $report['comparison'] ) && is_array( $report['comparison'] ) ? $report['comparison'] : null;
		$overall    = $score['overall'] ?? null;
		?>
		<section class="ara-hero">
			<div>
				<div class="ara-kicker"><?php esc_html_e( 'Overall readiness', 'modelgain-agent-readiness-audit' ); ?></div>
				<div class="ara-score"><?php echo esc_html( null === $overall ? '—' : (string) $overall ); ?><span>/100</span></div>
			</div>
			<div class="ara-meta">
				<strong><?php echo esc_html( ucfirst( (string) ( $report['profile'] ?? 'read' ) ) ); ?></strong>
				<?php if ( '' !== (string) ( $site['home_url'] ?? '' ) ) : ?>
					<span><?php /* translators: %s: audited WordPress home URL. */ echo esc_html( sprintf( __( 'Site: %s', 'modelgain-agent-readiness-audit' ), (string) $site['home_url'] ) ); ?></span>
				<?php endif; ?>
				<span><?php /* translators: %d: confidence percentage. */ echo esc_html( sprintf( __( 'Confidence %d%%', 'modelgain-agent-readiness-audit' ), (int) ( $score['confidence'] ?? 0 ) ) ); ?></span>
				<span><?php /* translators: %s: ruleset version identifier. */ echo esc_html( sprintf( __( 'Ruleset %s', 'modelgain-agent-readiness-audit' ), (string) ( $report['ruleset_version'] ?? '' ) ) ); ?></span>
				<span><?php /* translators: %s: audit timestamp in the site's timezone. */ echo esc_html( sprintf( __( 'Audited: %s', 'modelgain-agent-readiness-audit' ), $this->format_timestamp( (string) ( $report['generated_at'] ?? '' ) ) ) ); ?></span>
				<?php if ( null !== ( $score['cap'] ?? null ) ) : ?>
					<span class="ara-danger"><?php /* translators: %d: maximum readiness score after a critical safety failure. */ echo esc_html( sprintf( __( 'Safety cap: %d', 'modelgain-agent-readiness-audit' ), (int) $score['cap'] ) ); ?></span>
				<?php endif; ?>
			</div>
		</section>

		<?php if ( is_array( $comparison ) ) : ?>
			<p class="ara-comparison">
				<?php
					echo esc_html(
						sprintf(
							/* translators: 1: previous audit timestamp, 2: overall score change, 3: confidence change. */
							__( 'Previous audit: %1$s · overall change %2$s · confidence change %3$s.', 'modelgain-agent-readiness-audit' ),
							$this->format_timestamp( (string) ( $comparison['previous_generated_at'] ?? '' ) ),
							$this->signed( $comparison['overall_delta'] ?? null ),
							$this->signed( $comparison['confidence_delta'] ?? null )
						)
					);
				?>
			</p>
		<?php endif; ?>

		<div class="ara-domains">
			<?php foreach ( $domains as $domain => $value ) : ?>
				<div class="ara-card">
					<div class="ara-card__label"><?php echo esc_html( (string) $domain ); ?></div>
					<div class="ara-card__value"><?php echo esc_html( null === $value ? 'N/A' : (string) $value . '/100' ); ?></div>
				</div>
			<?php endforeach; ?>
		</div>

		<div class="ara-toolbar">
			<div class="ara-counts">
				<?php
				$counter_labels = array(
					'Fail'           => 'Fail',
					'Warning'        => 'Warning',
					'Unknown'        => 'Unknown',
					'Pass'           => 'Pass',
					'Not Applicable' => 'N/A',
				);
				?>
				<?php foreach ( $counter_labels as $status => $label ) : ?>
					<span class="ara-pill ara-pill--<?php echo esc_attr( sanitize_html_class( strtolower( str_replace( ' ', '-', $status ) ) ) ); ?>"><?php echo esc_html( $label . ' ' . (int) ( $counts[ $status ] ?? 0 ) ); ?></span>
				<?php endforeach; ?>
			</div>
			<div class="ara-exports">
				<button type="button" class="button button-secondary" id="ara-share-toggle" aria-expanded="false" aria-controls="ara-share-panel"><?php esc_html_e( 'Share scorecard', 'modelgain-agent-readiness-audit' ); ?></button>
				<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=modelgain_ara_export_json' ), 'modelgain_ara_export_json' ) ); ?>"><?php esc_html_e( 'JSON', 'modelgain-agent-readiness-audit' ); ?></a>
				<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=modelgain_ara_export_markdown' ), 'modelgain_ara_export_markdown' ) ); ?>"><?php esc_html_e( 'Markdown', 'modelgain-agent-readiness-audit' ); ?></a>
				<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=modelgain_ara_export_prompt' ), 'modelgain_ara_export_prompt' ) ); ?>"><?php esc_html_e( 'Remediation prompt', 'modelgain-agent-readiness-audit' ); ?></a>
			</div>
		</div>

		<?php $this->render_scorecard_panel( $report ); ?>

		<section class="ara-findings">
			<h2><?php esc_html_e( 'Findings', 'modelgain-agent-readiness-audit' ); ?></h2>
			<?php foreach ( $this->sorted_findings( $findings ) as $finding ) : ?>
				<?php $this->render_finding( $finding ); ?>
			<?php endforeach; ?>
		</section>
		<?php
	}

	/**
	 * Render one finding.
	 *
	 * @param array<string,mixed> $finding Finding.
	 * @return void
	 */
	private function render_finding( array $finding ): void {
		$status = (string) ( $finding['status'] ?? 'Unknown' );
		?>
		<details class="ara-finding ara-finding--<?php echo esc_attr( sanitize_html_class( strtolower( str_replace( ' ', '-', $status ) ) ) ); ?>" <?php echo in_array( $status, array( 'Fail', 'Warning' ), true ) ? 'open' : ''; ?>>
			<summary>
				<span class="ara-finding__id"><?php echo esc_html( (string) ( $finding['id'] ?? '' ) ); ?></span>
				<strong><?php echo esc_html( (string) ( $finding['title'] ?? '' ) ); ?></strong>
				<span class="ara-finding__meta"><?php echo esc_html( (string) ( $finding['domain'] ?? '' ) . ' · ' . (string) ( $finding['maturity'] ?? '' ) . ' · ' . (string) ( $finding['severity'] ?? '' ) ); ?></span>
				<span class="ara-pill ara-pill--<?php echo esc_attr( sanitize_html_class( strtolower( str_replace( ' ', '-', $status ) ) ) ); ?>"><?php echo esc_html( $status ); ?></span>
			</summary>
			<div class="ara-finding__body">
				<p><strong><?php esc_html_e( 'Evidence:', 'modelgain-agent-readiness-audit' ); ?></strong> <?php echo esc_html( (string) ( $finding['evidence'] ?? '' ) ); ?></p>
				<p><strong><?php esc_html_e( 'Why it matters:', 'modelgain-agent-readiness-audit' ); ?></strong> <?php echo esc_html( (string) ( $finding['why_it_matters'] ?? '' ) ); ?></p>
				<p><strong><?php esc_html_e( 'Remediation:', 'modelgain-agent-readiness-audit' ); ?></strong> <?php echo esc_html( (string) ( $finding['remediation'] ?? '' ) ); ?></p>
				<p><strong><?php esc_html_e( 'Affected surface:', 'modelgain-agent-readiness-audit' ); ?></strong> <?php echo esc_html( (string) ( $finding['affected_surface'] ?? '' ) ); ?></p>
				<?php if ( ! empty( $finding['reference_url'] ) ) : ?>
					<p><a href="<?php echo esc_url( (string) $finding['reference_url'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Reference', 'modelgain-agent-readiness-audit' ); ?></a></p>
				<?php endif; ?>
			</div>
		</details>
		<?php
	}

	/**
	 * Sort findings by status then severity.
	 *
	 * @param array<int,mixed> $findings Findings.
	 * @return array<int,array<string,mixed>>
	 */
	private function sorted_findings( array $findings ): array {
		$items          = array_values( array_filter( $findings, 'is_array' ) );
		$status_order   = array(
			'Fail'           => 0,
			'Warning'        => 1,
			'Unknown'        => 2,
			'Pass'           => 3,
			'Not Applicable' => 4,
		);
		$severity_order = array(
			'Critical' => 0,
			'High'     => 1,
			'Medium'   => 2,
			'Low'      => 3,
			'Info'     => 4,
		);
		usort(
			$items,
			static function ( array $left, array $right ) use ( $status_order, $severity_order ): int {
				$left_status  = $status_order[ (string) ( $left['status'] ?? 'Unknown' ) ] ?? 9;
				$right_status = $status_order[ (string) ( $right['status'] ?? 'Unknown' ) ] ?? 9;
				if ( $left_status !== $right_status ) {
					return $left_status <=> $right_status;
				}
				$left_severity  = $severity_order[ (string) ( $left['severity'] ?? 'Info' ) ] ?? 9;
				$right_severity = $severity_order[ (string) ( $right['severity'] ?? 'Info' ) ] ?? 9;
				return $left_severity <=> $right_severity;
			}
		);
		return $items;
	}

	/**
	 * Require manage_options.
	 *
	 * @return void
	 */
	private function require_admin(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to access Agent Readiness Audit.', 'modelgain-agent-readiness-audit' ) );
		}
	}

	/**
	 * Return latest report or stop.
	 *
	 * @return array<string,mixed>
	 */
	private function required_report(): array {
		$report = $this->storage->latest();
		if ( ! is_array( $report ) ) {
			wp_die( esc_html__( 'Run an audit before exporting a report.', 'modelgain-agent-readiness-audit' ) );
		}
		return $report;
	}

	/**
	 * Render the shareable scorecard preview and local export controls.
	 *
	 * @param array<string,mixed> $report Report.
	 * @return void
	 */
	private function render_scorecard_panel( array $report ): void {
		$default_data = $this->scorecard->build( $report, false, false );
		$preview_data = $this->scorecard->build( $report, true, true );
		$preview_host = (string) ( $preview_data['site_host'] ?? '' );
		$payload_json = wp_json_encode( $preview_data );
		?>
		<details class="ara-share-panel" id="ara-share-panel" data-scorecard="<?php echo esc_attr( is_string( $payload_json ) ? $payload_json : '{}' ); ?>">
			<summary class="ara-share-panel__summary">
				<span class="ara-share-panel__title"><?php esc_html_e( 'Shareable Readiness Scorecard', 'modelgain-agent-readiness-audit' ); ?></span>
				<span class="ara-share-panel__subtitle"><?php esc_html_e( 'Local preview · redacted by default · HTML, PNG, copy, or print/PDF', 'modelgain-agent-readiness-audit' ); ?></span>
			</summary>

			<div class="ara-share-panel__body">
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="ara-share-controls">
					<input type="hidden" name="action" value="modelgain_ara_export_scorecard">
					<?php wp_nonce_field( 'modelgain_ara_export_scorecard' ); ?>

					<fieldset class="ara-share-options">
						<legend class="screen-reader-text"><?php esc_html_e( 'Scorecard sharing options', 'modelgain-agent-readiness-audit' ); ?></legend>
						<?php if ( '' !== $preview_host ) : ?>
							<label class="ara-share-option" for="ara-sc-include-host">
								<input type="checkbox" id="ara-sc-include-host" name="include_host" value="1">
								<span>
									<?php
									echo esc_html(
										sprintf(
											/* translators: %s: sanitized site hostname. */
											__( 'Include site host (%s)', 'modelgain-agent-readiness-audit' ),
											$preview_host
										)
									);
									?>
								</span>
							</label>
						<?php endif; ?>
						<label class="ara-share-option" for="ara-sc-include-attribution">
							<input type="checkbox" id="ara-sc-include-attribution" name="include_attribution" value="1">
							<span><?php esc_html_e( 'Include ModelGain attribution & "Run your own audit" WordPress.org link', 'modelgain-agent-readiness-audit' ); ?></span>
						</label>
					</fieldset>

					<div class="ara-share-actions">
						<button type="submit" class="button button-primary"><?php esc_html_e( 'Download HTML', 'modelgain-agent-readiness-audit' ); ?></button>
						<button type="button" class="button" id="ara-sc-png"><?php esc_html_e( 'Download PNG', 'modelgain-agent-readiness-audit' ); ?></button>
						<button type="button" class="button" id="ara-sc-copy"><?php esc_html_e( 'Copy summary', 'modelgain-agent-readiness-audit' ); ?></button>
						<button type="button" class="button" id="ara-sc-print"><?php esc_html_e( 'Print / Save PDF', 'modelgain-agent-readiness-audit' ); ?></button>
						<span class="ara-share-status" id="ara-sc-status" role="status" aria-live="polite"></span>
					</div>
				</form>

				<p class="description ara-share-privacy">
					<?php esc_html_e( 'Generated locally with zero external requests. By default, site identity, server versions, internal REST routes, sitemap paths, and ability names are omitted. Preview updates live before you export.', 'modelgain-agent-readiness-audit' ); ?>
				</p>

				<div class="ara-share-preview-stage">
					<?php echo $this->scorecard->render_card( $default_data, true, $preview_host ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Scorecard::render_card escapes every dynamic value with esc_html/esc_attr/esc_url. ?>
				</div>
			</div>
		</details>
		<?php
	}

	/**
	 * Stream a generated artifact.
	 *
	 * @param string $filename     File name.
	 * @param string $content_type MIME type.
	 * @param string $body         Body.
	 * @param string $csp          Optional Content-Security-Policy header.
	 * @return void
	 */
	private function download( string $filename, string $content_type, string $body, string $csp = '' ): void {
		nocache_headers();
		send_nosniff_header();
		header( 'Content-Type: ' . $content_type );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		if ( '' !== $csp ) {
			header( 'Content-Security-Policy: ' . $csp );
		}
		echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Download body is generated report or escaped scorecard output.
		exit;
	}

	/**
	 * Format signed deltas.
	 *
	 * @param mixed $value Delta.
	 * @return string
	 */
	private function signed( $value ): string {
		if ( ! is_numeric( $value ) ) {
			return 'N/A';
		}
		$number = (int) $value;
		return $number > 0 ? '+' . $number : (string) $number;
	}

	/**
	 * Format a stored UTC ISO timestamp in the WordPress site timezone.
	 *
	 * @param string $value ISO timestamp.
	 * @return string
	 */
	private function format_timestamp( string $value ): string {
		$timestamp = strtotime( $value );
		return false === $timestamp ? $value : wp_date( 'Y-m-d H:i:s T', $timestamp );
	}
}
