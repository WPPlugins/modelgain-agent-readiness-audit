<?php
/**
 * Private WordPress abilities owned by the audit plugin.
 *
 * @package ModelGainAgentReadinessAudit
 */

namespace ModelGain\WordPress\AgentReadinessAudit;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers manage_options-gated private abilities on WordPress 6.9+.
 */
final class Abilities {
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
	 * Constructor.
	 *
	 * @param Audit_Engine $engine Audit engine.
	 * @param Storage      $storage Storage.
	 */
	public function __construct( Audit_Engine $engine, Storage $storage ) {
		$this->engine  = $engine;
		$this->storage = $storage;
	}

	/**
	 * Register hooks only when the Abilities API hooks exist in this runtime.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'wp_abilities_api_categories_init', array( $this, 'register_category' ) );
		add_action( 'wp_abilities_api_init', array( $this, 'register_abilities' ) );
	}

	/**
	 * Register category.
	 *
	 * @return void
	 */
	public function register_category(): void {
		if ( ! function_exists( 'wp_register_ability_category' ) ) {
			return;
		}
		wp_register_ability_category(
			'modelgain-agent-readiness',
			array(
				'label'       => __( 'Agent Readiness Audit', 'modelgain-agent-readiness-audit' ),
				'description' => __( 'Private local audit capabilities for WordPress administrators.', 'modelgain-agent-readiness-audit' ),
			)
		);
	}

	/**
	 * Register three private abilities.
	 *
	 * @return void
	 */
	public function register_abilities(): void {
		if ( ! function_exists( 'wp_register_ability' ) ) {
			return;
		}

		wp_register_ability(
			'modelgain-agent-readiness/run-audit',
			array(
				'label'               => __( 'Run Agent Readiness Audit', 'modelgain-agent-readiness-audit' ),
				'description'         => __( 'Runs the local evidence-based audit for a selected readiness profile.', 'modelgain-agent-readiness-audit' ),
				'category'            => 'modelgain-agent-readiness',
				'input_schema'        => array(
					'type'       => 'object',
					'properties' => array(
						'profile' => array(
							'type'    => 'string',
							'enum'    => array( 'read', 'act', 'manage' ),
							'default' => 'read',
						),
					),
				),
				'output_schema'       => array(
					'type'                 => 'object',
					'additionalProperties' => true,
				),
				'execute_callback'    => array( $this, 'ability_run' ),
				'permission_callback' => array( $this, 'can_manage' ),
				'meta'                => array(
					'public'       => false,
					'show_in_rest' => false,
					'annotations'  => array(
						'readonly'    => false,
						'destructive' => false,
						'idempotent'  => false,
					),
				),
			)
		);

		wp_register_ability(
			'modelgain-agent-readiness/get-latest-report',
			array(
				'label'               => __( 'Get Latest Agent Readiness Report', 'modelgain-agent-readiness-audit' ),
				'description'         => __( 'Returns the latest locally stored readiness report without running a new audit.', 'modelgain-agent-readiness-audit' ),
				'category'            => 'modelgain-agent-readiness',
				'output_schema'       => array(
					'type'                 => array( 'object', 'null' ),
					'additionalProperties' => true,
				),
				'execute_callback'    => array( $this, 'ability_latest' ),
				'permission_callback' => array( $this, 'can_manage' ),
				'meta'                => array(
					'public'       => false,
					'show_in_rest' => false,
					'annotations'  => array(
						'readonly'    => true,
						'destructive' => false,
						'idempotent'  => true,
					),
				),
			)
		);

		wp_register_ability(
			'modelgain-agent-readiness/get-finding',
			array(
				'label'               => __( 'Get Agent Readiness Finding', 'modelgain-agent-readiness-audit' ),
				'description'         => __( 'Returns one stable finding from the latest locally stored readiness report.', 'modelgain-agent-readiness-audit' ),
				'category'            => 'modelgain-agent-readiness',
				'input_schema'        => array(
					'type'       => 'object',
					'properties' => array(
						'id' => array(
							'type'    => 'string',
							'pattern' => '^ARA-[A-Z]+-[0-9]{3}$',
						),
					),
					'required'   => array( 'id' ),
				),
				'output_schema'       => array(
					'type'                 => array( 'object', 'null' ),
					'additionalProperties' => true,
				),
				'execute_callback'    => array( $this, 'ability_finding' ),
				'permission_callback' => array( $this, 'can_manage' ),
				'meta'                => array(
					'public'       => false,
					'show_in_rest' => false,
					'annotations'  => array(
						'readonly'    => true,
						'destructive' => false,
						'idempotent'  => true,
					),
				),
			)
		);
	}

	/**
	 * Permission callback.
	 *
	 * @return bool
	 */
	public function can_manage(): bool {
		return current_user_can( 'manage_options' );
	}

	/**
	 * Run ability callback.
	 *
	 * @param mixed $input Ability input.
	 * @return array<string,mixed>
	 */
	public function ability_run( $input = null ): array {
		$input   = is_array( $input ) ? $input : array();
		$profile = $this->engine->normalize_profile( sanitize_key( (string) ( $input['profile'] ?? 'read' ) ) );
		return $this->engine->run( $profile );
	}

	/**
	 * Latest-report ability callback.
	 *
	 * @return array<string,mixed>|null
	 */
	public function ability_latest(): ?array {
		return $this->storage->latest();
	}

	/**
	 * Finding ability callback.
	 *
	 * @param mixed $input Ability input.
	 * @return array<string,mixed>|null
	 */
	public function ability_finding( $input = null ): ?array {
		$input = is_array( $input ) ? $input : array();
		$id    = sanitize_text_field( (string) ( $input['id'] ?? '' ) );
		return '' !== $id ? $this->storage->finding( $id ) : null;
	}
}
