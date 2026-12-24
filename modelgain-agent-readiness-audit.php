<?php
/**
 * Plugin Name:       ModelGain Agent Readiness Audit
 * Plugin URI:        https://modelgain.com/products/agent-readiness-audit/
 * Description:       Audit whether a WordPress site is discoverable, understandable, and safely operable by AI agents, with evidence for every finding.
 * Version:           1.1.0
 * Requires at least: 6.6
 * Requires PHP:      7.4
 * Author:            ModelGain
 * Author URI:        https://modelgain.com/
 * Text Domain:       modelgain-agent-readiness-audit
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 *
 * @package ModelGainAgentReadinessAudit
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'MODELGAIN_AGENT_READINESS_AUDIT_FILE', __FILE__ );
define( 'MODELGAIN_AGENT_READINESS_AUDIT_VERSION', '1.1.0' );
define( 'MODELGAIN_AGENT_READINESS_AUDIT_SLUG', 'modelgain-agent-readiness-audit' );

require_once __DIR__ . '/src/class-url-policy.php';
require_once __DIR__ . '/src/class-html-analyzer.php';
require_once __DIR__ . '/src/class-ability-analyzer.php';
require_once __DIR__ . '/src/class-fact-collector.php';
require_once __DIR__ . '/src/class-rule-evaluator.php';
require_once __DIR__ . '/src/class-scoring.php';
require_once __DIR__ . '/src/class-storage.php';
require_once __DIR__ . '/src/class-exporter.php';
require_once __DIR__ . '/src/class-scorecard.php';
require_once __DIR__ . '/src/class-audit-engine.php';
require_once __DIR__ . '/src/class-admin-page.php';
require_once __DIR__ . '/src/class-site-health.php';
require_once __DIR__ . '/src/class-cli-command.php';
require_once __DIR__ . '/src/class-abilities.php';
require_once __DIR__ . '/src/class-plugin.php';

add_action(
	'plugins_loaded',
	static function (): void {
		\ModelGain\WordPress\AgentReadinessAudit\Plugin::instance()->register();
	}
);
