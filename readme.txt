=== ModelGain Agent Readiness Audit ===
Contributors: upaccn
Tags: ai agents, mcp, ai crawlers, abilities api, security
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Audit whether a WordPress site is discoverable, understandable, and safely operable by AI agents, with evidence for every finding.

== Description ==

ModelGain Agent Readiness Audit is a local, read-only diagnostic layer for WordPress sites that need to be inspected or operated by AI agents.

It answers five practical questions:

* Discoverability: can machine clients reach and discover the public site?
* Readability: does the server-rendered page expose useful, machine-readable structure?
* Actionability: are structured WordPress capabilities available and described?
* Safety & Governance: do exposed capabilities have clear permission and side-effect boundaries?
* Observability: do structured actions expose enough result information to operate safely?

The plugin produces evidence-based findings instead of automatically changing the site. Every finding has a stable ID, domain, maturity, severity, status, evidence, explanation, remediation guidance, reference, and affected surface.

= Audit profiles =

Choose the profile that matches the intended agent:

* Read: the agent only needs to discover and understand public content.
* Act: the agent also needs to perform bounded structured actions.
* Manage: the agent may participate in administrative or operational workflows.

Rules that do not apply to the selected profile are marked Not Applicable and do not reduce the profile score.

The plugin itself supports WordPress 6.6 and newer. The native WordPress Abilities API was added in WordPress 6.9, so applicable Act/Manage findings correctly report that capability as unavailable on older WordPress versions rather than pretending the API exists.

= Scores and confidence =

The readiness score is separate from evidence confidence.

* Pass, Warning, and Fail findings contribute to scoring.
* Unknown means the audit did not have enough evidence to make a safe claim. Unknown findings are excluded from the readiness-score denominator and reduce confidence instead.
* Not Applicable findings are excluded from scoring.
* Experimental rules are informational and do not affect the score.
* A proven Critical safety failure can cap the overall readiness score.

This prevents a network limitation or missing evidence from being misreported as a site defect.

= Local and read-only by design =

The audit does not:

* modify posts, pages, users, settings, themes, or other plugins;
* submit forms or execute discovered third-party abilities;
* crawl arbitrary third-party URLs;
* send WordPress credentials, cookies, Authorization headers, form data, or customer data with audit probes;
* call an AI API or remote SaaS service;
* send telemetry.

Network probes are limited to the site's own exact origin. Redirect following is disabled and response size and timeout are bounded.

= WordPress Abilities API and MCP =

On WordPress versions that provide the Abilities API, the audit inspects registered ability metadata and samples anonymous permission behavior only when WordPress can normalize and validate a default/no-input sample first. If a valid sample cannot be established, the result is Unknown rather than guessed. It does not execute third-party abilities.

When the official WordPress MCP Adapter is present, the audit reports locally observable integration evidence. The plugin does not install or operate an MCP server.

= MCP plugins, AI crawlers and agent credentials =

Many sites now run an MCP server plugin so that AI assistants can read and change content. The audit checks every REST route whose namespace or path has an "mcp" segment, from the official adapter or any third-party MCP plugin. For each endpoint it runs the WordPress permission check as a logged-out visitor for every HTTP method the endpoint accepts, without sending a request, and warns when WordPress would let that visitor through for any of them, so you can confirm the plugin's own token check before an assistant connects. A permission check that cannot be run is reported as unchecked, not as a pass. Route handlers are never called.

The audit also reads robots.txt and shows which AI crawlers may fetch your home page, using the RFC 9309 longest-match rule, with percent-encoded paths compared the way RFC 9309 describes. robots.txt is read from the root of your domain, also when WordPress runs in a subfolder, and judged for the home page path. Crawlers are grouped by purpose: training crawlers such as GPTBot and ClaudeBot, search crawlers, and user-initiated agents such as ChatGPT-User, Claude-User and Perplexity-User that fetch a page when a person asks. Blocking training crawlers is your choice and is never scored as a defect. Blocking user-initiated agents gets a warning, because assistants then cannot read the site even for a person who asks.

In the Manage profile, the audit counts administrator Application Passwords, which most agent and MCP clients use to connect, and warns about ones that have never been used or were last used more than 90 days ago. It checks up to 500 administrator accounts; on a site with more, the result says how many were not checked and is not shown as a pass. Only counts are stored; account names are not.

The plugin also registers three private, manage_options-gated abilities for its own audit/report workflow on compatible WordPress versions. They are not exposed publicly to MCP.

= Experimental signals =

The audit can report supplemental llms.txt and WebMCP signals, but does not treat either as a mandatory web or WordPress standard. Their absence does not create a scored readiness defect.

= Reports and automation =

The latest full report and compact historical summaries (five by default) are stored locally in WordPress options.

You can:

* review the report at Tools > Agent Readiness;
* compare the current audit with the previous audit for the same profile;
* preview and share a redacted Agent Readiness Scorecard (self-contained HTML, local PNG, clipboard summary, or print/PDF);
* export JSON;
* export Markdown;
* export a deterministic remediation prompt generated from the report data;
* use WP-CLI for repeatable audits.

= Shareable Readiness Scorecard =

When you need to share an audit snapshot with a client, teammate, or reviewer without exposing raw evidence logs, open **Share scorecard** on Tools > Agent Readiness.

* Redacted by default: site identity, server versions, internal REST routes, sitemap URLs, and ability names are omitted.
* Live preview before export: optionally opt in to include the sanitized site hostname or a ModelGain attribution footer explaining how recipients can run the same free read-only audit on their own WordPress site.
* Fully local and offline-ready: download a zero-network standalone HTML scorecard (with strict Content-Security-Policy and print styles), render a crisp PNG locally in your browser, copy a concise plain-text summary, or print/save to PDF.
* Honest diagnostic framing: every scorecard includes overall score, evidence confidence, safety cap (if active), profile, ruleset version, UTC date, domain breakdown, and top priority rule IDs—explicitly labeled as a point-in-time diagnostic snapshot, not a certification.

WP-CLI examples:

    wp modelgain agent-readiness audit --profile=read --format=table
    wp modelgain agent-readiness audit --profile=act --format=json
    wp modelgain agent-readiness audit --profile=manage --format=markdown

Site Health shows a summary of the latest stored report. Opening Site Health does not trigger a new network audit.

== Developer Hooks ==

The core exposes extension points for policy packs, reporting, and future commercial add-ons without requiring a fork:

* `modelgain_agent_readiness_http_args` adjusts bounded same-origin request settings. Core GET-method, credential, body, redirect, no-streaming, TLS-verification, timeout, response-size, and origin protections are reapplied after this filter.
* `modelgain_agent_readiness_facts` extends collected evidence before rule evaluation.
* `modelgain_agent_readiness_findings` extends or deliberately replaces evaluated findings.
* `modelgain_agent_readiness_score_cap` adjusts the policy/safety score cap.
* `modelgain_agent_readiness_report` filters the final report before local persistence.
* `modelgain_agent_readiness_history_limit` adjusts compact local history retention (default 5 reports, bounded to 1 to 50).
* `modelgain_agent_readiness_audit_completed` fires after a report has been stored.

Extensions are responsible for preserving stable finding IDs, evidence semantics, least-privilege behavior, and the core privacy boundary.

== Installation ==

1. Install and activate ModelGain Agent Readiness Audit.
2. Open Tools > Agent Readiness.
3. Select Read, Act, or Manage.
4. Run the audit and review the evidence before changing production configuration.

== Frequently Asked Questions ==

= Does this plugin automatically make my site "AI-ready"? =

No. It is a diagnostic product. It identifies evidence, uncertainty, and remediation steps without changing the site.

= Does it send my site data to an AI provider or SaaS service? =

No. There are no AI API calls, remote SaaS calls, licensing calls, or telemetry.

= Why can a finding be Unknown instead of Fail? =

Unknown means the plugin could not establish sufficient evidence. For example, a WordPress host may prevent the site from making a loopback request to its own public origin. Treating that condition as a definite content or crawler failure would be misleading.

= Does the audit follow redirects or inspect external URLs? =

No. Audit HTTP requests are restricted to the exact WordPress home origin and redirect following is disabled. Same-origin sitemap locations can be discovered from robots.txt; cross-origin sitemap locations are not followed.

= Does the plugin execute registered abilities to test them? =

No. Third-party abilities are inventoried and their public permission behavior can be checked, but their execute callbacks are not run.

= Is llms.txt required for AI agents? =

No. This plugin treats llms.txt as an experimental supplemental signal and does not penalize a site for not having it.

= Is WebMCP required? =

No. WebMCP is treated as an experimental signal and is non-scoring.

= What data is stored? =

The plugin stores the latest full report and compact historical summaries (five by default) in local WordPress options. Uninstalling the plugin removes those options.

= Does sharing a scorecard upload anything or add links to my site? =

No. Scorecards are generated locally in WordPress and your browser with zero external requests and zero front-end changes. Site identity and ModelGain attribution are both off by default and only included inside an exported scorecard when you explicitly check those options in the preview.

= Does Site Health run the audit automatically? =

No. Site Health reads the latest stored result only.

== Privacy ==

ModelGain Agent Readiness Audit does not send telemetry or data to a ModelGain service.

Shareable scorecards (HTML, PNG, clipboard summary, and print/PDF) are rendered locally with zero outbound network requests. By default they omit the site hostname, WordPress/PHP versions, internal REST routes, sitemap URLs, and ability names. Including the sanitized site host or product attribution link is strictly opt-in inside the admin preview.

The audit can make bounded HTTP GET requests to the same origin configured as the site's WordPress home URL. These requests do not include WordPress authentication cookies, Authorization headers, URL-embedded credentials, request bodies, or customer data. The plugin does not follow redirects.

For abilities explicitly marked public, the audit may invoke their permission callback under an anonymous WordPress user context after a default/no-input sample has passed the ability's own input normalization and validation. Permission callbacks are inspected only; third-party execute callbacks are never run.

== Screenshots ==

1. Tools > Agent Readiness showing Read, Act, and Manage profile selection, overall score, and domain readiness summary.
2. Evidence-based findings with stable IDs, severity, remediation guidance, and JSON, Markdown, and remediation-prompt exports.
3. Tools > Site Health displaying the Agent Readiness Audit status check.

== Changelog ==

= 1.1.0 =
* New: Shareable Agent Readiness Scorecard on Tools > Agent Readiness with live preview, self-contained zero-network HTML download, local browser PNG export, one-click clipboard summary, and single-page Print / Save PDF layout.
* Privacy by default: scorecards omit site identity, server versions, internal REST routes, sitemap paths, and custom ability names unless the sanitized site host is explicitly opted in.
* Opt-in attribution: optional footer shows recipients how to run the same free read-only audit on their own WordPress site via WordPress.org, off by default.
* Honest diagnostic scope: scorecards display overall score, separate evidence confidence, safety cap (when active), profile, ruleset version, UTC timestamp, domain breakdown, and top redacted priority rule IDs—explicitly labeled as a diagnostic snapshot, not a certification.

= 1.0.0 =
* New: MCP endpoint check for the official adapter and third-party MCP server plugins. It runs each MCP route's WordPress permission check as a logged-out visitor and warns when that visitor would get through, without calling the endpoint.
* New: AI crawler access policy from robots.txt for 14 training, search and user-initiated AI crawlers, judged for the home page by the RFC 9309 longest-match rule, with robots.txt read from the domain root. Only blocked user-initiated agents are flagged.
* New: administrator Application Password review in the Manage profile, with counts only and no account names.
* Ruleset 2026.12 keeps every 2026.10 rule ID and adds ARA-DISC-008, ARA-SAFE-006 and ARA-SAFE-007. Scores from 0.1.x reports can change because the new checks are scored.
* Tested with WordPress 7.2.

= 0.1.1 =
* Added canonical Plugin URI and Author URI headers so WordPress.org displays the product homepage link.
* Packaging: excluded internal `STATE.md` from the release archive.

= 0.1.0 =
* Added versioned Agent Readiness ruleset 2026.10 with Read, Act, and Manage profiles.
* Added Discoverability, Readability, Actionability, Safety & Governance, and Observability evidence domains.
* Added readiness scoring, separate confidence scoring, and Critical safety caps.
* Added bounded same-origin HTTP probes and deterministic HTML analysis.
* Added WordPress Abilities API inventory, permission evidence, and conservative side-effect classification.
* Added official MCP Adapter detection without installing or operating an MCP server.
* Added local report history, previous-run comparison, JSON and Markdown exports, and remediation prompt export.
* Added Tools > Agent Readiness admin UI and Site Health summary.
* Added WP-CLI audit command and private administrator-only WordPress abilities on compatible WordPress versions.
* Added complete uninstall cleanup for plugin-owned report data.
