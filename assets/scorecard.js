/**
 * Local, zero-network interactions for the shareable Agent Readiness Scorecard.
 *
 * Handles live preview toggles, clipboard copy, local canvas PNG rendering,
 * and clean print mode without making any network requests.
 */
( function () {
	'use strict';

	var panel = document.getElementById( 'ara-share-panel' );
	if ( ! panel ) {
		return;
	}

	var rawPayload = panel.getAttribute( 'data-scorecard' );
	if ( ! rawPayload ) {
		return;
	}

	var payload;
	try {
		payload = JSON.parse( rawPayload );
	} catch ( err ) {
		return;
	}

	var toggleBtn   = document.getElementById( 'ara-share-toggle' );
	var hostToggle  = document.getElementById( 'ara-sc-include-host' );
	var attrToggle  = document.getElementById( 'ara-sc-include-attribution' );
	var copyBtn     = document.getElementById( 'ara-sc-copy' );
	var pngBtn      = document.getElementById( 'ara-sc-png' );
	var printBtn    = document.getElementById( 'ara-sc-print' );
	var statusEl    = document.getElementById( 'ara-sc-status' );
	var hostPrefix  = panel.querySelector( '[data-ara-sc-host-prefix]' );
	var redactionEl = panel.querySelector( '[data-ara-sc-redaction]' );
	var attrEl      = panel.querySelector( '[data-ara-sc-attribution]' );

	function isHostIncluded() {
		return Boolean( hostToggle && hostToggle.checked && payload.site_host );
	}

	function isAttributionIncluded() {
		return Boolean( attrToggle && attrToggle.checked );
	}

	function announce( message ) {
		if ( ! statusEl ) {
			return;
		}
		statusEl.textContent = '';
		window.setTimeout( function () {
			statusEl.textContent = message;
		}, 20 );
	}

	function redactionNote( includeHost ) {
		if ( includeHost ) {
			return 'Site host included by choice. Server versions, internal routes, sitemap paths, and ability names are omitted.';
		}
		return 'Site identity, server versions, internal routes, sitemap paths, and ability names are omitted.';
	}

	function syncPreview() {
		var showHost = isHostIncluded();
		var showAttr = isAttributionIncluded();

		if ( hostPrefix ) {
			hostPrefix.hidden = ! showHost;
		}
		if ( redactionEl ) {
			redactionEl.textContent = redactionNote( showHost );
		}
		if ( attrEl ) {
			attrEl.hidden = ! showAttr;
		}
	}

	if ( toggleBtn ) {
		toggleBtn.addEventListener( 'click', function () {
			panel.open = ! panel.open;
			toggleBtn.setAttribute( 'aria-expanded', panel.open ? 'true' : 'false' );
			if ( panel.open ) {
				var reduceMotion = window.matchMedia && window.matchMedia( '(prefers-reduced-motion: reduce)' ).matches;
				panel.scrollIntoView( { behavior: reduceMotion ? 'auto' : 'smooth', block: 'nearest' } );
			}
		} );
	}

	panel.addEventListener( 'toggle', function () {
		if ( toggleBtn ) {
			toggleBtn.setAttribute( 'aria-expanded', panel.open ? 'true' : 'false' );
		}
	} );

	if ( hostToggle ) {
		hostToggle.addEventListener( 'change', syncPreview );
	}
	if ( attrToggle ) {
		attrToggle.addEventListener( 'change', syncPreview );
	}

	function buildTextSummary() {
		var showHost = isHostIncluded();
		var showAttr = isAttributionIncluded();
		var title    = showHost
			? 'AI Agent Readiness Scorecard — ' + payload.site_host + ' (' + payload.profile_label + ' profile)'
			: 'AI Agent Readiness Scorecard — ' + payload.profile_label + ' profile';

		var overallText = payload.overall === null || payload.overall === undefined
			? 'N/A'
			: String( payload.overall ) + '/100';
		var meta = 'Overall: ' + overallText + ' | Confidence: ' + String( payload.confidence || 0 ) + '%';
		if ( payload.cap !== null && payload.cap !== undefined ) {
			meta += ' | Safety cap: ' + String( payload.cap );
		}
		if ( payload.ruleset_version ) {
			meta += ' | Ruleset ' + String( payload.ruleset_version );
		}
		if ( payload.generated_date ) {
			meta += ' | ' + String( payload.generated_date );
		}

		var lines = [ title, meta, '', 'Domains:' ];
		( payload.domains || [] ).forEach( function ( domain ) {
			var val = domain.score === null || domain.score === undefined ? 'N/A' : String( domain.score ) + '/100';
			lines.push( '- ' + domain.name + ' (' + String( domain.weight ) + '%): ' + val );
		} );

		var counts = payload.counts || {};
		lines.push( '' );
		lines.push(
			'Checks: Fail ' + String( counts.Fail || 0 ) +
			' | Warning ' + String( counts.Warning || 0 ) +
			' | Unknown ' + String( counts.Unknown || 0 ) +
			' | Pass ' + String( counts.Pass || 0 ) +
			' | N/A ' + String( counts['Not Applicable'] || 0 )
		);

		var highlights = payload.highlights || [];
		lines.push( '' );
		if ( highlights.length > 0 ) {
			lines.push( 'Priority items (redacted):' );
			highlights.forEach( function ( item ) {
				lines.push( '- [' + item.id + '] ' + item.status + ' (' + item.severity + ') — ' + item.title );
			} );
			if ( payload.remaining_highlights > 0 ) {
				lines.push( '- +' + String( payload.remaining_highlights ) + ' more finding(s) in full local audit' );
			}
		} else {
			lines.push( 'Priority items: None (no Fail, Warning, or Unknown findings in applicable rules).' );
		}

		lines.push( '' );
		lines.push( payload.scope_notice || 'Point-in-time local diagnostic snapshot — not a certification or compliance attestation.' );
		lines.push( redactionNote( showHost ) );

		if ( showAttr && payload.attribution ) {
			lines.push( '' );
			lines.push( 'Audited locally with ' + payload.attribution.plugin_name );
			lines.push( 'Run this free read-only audit on your WordPress site: ' + payload.attribution.wporg_url );
		}

		return lines.join( '\n' ) + '\n';
	}

	function copyText( text ) {
		if ( navigator.clipboard && typeof navigator.clipboard.writeText === 'function' ) {
			return navigator.clipboard.writeText( text ).then( function () {
				return true;
			}, function () {
				return fallbackCopy( text );
			} );
		}
		return Promise.resolve( fallbackCopy( text ) );
	}

	function fallbackCopy( text ) {
		var area = document.createElement( 'textarea' );
		area.value = text;
		area.setAttribute( 'readonly', '' );
		area.style.position = 'fixed';
		area.style.top = '-9999px';
		area.style.left = '-9999px';
		document.body.appendChild( area );
		area.select();
		var copied = false;
		try {
			copied = document.execCommand( 'copy' );
		} catch ( err ) {
			copied = false;
		}
		document.body.removeChild( area );
		return copied;
	}

	if ( copyBtn ) {
		copyBtn.addEventListener( 'click', function () {
			copyText( buildTextSummary() ).then( function ( ok ) {
				announce( ok ? 'Scorecard summary copied to clipboard.' : 'Could not copy automatically. Use Download HTML instead.' );
			} );
		} );
	}

	if ( printBtn ) {
		printBtn.addEventListener( 'click', function () {
			document.body.classList.add( 'ara-printing-scorecard' );
			var cleaned = false;
			function cleanup() {
				if ( cleaned ) {
					return;
				}
				cleaned = true;
				document.body.classList.remove( 'ara-printing-scorecard' );
				window.removeEventListener( 'afterprint', cleanup );
			}
			window.addEventListener( 'afterprint', cleanup );
			window.print();
			window.setTimeout( cleanup, 1500 );
		} );
	}

	function toneColor( tone ) {
		if ( tone === 'good' ) {
			return '#15803d';
		}
		if ( tone === 'caution' ) {
			return '#b45309';
		}
		if ( tone === 'critical' ) {
			return '#b91c1c';
		}
		return '#94a3b8';
	}

	function drawRoundedRect( ctx, x, y, w, h, r ) {
		ctx.beginPath();
		ctx.moveTo( x + r, y );
		ctx.lineTo( x + w - r, y );
		ctx.quadraticCurveTo( x + w, y, x + w, y + r );
		ctx.lineTo( x + w, y + h - r );
		ctx.quadraticCurveTo( x + w, y + h, x + w - r, y + h );
		ctx.lineTo( x + r, y + h );
		ctx.quadraticCurveTo( x, y + h, x, y + h - r );
		ctx.lineTo( x, y + r );
		ctx.quadraticCurveTo( x, y, x + r, y );
		ctx.closePath();
	}

	function truncateText( ctx, text, maxWidth ) {
		if ( ctx.measureText( text ).width <= maxWidth ) {
			return text;
		}
		var out = text;
		while ( out.length > 4 && ctx.measureText( out + '…' ).width > maxWidth ) {
			out = out.slice( 0, -1 );
		}
		return out + '…';
	}

	function renderPng() {
		var showHost   = isHostIncluded();
		var showAttr   = isAttributionIncluded();
		var highlights = payload.highlights || [];
		var domains    = payload.domains || [];
		var counts     = payload.counts || {};

		var width      = 1200;
		var pad        = 40;
		var cardX      = pad;
		var cardY      = pad;
		var cardW      = width - pad * 2;
		var cardPad    = 36;
		var innerX     = cardX + cardPad;
		var innerW     = cardW - cardPad * 2;

		var highlightRows = highlights.length > 0 ? highlights.length : 1;
		var hasMore       = payload.remaining_highlights > 0;
		var contentBottom = 674 + ( highlightRows * 42 ) + ( hasMore ? 24 : 0 ) + ( showAttr ? 84 : 0 );
		var height        = contentBottom + pad;
		var scale         = 2;

		var canvas    = document.createElement( 'canvas' );
		canvas.width  = width * scale;
		canvas.height = height * scale;
		var ctx       = canvas.getContext( '2d' );
		if ( ! ctx ) {
			announce( 'PNG export is not supported in this browser. Use Download HTML instead.' );
			return;
		}
		ctx.scale( scale, scale );

		var sans = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif';
		var mono = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';

		// Outer ground.
		ctx.fillStyle = '#f4f6f8';
		ctx.fillRect( 0, 0, width, height );

		// Main card surface.
		var cardH = height - pad * 2;
		ctx.fillStyle = '#ffffff';
		drawRoundedRect( ctx, cardX, cardY, cardW, cardH, 12 );
		ctx.fill();
		ctx.lineWidth = 1;
		ctx.strokeStyle = '#dbe2ea';
		ctx.stroke();

		// Top architectural blue accent bar.
		ctx.save();
		drawRoundedRect( ctx, cardX, cardY, cardW, cardH, 12 );
		ctx.clip();
		ctx.fillStyle = '#1d4ed8';
		ctx.fillRect( cardX, cardY, cardW, 6 );
		ctx.restore();

		var y = cardY + 38;

		// Header left.
		ctx.fillStyle = '#1d4ed8';
		ctx.font = '700 13px ' + sans;
		ctx.fillText( 'AI AGENT READINESS SCORECARD', innerX, y );

		ctx.fillStyle = '#0f172a';
		ctx.font = '700 28px ' + sans;
		var titleText = showHost
			? payload.site_host + ' — ' + payload.profile_label + ' Profile Snapshot'
			: payload.profile_label + ' Profile Snapshot';
		ctx.fillText( truncateText( ctx, titleText, innerW - 320 ), innerX, y + 34 );

		// Header right metadata.
		ctx.textAlign = 'right';
		ctx.font = '600 13px ' + sans;
		ctx.fillStyle = '#475569';
		var rightX = innerX + innerW;
		ctx.fillText( 'Date: ' + ( payload.generated_date || '—' ), rightX, y + 2 );
		ctx.fillText( 'Ruleset: ' + ( payload.ruleset_version || '—' ), rightX, y + 22 );
		ctx.fillText( 'Local diagnostic · Not a certification', rightX, y + 42 );
		ctx.textAlign = 'left';

		// Divider 1.
		y += 60;
		ctx.strokeStyle = '#dbe2ea';
		ctx.beginPath();
		ctx.moveTo( innerX, y );
		ctx.lineTo( rightX, y );
		ctx.stroke();

		// Summary band: Score ring on left, Confidence & counts on right.
		var sumTop  = y + 26;
		var cx      = innerX + 68;
		var cy      = sumTop + 68;
		var r       = 56;
		var overall = payload.overall;

		ctx.lineWidth = 12;
		ctx.strokeStyle = '#e5e9f0';
		ctx.beginPath();
		ctx.arc( cx, cy, r, 0, Math.PI * 2 );
		ctx.stroke();

		if ( overall !== null && overall !== undefined ) {
			var startAngle = -Math.PI / 2;
			var endAngle   = startAngle + ( Math.PI * 2 * ( Math.max( 0, Math.min( 100, overall ) ) / 100 ) );
			ctx.strokeStyle = toneColor( payload.tone );
			ctx.lineCap = 'round';
			ctx.beginPath();
			ctx.arc( cx, cy, r, startAngle, endAngle );
			ctx.stroke();
			ctx.lineCap = 'butt';
		}
		ctx.lineWidth = 1;

		ctx.textAlign = 'center';
		ctx.fillStyle = '#0f172a';
		ctx.font = '700 34px ' + sans;
		ctx.fillText( overall === null || overall === undefined ? '—' : String( overall ), cx, cy + 8 );
		ctx.fillStyle = '#475569';
		ctx.font = '600 14px ' + sans;
		ctx.fillText( '/ 100', cx, cy + 28 );
		ctx.textAlign = 'left';

		var copyX = innerX + 154;
		ctx.fillStyle = '#475569';
		ctx.font = '700 12px ' + sans;
		ctx.fillText( 'OVERALL READINESS', copyX, sumTop + 34 );

		ctx.fillStyle = toneColor( payload.tone );
		ctx.font = '700 18px ' + sans;
		ctx.fillText( payload.tone_caption || '', copyX, sumTop + 60 );

		var nextCopyY = sumTop + 86;
		if ( payload.cap !== null && payload.cap !== undefined ) {
			ctx.fillStyle = '#fef2f2';
			drawRoundedRect( ctx, copyX, nextCopyY - 16, 252, 24, 5 );
			ctx.fill();
			ctx.fillStyle = '#991b1b';
			ctx.font = '600 12px ' + sans;
			ctx.fillText( 'Capped at ' + String( payload.cap ) + ' (Critical safety failure)', copyX + 8, nextCopyY );
			nextCopyY += 26;
		}
		if ( payload.delta && payload.delta.overall !== null && payload.delta.overall !== undefined ) {
			var d = payload.delta.overall;
			ctx.fillStyle = '#475569';
			ctx.font = '500 13px ' + sans;
			ctx.fillText( 'vs previous ' + payload.profile_label + ' run: ' + ( d > 0 ? '+' + d : String( d ) ) + ' pts', copyX, nextCopyY );
		}

		// Right half: Confidence + ledger.
		var evX = innerX + 490;
		var evW = rightX - evX;
		var conf = Math.max( 0, Math.min( 100, Number( payload.confidence || 0 ) ) );

		ctx.fillStyle = '#475569';
		ctx.font = '700 12px ' + sans;
		ctx.fillText( 'EVIDENCE CONFIDENCE', evX, sumTop + 30 );
		ctx.textAlign = 'right';
		ctx.fillStyle = '#0f172a';
		ctx.font = '700 16px ' + sans;
		ctx.fillText( String( conf ) + '%', rightX, sumTop + 30 );
		ctx.textAlign = 'left';

		ctx.fillStyle = '#e8edf3';
		drawRoundedRect( ctx, evX, sumTop + 42, evW, 10, 5 );
		ctx.fill();
		if ( conf > 0 ) {
			ctx.fillStyle = '#1d4ed8';
			drawRoundedRect( ctx, evX, sumTop + 42, Math.max( 10, evW * ( conf / 100 ) ), 10, 5 );
			ctx.fill();
		}

		ctx.fillStyle = '#475569';
		ctx.font = '400 12px ' + sans;
		ctx.fillText( 'Unknown checks lower confidence instead of counting as failures.', evX, sumTop + 72 );

		var ledgerItems = [
			{ label: 'Fail', value: counts.Fail || 0, color: '#b91c1c' },
			{ label: 'Warning', value: counts.Warning || 0, color: '#b45309' },
			{ label: 'Unknown', value: counts.Unknown || 0, color: '#4f46e5' },
			{ label: 'Pass', value: counts.Pass || 0, color: '#15803d' },
			{ label: 'N/A', value: counts['Not Applicable'] || 0, color: '#94a3b8' }
		];
		var lx = evX;
		var ly = sumTop + 106;
		ledgerItems.forEach( function ( item ) {
			ctx.fillStyle = item.color;
			ctx.beginPath();
			ctx.arc( lx + 5, ly - 4, 4.5, 0, Math.PI * 2 );
			ctx.fill();
			ctx.fillStyle = '#475569';
			ctx.font = '500 13px ' + sans;
			ctx.fillText( item.label + ' ', lx + 15, ly );
			var labelW = ctx.measureText( item.label + ' ' ).width;
			ctx.fillStyle = '#0f172a';
			ctx.font = '700 13px ' + sans;
			ctx.fillText( String( item.value ), lx + 15 + labelW, ly );
			lx += 15 + labelW + ctx.measureText( String( item.value ) ).width + 20;
		} );

		// Divider 2.
		y = sumTop + 156;
		ctx.strokeStyle = '#dbe2ea';
		ctx.beginPath();
		ctx.moveTo( innerX, y );
		ctx.lineTo( rightX, y );
		ctx.stroke();

		// Domain Breakdown.
		y += 30;
		ctx.fillStyle = '#0f172a';
		ctx.font = '700 13px ' + sans;
		ctx.fillText( 'DOMAIN BREAKDOWN', innerX, y );

		y += 26;
		var barStartX = innerX + 250;
		var barW      = innerW - 336;
		domains.forEach( function ( domain ) {
			ctx.fillStyle = '#0f172a';
			ctx.font = '600 14px ' + sans;
			ctx.fillText( domain.name, innerX, y );
			ctx.fillStyle = '#64748b';
			ctx.font = '400 12px ' + sans;
			ctx.fillText( String( domain.weight ) + '% wt', innerX + 188, y );

			ctx.fillStyle = '#e8edf3';
			drawRoundedRect( ctx, barStartX, y - 10, barW, 10, 5 );
			ctx.fill();
			if ( domain.score !== null && domain.score !== undefined && domain.score > 0 ) {
				ctx.fillStyle = toneColor( domain.tone );
				drawRoundedRect( ctx, barStartX, y - 10, Math.max( 10, barW * ( domain.score / 100 ) ), 10, 5 );
				ctx.fill();
			}

			ctx.textAlign = 'right';
			ctx.fillStyle = '#0f172a';
			ctx.font = '700 14px ' + sans;
			ctx.fillText( domain.score === null || domain.score === undefined ? 'N/A' : String( domain.score ) + '/100', rightX, y );
			ctx.textAlign = 'left';
			y += 30;
		} );

		// Divider 3.
		y += 4;
		ctx.strokeStyle = '#dbe2ea';
		ctx.beginPath();
		ctx.moveTo( innerX, y );
		ctx.lineTo( rightX, y );
		ctx.stroke();

		// Priority findings.
		y += 30;
		ctx.fillStyle = '#0f172a';
		ctx.font = '700 13px ' + sans;
		ctx.fillText( 'PRIORITY FINDINGS', innerX, y );
		ctx.textAlign = 'right';
		ctx.fillStyle = '#475569';
		ctx.font = '400 12px ' + sans;
		ctx.fillText( 'Rule IDs and titles only · sensitive paths omitted', rightX, y );
		ctx.textAlign = 'left';

		y += 18;
		if ( highlights.length === 0 ) {
			ctx.fillStyle = '#475569';
			ctx.font = '400 14px ' + sans;
			ctx.fillText( 'No Fail, Warning, or Unknown findings in applicable rules for this profile.', innerX, y + 18 );
			y += 38;
		} else {
			highlights.forEach( function ( item ) {
				ctx.fillStyle = '#f8fafc';
				drawRoundedRect( ctx, innerX, y, innerW, 34, 6 );
				ctx.fill();
				ctx.strokeStyle = '#e6ecf2';
				ctx.stroke();

				ctx.fillStyle = '#0f172a';
				ctx.font = '600 12px ' + mono;
				ctx.fillText( item.id, innerX + 12, y + 21 );

				var badgeBg  = item.status === 'Fail' ? '#fef2f2' : ( item.status === 'Warning' ? '#fffbeb' : '#eef2ff' );
				var badgeInk = item.status === 'Fail' ? '#991b1b' : ( item.status === 'Warning' ? '#92400e' : '#3730a3' );
				ctx.fillStyle = badgeBg;
				drawRoundedRect( ctx, innerX + 130, y + 7, 74, 20, 4 );
				ctx.fill();
				ctx.textAlign = 'center';
				ctx.fillStyle = badgeInk;
				ctx.font = '700 11px ' + sans;
				ctx.fillText( item.status, innerX + 167, y + 21 );
				ctx.textAlign = 'left';

				ctx.fillStyle = '#0f172a';
				ctx.font = '600 13px ' + sans;
				ctx.fillText( truncateText( ctx, item.title, innerW - 430 ), innerX + 218, y + 21 );

				ctx.textAlign = 'right';
				ctx.fillStyle = '#475569';
				ctx.font = '400 12px ' + sans;
				ctx.fillText( item.severity + ' · ' + item.domain, rightX - 12, y + 21 );
				ctx.textAlign = 'left';

				y += 42;
			} );
			if ( hasMore ) {
				ctx.fillStyle = '#475569';
				ctx.font = '400 12px ' + sans;
				ctx.fillText( '+' + String( payload.remaining_highlights ) + ' additional non-pass finding(s) available in the full local report.', innerX, y + 12 );
				y += 24;
			}
		}

		// Divider 4 + Footer.
		y += 10;
		ctx.strokeStyle = '#dbe2ea';
		ctx.beginPath();
		ctx.moveTo( innerX, y );
		ctx.lineTo( rightX, y );
		ctx.stroke();

		y += 24;
		ctx.fillStyle = '#475569';
		ctx.font = '400 12px ' + sans;
		ctx.fillText( truncateText( ctx, 'Diagnostic scope: ' + ( payload.scope_notice || '' ), innerW ), innerX, y );
		ctx.fillText( truncateText( ctx, redactionNote( showHost ), innerW ), innerX, y + 18 );

		if ( showAttr && payload.attribution ) {
			y += 38;
			ctx.strokeStyle = '#cbd5e1';
			ctx.setLineDash( [ 4, 4 ] );
			ctx.beginPath();
			ctx.moveTo( innerX, y );
			ctx.lineTo( rightX, y );
			ctx.stroke();
			ctx.setLineDash( [] );

			ctx.fillStyle = '#0f172a';
			ctx.font = '700 13px ' + sans;
			ctx.fillText( truncateText( ctx, 'Audited locally with ' + payload.attribution.plugin_name, innerW ), innerX, y + 24 );

			ctx.fillStyle = '#1d4ed8';
			ctx.font = '600 12px ' + sans;
			ctx.fillText( truncateText( ctx, 'Run this free read-only audit on your WordPress site: ' + payload.attribution.wporg_url.replace( 'https://', '' ), innerW ), innerX, y + 44 );
		}

		var filename = 'agent-readiness-scorecard-' + ( payload.profile || 'read' ) + '.png';
		if ( typeof canvas.toBlob === 'function' ) {
			canvas.toBlob( function ( blob ) {
				if ( ! blob ) {
					announce( 'Could not generate PNG image.' );
					return;
				}
				var url  = URL.createObjectURL( blob );
				var link = document.createElement( 'a' );
				link.href = url;
				link.download = filename;
				document.body.appendChild( link );
				link.click();
				document.body.removeChild( link );
				window.setTimeout( function () {
					URL.revokeObjectURL( url );
				}, 1000 );
				announce( 'PNG scorecard downloaded.' );
			}, 'image/png' );
		} else {
			var dataUrl = canvas.toDataURL( 'image/png' );
			var a       = document.createElement( 'a' );
			a.href = dataUrl;
			a.download = filename;
			document.body.appendChild( a );
			a.click();
			document.body.removeChild( a );
			announce( 'PNG scorecard downloaded.' );
		}
	}

	if ( pngBtn ) {
		pngBtn.addEventListener( 'click', renderPng );
	}

	syncPreview();
}() );
