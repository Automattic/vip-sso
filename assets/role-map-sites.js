/**
 * Role mapping table: the Sites picker (PA-vip-sso-203).
 *
 * Each row carries a plain text input (class vip-sso-role-map-sites) holding
 * the row's site IDs, comma separated, blank for all sites. That input works
 * without this script. With it, the input is hidden and replaced by a
 * searchable picker: chosen sites as a list with Remove buttons, and a search
 * box whose matches (at most one short page, fetched on demand) are added
 * with a button. No site list is ever printed into the page, so a network of
 * thousands of sites costs the screen nothing.
 *
 * The server validates every ID again on save; nothing here is trusted.
 */
( function () {
	'use strict';

	var cfg   = window.vipSsoRoleMapSites;
	var table = document.getElementById( 'vip-sso-role-map' );

	if ( ! cfg || ! table || ! table.tBodies.length ) {
		return;
	}

	var i18n    = cfg.i18n;
	var counter = 0;

	var fill = function ( format ) {
		var args = Array.prototype.slice.call( arguments, 1 );
		var i    = 0;
		return format.replace( /%(?:\d\$)?[ds]/g, function () {
			return args[ i++ ];
		} );
	};

	var make = function ( tag, attrs, text ) {
		var node = document.createElement( tag );
		Object.keys( attrs || {} ).forEach( function ( name ) {
			node.setAttribute( name, attrs[ name ] );
		} );
		if ( text ) {
			node.textContent = text;
		}
		return node;
	};

	var idsOf = function ( value ) {
		return value.split( /[\s,]+/ ).filter( function ( id ) {
			return /^[1-9][0-9]*$/.test( id );
		} );
	};

	var enhance = function ( input ) {
		if ( input.getAttribute( 'data-enhanced' ) ) {
			return;
		}
		input.setAttribute( 'data-enhanced', '1' );

		var n      = ++counter;
		var labels = {};
		try {
			labels = JSON.parse( input.getAttribute( 'data-labels' ) || '{}' ) || {};
		} catch ( e ) {
			labels = {};
		}

		var cell  = input.closest( 'td' );
		var label = cell.querySelector( '.vip-sso-role-map-label-sites' );
		label.id  = 'vip-sso-sites-label-' + n;
		label.hidden = true;
		input.type   = 'hidden';

		var picker  = make( 'div', { 'class': 'vip-sso-sites-picker', role: 'group', 'aria-labelledby': label.id } );
		var summary = make( 'p', { 'class': 'vip-sso-sites-summary' } );
		var chosen  = make( 'ul', { 'class': 'vip-sso-sites-chosen' } );
		var searchId = 'vip-sso-sites-search-' + n;
		var searchLabel = make( 'label', { 'for': searchId, 'class': 'vip-sso-sites-search-label' }, i18n.search );
		var search  = make( 'input', { type: 'search', id: searchId, 'class': 'vip-sso-sites-search', autocomplete: 'off', 'aria-describedby': searchId + '-status' } );
		var status  = make( 'p', { id: searchId + '-status', 'class': 'description vip-sso-sites-status', role: 'status', 'aria-live': 'polite' } );
		var results = make( 'ul', { 'class': 'vip-sso-sites-results' } );

		[ summary, chosen, searchLabel, search, status, results ].forEach( function ( node ) {
			picker.appendChild( node );
		} );
		cell.appendChild( picker );

		var say = function ( text ) {
			status.textContent = text;
		};

		var name = function ( id ) {
			return labels[ id ] ? fill( i18n.siteNamed, labels[ id ], id ) : fill( i18n.siteId, id );
		};

		var ids = function () {
			return idsOf( input.value );
		};

		var setIds = function ( list ) {
			input.value = list.join( ',' );
			render();
		};

		var render = function () {
			var list = ids();
			chosen.textContent = '';
			summary.textContent = list.length ? fill( i18n.only, list.length ) : i18n.all;

			list.forEach( function ( id ) {
				var item = make( 'li' );
				item.appendChild( make( 'span', {}, name( id ) ) );
				var remove = make( 'button', { type: 'button', 'class': 'button-link vip-sso-sites-remove', 'aria-label': fill( i18n.remove, name( id ) ), 'data-id': id }, i18n.removeShort );
				item.appendChild( remove );
				chosen.appendChild( item );
			} );
		};

		chosen.addEventListener( 'click', function ( e ) {
			var button = e.target.closest( '.vip-sso-sites-remove' );
			if ( ! button ) {
				return;
			}
			var id   = button.getAttribute( 'data-id' );
			var item = button.closest( 'li' );
			var next = item.nextElementSibling || item.previousElementSibling;
			setIds( ids().filter( function ( other ) {
				return other !== id;
			} ) );
			say( fill( i18n.removed, name( id ) ) );
			var target = next ? chosen.querySelector( '[data-id="' + next.querySelector( 'button' ).getAttribute( 'data-id' ) + '"]' ) : null;
			( target || search ).focus();
		} );

		var latest = 0;
		var timer  = null;

		var show = function ( data ) {
			results.textContent = '';
			var have = ids();
			var full = have.length >= cfg.max;

			data.sites.forEach( function ( site ) {
				var id = String( site.id );
				labels[ id ] = site.label;
				if ( have.indexOf( id ) !== -1 ) {
					return;
				}
				var item = make( 'li' );
				var add  = make( 'button', { type: 'button', 'class': 'button button-small vip-sso-sites-add', 'data-id': id, 'aria-label': fill( i18n.add, name( id ) ) }, name( id ) );
				if ( full ) {
					add.disabled = true;
				}
				item.appendChild( add );
				results.appendChild( item );
			} );

			if ( full ) {
				say( fill( i18n.limit, cfg.max ) );
			} else if ( ! results.children.length ) {
				say( i18n.none );
			} else if ( data.more ) {
				say( fill( i18n.more, results.children.length ) );
			} else {
				say( fill( i18n.found, results.children.length ) );
			}
		};

		var run = function () {
			var mine = ++latest;
			var url  = cfg.url + ( cfg.url.indexOf( '?' ) === -1 ? '?' : '&' ) + 'action=vip_sso_role_map_sites&_wpnonce=' + encodeURIComponent( cfg.nonce ) + '&term=' + encodeURIComponent( search.value.trim() );
			say( i18n.searching );
			window.fetch( url, { credentials: 'same-origin' } ).then( function ( response ) {
				return response.ok ? response.json() : Promise.reject( new Error( 'http' ) );
			} ).then( function ( body ) {
				if ( mine !== latest ) {
					return;
				}
				if ( ! body || ! body.success ) {
					throw new Error( 'refused' );
				}
				show( body.data );
			} ).catch( function () {
				if ( mine === latest ) {
					results.textContent = '';
					say( i18n.failed );
				}
			} );
		};

		search.addEventListener( 'input', function () {
			window.clearTimeout( timer );
			timer = window.setTimeout( run, 300 );
		} );

		// Enter in the search box searches; it must never save the form.
		search.addEventListener( 'keydown', function ( e ) {
			if ( 'Enter' === e.key ) {
				e.preventDefault();
				window.clearTimeout( timer );
				run();
			}
		} );

		results.addEventListener( 'click', function ( e ) {
			var button = e.target.closest( '.vip-sso-sites-add' );
			if ( ! button || button.disabled ) {
				return;
			}
			var id   = button.getAttribute( 'data-id' );
			var list = ids();
			if ( list.indexOf( id ) === -1 && list.length < cfg.max ) {
				list.push( id );
				list.sort( function ( a, b ) {
					return a - b;
				} );
				setIds( list );
				say( fill( i18n.added, name( id ) ) );
			}
			button.closest( 'li' ).remove();
			search.focus();
		} );

		render();
	};

	var enhanceAll = function ( root ) {
		Array.prototype.forEach.call( root.querySelectorAll( '.vip-sso-role-map-sites' ), enhance );
	};

	enhanceAll( table );

	// Rows added with Add mapping are clones of the template.
	new window.MutationObserver( function () {
		enhanceAll( table );
	} ).observe( table.tBodies[0], { childList: true } );
}() );
