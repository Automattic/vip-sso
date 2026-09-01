<?php
/**
 * Test stand-in for the VIP mu-plugins Telemetry library. Records every
 * event together with the current user ID at the moment of recording, which
 * is what the real Tracks layer keys its identity on.
 */

namespace Automattic\VIP\Telemetry;

class Telemetry {
	public function __construct( $prefix = '', $defaults = [] ) {}

	public function record_event( $event, $properties = [] ) {
		$GLOBALS['__telemetry_events'][] = [
			'event'   => $event,
			'props'   => $properties,
			'user_id' => get_current_user_id(),
		];
		return true;
	}
}
