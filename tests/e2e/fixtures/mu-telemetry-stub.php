<?php
/**
 * Plugin Name: e2e telemetry stub
 *
 * Stands in for the VIP mu-plugins Telemetry library so src/telemetry.php's
 * class_exists() guard passes and the plugin's events can be asserted. Same
 * constructor and record_event() shape the plugin calls; appends one JSON
 * line per event so a spec can read exactly what would have been sent.
 * Test fixture only - never deployed.
 */

namespace Automattic\VIP\Telemetry;

class Telemetry {
	private $prefix;
	private $defaults;

	public function __construct( $prefix = '', $defaults = [] ) {
		$this->prefix   = (string) $prefix;
		$this->defaults = (array) $defaults;
	}

	public function record_event( $event, $properties = [] ) {
		$line = wp_json_encode( [
			'event'      => $this->prefix . $event,
			'properties' => array_merge( $this->defaults, (array) $properties ),
		] );
		file_put_contents( WP_CONTENT_DIR . '/telemetry-e2e.log', $line . "\n", FILE_APPEND );
		return true;
	}
}
