<?php
/**
 * Test stand-in for `$wpdb`, as far as the replay store needs it: the
 * affected-row count of core add_option()'s
 * `INSERT ... ON DUPLICATE KEY UPDATE` (PA-vip-sso-040).
 *
 * MySQL reports 1 for a new row, 2 for a duplicate that changed the row and
 * 0 for a duplicate set to the values it already held. A connection opened
 * with CLIENT_FOUND_ROWS (a db.php drop-in, or MYSQL_CLIENT_FLAGS) reports 1
 * for that unchanged duplicate instead: `$found_rows = true` simulates it.
 * `$reports_rows_affected = false` simulates a database layer that leaves
 * `rows_affected` unset (null), the store's degraded mode.
 *
 * The bootstrap's add_option() shim calls insert_on_duplicate_update() and
 * stores the count in `rows_affected`, as wpdb::query() does. Test-only,
 * never shipped.
 */

class VIP_SSO_Test_Wpdb {

	/** @var int|null Count of the last INSERT, as wpdb::query() sets it. */
	public $rows_affected = 0;

	/** @var bool Connection opened with CLIENT_FOUND_ROWS. */
	public $found_rows = false;

	/** @var bool False: the layer never sets rows_affected. */
	public $reports_rows_affected = true;

	/**
	 * The affected-row count MySQL reports for ON DUPLICATE KEY UPDATE.
	 *
	 * @param bool $exists  A row with the name is already there.
	 * @param bool $changed The new value differs from the stored one.
	 * @return int
	 */
	public function insert_on_duplicate_update( $exists, $changed ) {
		if ( ! $exists ) {
			$count = 1;
		} elseif ( $changed ) {
			$count = 2;
		} else {
			$count = $this->found_rows ? 1 : 0;
		}

		$this->rows_affected = $this->reports_rows_affected ? $count : null;

		return $count;
	}

	/** @var string The table prefix the store builds its table names from. */
	public $base_prefix = 'wp_';

	/** @var VIP_SSO_Test_Store_Wpdb|null The store's in-memory tables, made on first use (PA-vip-sso-127). */
	private $store = null;

	/**
	 * The store's statements (src/store.php: prepare, query, get_var, get_row,
	 * esc_like, get_charset_collate) go to its own stand-in, so a test that
	 * writes a NameID claim through this global $wpdb works without installing
	 * another. The replay options path keeps using the counts above.
	 */
	public function __call( $name, $arguments ) {
		$this->store ??= new VIP_SSO_Test_Store_Wpdb();

		return $this->store->$name( ...$arguments );
	}

	/** Empty the store's tables, for a test that must start with no claims. */
	public function reset_store() {
		$this->store = null;
	}

	/** Back to a normal connection that reports counts. */
	public function reset() {
		$this->rows_affected         = 0;
		$this->found_rows            = false;
		$this->reports_rows_affected = true;
	}
}

$GLOBALS['wpdb'] = new VIP_SSO_Test_Wpdb();
