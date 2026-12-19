<?php
/**
 * Red team 0.18.0 PR-01 and V-08: binding scoping stays on while any account is
 * bound to an additional IdP that is not loaded now (removed, disabled or
 * rejected by the loader), so the primary IdP never signs in to, or rebinds,
 * that IdP's accounts. Ported from the red team's promises PoC 01.
 *
 * The reads that keep this cheap are pinned too: no lookup at all on a site
 * that never bound an account through an additional IdP, one `meta_key` lookup
 * after an unbind, and a forgotten IdP once nobody is bound under it.
 */

use PHPUnit\Framework\TestCase;
use WPVIP\SSO\Idps;

use function WPVIP\SSO\Identity\approved_accounts;
use function WPVIP\SSO\Identity\clear_binding;
use function WPVIP\SSO\Identity\enforce_binding;
use function WPVIP\SSO\Identity\idp_scoped;
use function WPVIP\SSO\Identity\loaded_idp_key;
use function WPVIP\SSO\Identity\removed_idp_key;
use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Identity\stored_binding;
use function WPVIP\SSO\Identity\unloaded_bound_idps;
use function WPVIP\SSO\Identity\write_binding;
use function WPVIP\SSO\Security\name_id_hash;

class BindingScopeAfterIdpRemovalTest extends TestCase {

	private const FMT    = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
	private const IDP_A  = 'https://idp-a.corp.example/realm';
	private const DOM_B  = 'brand-b.example.test';
	private const PERSON = 'lead@brand-b.example.test';

	private $saved;

	protected function setUp(): void {
		$this->saved = $GLOBALS['wpdb'] ?? null;

		$GLOBALS['wpdb']            = new VIP_SSO_Test_Store_Wpdb();
		$GLOBALS['__wp_users']      = array();
		$GLOBALS['__wp_user_meta']  = array();
		$GLOBALS['__wp_options']    = array();
		$GLOBALS['__wp_filters']    = array();

		putenv( 'VIP_SAML_IDP_ENTITY_ID=' . self::IDP_A );
		reset_request_state();
		approved_accounts( 0, true );
		Idps\reset_request_state();
	}

	protected function tearDown(): void {
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		$GLOBALS['wpdb'] = $this->saved;
		Idps\reset_request_state();
	}

	private function verified_by( string $idp, string $value ): void {
		$settings = new \OneLogin\Saml2\Settings(
			array(
				'strict' => false,
				'sp'     => array(
					'entityId'                 => 'https://sp.corp.example/',
					'assertionConsumerService' => array( 'url' => 'https://sp.corp.example/sso/verify/' ),
				),
				'idp'    => array(
					'entityId'            => $idp,
					'singleSignOnService' => array( 'url' => $idp . '/sso' ),
					'x509cert'            => VIP_SSO_Test_Idps::cert( 1 ),
				),
			),
			false
		);

		$GLOBALS['__saml_instance'] = new class( $settings, $value ) {
			public function __construct( private $s, private $v ) {}
			public function getNameId() { return $this->v; }
			public function getNameIdFormat() { return 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'; }
			public function getSettings() { return $this->s; }
			public function getLastRequestXML() { return ''; }
			public function getLastResponseXML() { return ''; }
		};
	}

	/** @return int 0 when the sign-in was accepted, else the refusal's HTTP code. */
	private function primary_sign_in(): int {
		reset_request_state();
		$this->verified_by( self::IDP_A, self::PERSON );

		try {
			enforce_binding( null, self::PERSON, array(), self::PERSON );
		} catch ( RuntimeException $e ) {
			return (int) $e->getCode();
		}

		return 0;
	}

	/** The registry lookups issued so far (one statement each). */
	private function holder_lookups(): array {
		return array_values( array_filter( $GLOBALS['wpdb']->queries, static fn( $sql ) => 0 === strpos( $sql, 'SELECT 1 FROM' ) ) );
	}

	/** An administrator bound under brand-b while brand-b is loaded. */
	private function bound_under_brand_b(): string {
		$entity_b = VIP_SSO_Test_Idps::entity_id( 'brand-b' );
		$user     = new WP_User( 9, self::PERSON );

		$user->roles                                                           = array( 'administrator' );
		$user->user_login                                                      = 'lead';
		$GLOBALS['__wp_users'][ self::PERSON ]                                 = $user;
		$GLOBALS['__wp_user_meta'][9][ \WPVIP\SSO\Store\capabilities_key( 1 ) ] = array( 'administrator' => true );

		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( self::DOM_B ) ) ) ) );
		Idps\reset_request_state();

		write_binding( 9, name_id_hash( self::PERSON, self::FMT ), 'first_login', false, $entity_b );

		return $entity_b;
	}

	public function test_the_primary_is_refused_while_the_additional_idp_is_loaded(): void {
		$this->bound_under_brand_b();

		$this->assertSame( 400, $this->primary_sign_in() );
	}

	public function test_the_primary_is_refused_after_the_additional_idp_is_disabled(): void {
		$entity_b = $this->bound_under_brand_b();

		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( self::DOM_B ), 'enabled' => false ) ) ) );
		Idps\reset_request_state();

		$this->assertSame( 1, count( Idps\all() ), 'Only the primary is loaded now.' );
		$this->assertTrue( idp_scoped(), 'An account is still bound to an IdP that is not loaded.' );
		$this->assertSame( 400, $this->primary_sign_in(), 'The primary never takes an account bound to another IdP.' );
		$this->assertSame( $entity_b, stored_binding( 9 )['idp'], 'The binding row is unchanged.' );
	}

	public function test_the_primary_is_refused_after_the_list_is_emptied(): void {
		$entity_b = $this->bound_under_brand_b();

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();

		$this->assertSame( 400, $this->primary_sign_in() );
		$this->assertSame( $entity_b, stored_binding( 9 )['idp'] );
		$this->assertSame( array( $entity_b => 'brand-b' ), unloaded_bound_idps(), 'The registry names the key the accounts were bound under.' );
	}

	public function test_the_primary_is_refused_after_the_loader_rejects_the_entry(): void {
		$entity_b = $this->bound_under_brand_b();

		// The entry now names the primary's own entity ID, so the loader drops it (entity_id_duplicate) and its
		// old entity ID is nobody's.
		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( self::DOM_B ), 'entity_id' => self::IDP_A ) ) ) );
		Idps\reset_request_state();

		$this->assertArrayHasKey( 'brand-b', Idps\rejected() );
		$this->assertSame( 400, $this->primary_sign_in() );
		$this->assertSame( $entity_b, stored_binding( 9 )['idp'] );
	}

	public function test_a_primary_binding_still_moves_when_nothing_is_bound_to_another_idp(): void {
		// One IdP, the primary's entity ID changed (a tenant move): the binding follows the sign-in, as before.
		$user = new WP_User( 9, self::PERSON );

		$user->roles                           = array( 'administrator' );
		$GLOBALS['__wp_users'][ self::PERSON ] = $user;
		$GLOBALS['__wp_user_meta'][9][ \WPVIP\SSO\Store\capabilities_key( 1 ) ] = array( 'administrator' => true );

		write_binding( 9, name_id_hash( self::PERSON, self::FMT ), 'first_login', false, 'https://old-tenant.corp.example/realm' );
		Idps\reset_request_state();

		$this->assertFalse( idp_scoped() );
		$this->assertSame( array(), unloaded_bound_idps() );
		$this->assertSame( 0, $this->primary_sign_in() );
		$this->assertSame( self::IDP_A, stored_binding( 9 )['idp'] );
	}

	public function test_a_site_that_never_bound_through_an_additional_idp_makes_no_lookup(): void {
		$GLOBALS['__wp_get_users_calls'] = 0;
		$GLOBALS['wpdb']->queries        = array();

		$this->assertFalse( idp_scoped() );
		$this->assertFalse( idp_scoped() );
		$this->assertSame( 0, $GLOBALS['__wp_get_users_calls'] );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries, 'no statement either' );
		$this->assertArrayNotHasKey( 'vip_sso_idp_bound', $GLOBALS['__wp_options'], 'Nothing was written for a site with no additional IdP.' );
	}

	public function test_the_answer_is_memoized_and_checked_again_only_after_an_unbind(): void {
		$entity_b = $this->bound_under_brand_b();

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();

		// Bound just now: the registry trusts it for an hour, no lookup.
		$GLOBALS['__wp_get_users_calls'] = 0;
		$GLOBALS['wpdb']->queries        = array();
		$this->assertTrue( idp_scoped() );
		$this->assertTrue( idp_scoped() );
		$this->assertSame( 0, $GLOBALS['__wp_get_users_calls'] );
		$this->assertSame( array(), $this->holder_lookups() );

		// The account is unbound: the next answer makes one lookup on the meta key, finds nobody, and forgets the IdP.
		$this->assertTrue( clear_binding( 9 ) );
		reset_request_state();
		$GLOBALS['__wp_get_users_calls'] = 0;
		$GLOBALS['wpdb']->queries        = array();

		$this->assertFalse( idp_scoped(), 'Nobody is bound to brand-b any more.' );
		$this->assertSame( 0, $GLOBALS['__wp_get_users_calls'], 'no user query: a pre_get_users filter cannot hide a holder' );
		$this->assertCount( 1, $this->holder_lookups() );
		$this->assertSame( 'SELECT 1 FROM `wp_usermeta` FORCE INDEX (meta_key) WHERE meta_key = \'' . \WPVIP\SSO\Security\NAME_ID_IDP_META_KEY . '\' AND meta_value = \'' . addslashes( $entity_b ) . '\' LIMIT 1', $this->holder_lookups()[0], 'existence only: no found-rows count, no ordering' );
		$this->assertSame( array(), $GLOBALS['__wp_options']['vip_sso_idp_bound'] );
		$this->assertSame( array(), unloaded_bound_idps() );
		$this->assertSame( '', removed_idp_key( $entity_b ) );
	}

	public function test_a_removed_idps_accounts_are_never_shown_as_the_primarys(): void {
		$entity_b = $this->bound_under_brand_b();

		// A metadata-only primary names no entity ID here (V-08): idp_key_for() would call every unknown entity primary.
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();

		$this->assertSame( '', loaded_idp_key( $entity_b ) );
		$this->assertSame( 'brand-b', removed_idp_key( $entity_b ) );
		$this->assertSame( '', loaded_idp_key( '' ) );
	}

	public function test_a_loaded_additional_idp_is_named_by_its_key(): void {
		$entity_b = $this->bound_under_brand_b();

		$this->assertSame( 'brand-b', loaded_idp_key( $entity_b ) );
		$this->assertSame( 'primary', loaded_idp_key( self::IDP_A ) );
		$this->assertSame( array(), unloaded_bound_idps(), 'Loaded, so not an unloaded IdP.' );
	}

	public function test_a_filter_supplied_primary_owns_the_entity_ids_nobody_else_claims(): void {
		$entity_b = $this->bound_under_brand_b();

		// R2-02: no constant and no readable metadata, so the primary's entity ID is unknown here.
		putenv( 'VIP_SAML_IDP_ENTITY_ID' );
		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();

		$this->assertSame( array(), Idps\primary()['entity_ids'] );
		$this->assertSame( 'primary', loaded_idp_key( 'https://filter-primary.example.test/entity' ), 'an entity nobody claims is the unknown primary\'s' );
		$this->assertSame( '', loaded_idp_key( $entity_b ), 'a remembered removed IdP never is (rule 2 before rule 3)' );
		$this->assertSame( '', loaded_idp_key( '' ) );
	}

	public function test_a_primary_that_names_its_entity_id_does_not_own_an_unknown_one(): void {
		$this->bound_under_brand_b();

		$this->assertSame( array( self::IDP_A ), Idps\primary()['entity_ids'] );
		$this->assertSame( '', loaded_idp_key( 'https://gone.example.test/entity' ), 'rule 4: removed' );
		$this->assertSame( 'primary', loaded_idp_key( self::IDP_A ) );
	}

	public function test_forgetting_an_idp_keeps_one_another_request_remembered_meanwhile(): void {
		$entity_b = $this->bound_under_brand_b();
		$entity_c = 'https://idp-c.corp.example/realm';

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();

		// An unbind asks for a new look; the request that makes it finds nobody under brand-b.
		$this->assertTrue( clear_binding( 9 ) );
		reset_request_state();

		// Meanwhile another request remembers a first binding under a third IdP (R2-04: the slower whole-option write used to drop it).
		$GLOBALS['wpdb']->interleave(
			'store:meta_holder:after',
			static function () use ( $entity_c ) {
				$registry              = \WPVIP\SSO\Identity\bound_idp_registry( true );
				$registry[ $entity_c ] = array(
					'key' => 'brand-c',
					'at'  => time(),
				);
				\WPVIP\SSO\Identity\store_bound_idp_registry( $registry );
			}
		);

		$this->assertTrue( idp_scoped(), 'brand-c is remembered and not loaded' );
		$stored = \WPVIP\SSO\Identity\bound_idp_registry( true );

		$this->assertArrayNotHasKey( $entity_b, $stored, 'brand-b is forgotten' );
		$this->assertArrayHasKey( $entity_c, $stored, 'and brand-c, written meanwhile, survives' );
		$this->assertSame( '', removed_idp_key( $entity_b ) );
		$this->assertSame( 'brand-c', removed_idp_key( $entity_c ) );
	}

	public function test_an_idp_noted_again_after_the_lookup_began_is_not_forgotten(): void {
		$entity_b = $this->bound_under_brand_b();

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		$this->assertTrue( clear_binding( 9 ) );
		reset_request_state();

		// A new account binds under brand-b while the lookup runs: the entry is noted afresh, so the old answer ("nobody") no longer applies.
		$GLOBALS['wpdb']->interleave(
			'store:meta_holder:after',
			static function () use ( $entity_b ) {
				$registry                = \WPVIP\SSO\Identity\bound_idp_registry( true );
				$registry[ $entity_b ]['at'] = time() + 5;
				\WPVIP\SSO\Identity\store_bound_idp_registry( $registry );
			}
		);

		$this->assertTrue( idp_scoped() );
		$this->assertSame( 'brand-b', removed_idp_key( $entity_b ), 'still remembered' );
	}

	public function test_nothing_is_forgotten_while_the_registry_lock_is_held_by_another_request(): void {
		$entity_b = $this->bound_under_brand_b();

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		$this->assertTrue( clear_binding( 9 ) );
		reset_request_state();

		$GLOBALS['wpdb']->seed_replay( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK, 'bound-idps', time() + 30 );

		$this->assertTrue( idp_scoped(), 'the forget could not be written, so brand-b stays remembered (fails closed)' );
		$this->assertSame( 'brand-b', removed_idp_key( $entity_b ) );
		$this->assertNotNull( $GLOBALS['wpdb']->replay_row( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK, 'bound-idps' ), 'and the other holder\'s lock is untouched' );
	}

	public function test_a_failed_lookup_counts_as_still_held(): void {
		$entity_b = $this->bound_under_brand_b();

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		$this->assertTrue( clear_binding( 9 ) );
		reset_request_state();

		$GLOBALS['wpdb']->usermeta_meta_key_index = false;

		$this->assertTrue( idp_scoped(), 'an error is never read as "nobody holds it"' );
		$this->assertSame( 'brand-b', removed_idp_key( $entity_b ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->replay_rows( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK ), 'no registry write, no lock taken' );
	}

	public function test_the_add_path_writes_the_registry_when_the_lock_cannot_be_taken(): void {
		// Another request holds the registry lock before this one binds an account under brand-b.
		$GLOBALS['wpdb']->seed_replay( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK, 'bound-idps', time() + 30 );

		$entity_b = $this->bound_under_brand_b();

		$this->assertSame( 'brand-b', \WPVIP\SSO\Identity\bound_idp_registry( true )[ $entity_b ]['key'], 'remembering wins over waiting (PR-01)' );
		$this->assertNotNull( $GLOBALS['wpdb']->replay_row( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK, 'bound-idps' ), 'and the other holder\'s lock row is untouched' );
	}

	public function test_reads_go_to_the_primary_once_the_registry_lock_is_held_and_before_the_lookup(): void {
		$stub = new class() extends VIP_SSO_Test_Store_Wpdb {
			/** @var int[] Statements issued so far, at each send_reads_to_masters() call. */
			public $pinned_at = array();

			public function send_reads_to_masters() {
				$this->pinned_at[] = count( $this->queries );
			}
		};

		$GLOBALS['wpdb'] = $stub;

		$entity_b = $this->bound_under_brand_b();

		$this->assertNotSame( array(), $stub->pinned_at, 'pinned when the add path wrote under the lock' );
		$this->assertGreaterThan( 0, $stub->pinned_at[0], 'after the lock was taken' );

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		$this->assertTrue( clear_binding( 9 ) );
		reset_request_state();

		$stub->pinned_at = array();
		$stub->queries   = array();
		// Nobody is bound under brand-b any more, so this lookup forgets it and scoping turns off.
		$this->assertFalse( idp_scoped() );

		$lookup = array_keys( $this->holder_lookups_at( $stub->queries ) );

		$this->assertNotSame( array(), $lookup, 'the holder lookup ran' );
		$this->assertNotSame( array(), $stub->pinned_at );
		$this->assertLessThanOrEqual( $lookup[0], $stub->pinned_at[0], 'pinned before the holder lookup' );
		$this->assertSame( '', removed_idp_key( $entity_b ) );
	}

	public function test_the_unlocked_add_path_reads_the_registry_fresh_from_the_primary_and_merges(): void {
		$stub = new class() extends VIP_SSO_Test_Store_Wpdb {
			/** @var int Times the primary was asked for. */
			public $pinned = 0;

			public function send_reads_to_masters() {
				++$this->pinned;
			}
		};

		$GLOBALS['wpdb'] = $stub;

		// Another request holds the lock for the whole add, so the add path writes without it.
		$stub->seed_replay( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK, 'bound-idps', time() + 30 );

		// A lock holder's entry that this request's cached copy does not have yet.
		$entity_c = 'https://idp-c.corp.example/realm';
		$stub->interleave(
			'store:insert_replay:after',
			static function () use ( $entity_c ) {
				$GLOBALS['__wp_options']['vip_sso_idp_bound'] = array(
					$entity_c => array(
						'key' => 'brand-c',
						'at'  => time(),
					),
				);
			}
		);

		$entity_b = $this->bound_under_brand_b();

		$this->assertGreaterThan( 0, $stub->pinned, 'the unlocked write read from the primary first' );
		$this->assertNotNull( $stub->replay_row( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK, 'bound-idps' ), 'the lock was never ours' );

		$stored = \WPVIP\SSO\Identity\bound_idp_registry( true );

		$this->assertSame( 'brand-b', $stored[ $entity_b ]['key'], 'the add was written' );
		$this->assertArrayHasKey( $entity_c, $stored, 'merged into the fresh read, never a stale copy' );
	}

	public function test_a_loaded_idp_is_dropped_from_the_unloaded_answer_and_an_unloaded_one_is_not(): void {
		$entity_b = $this->bound_under_brand_b();

		$this->assertSame( 'brand-b', \WPVIP\SSO\Identity\bound_idp_registry( true )[ $entity_b ]['key'], 'remembered' );
		$this->assertArrayNotHasKey( $entity_b, unloaded_bound_idps(), 'loaded again: not in the answer' );

		VIP_SSO_Test_Idps::store( array() );
		Idps\reset_request_state();
		unloaded_bound_idps( true );

		$this->assertSame( array( $entity_b => 'brand-b' ), unloaded_bound_idps(), 'unloaded: in the answer' );

		VIP_SSO_Test_Idps::store( array( VIP_SSO_Test_Idps::entry( 'brand-b', array( 'email_domains' => array( self::DOM_B ) ) ) ) );
		Idps\reset_request_state();
		unloaded_bound_idps( true );

		$this->assertSame( array(), unloaded_bound_idps(), 'loaded again: dropped, and the registry entry is kept' );
		$this->assertArrayHasKey( $entity_b, \WPVIP\SSO\Identity\bound_idp_registry( true ) );
	}

	public function test_the_rebuilt_answer_after_a_lookup_leaves_out_a_loaded_idp_and_the_forgotten_one(): void {
		$entity_b = $this->bound_under_brand_b();
		$entity_x = 'https://idp-x.corp.example/realm';

		// A remembered, unloaded IdP whose recheck is due, next to loaded brand-b (V1-04: reaches the rebuild branch).
		$registry              = \WPVIP\SSO\Identity\bound_idp_registry( true );
		$registry[ $entity_x ] = array(
			'key' => 'brand-x',
			'at'  => time() - 7200,
		);
		\WPVIP\SSO\Identity\store_bound_idp_registry( $registry );
		reset_request_state();

		$this->assertArrayHasKey( $entity_b, \WPVIP\SSO\Identity\bound_idp_registry( true ), 'brand-b is in the registry, loaded' );

		// Another request writes a third entry while the lookup runs; the rebuilt answer reads the registry as written.
		$GLOBALS['wpdb']->interleave(
			'store:meta_holder:after',
			static function () {
				$fresh                                         = \WPVIP\SSO\Identity\bound_idp_registry( true );
				$fresh['https://idp-y.corp.example/realm']     = array(
					'key' => 'brand-y',
					'at'  => time(),
				);
				\WPVIP\SSO\Identity\store_bound_idp_registry( $fresh );
			}
		);

		unloaded_bound_idps( true );

		$answer = unloaded_bound_idps();

		$this->assertCount( 1, $this->holder_lookups(), 'the due entry was looked up, so the answer was rebuilt' );
		$this->assertArrayNotHasKey( $entity_b, $answer, 'a loaded IdP is not in the rebuilt answer' );
		$this->assertArrayNotHasKey( $entity_x, $answer, 'the forgotten IdP is not in it' );
		$this->assertSame( array( 'https://idp-y.corp.example/realm' => 'brand-y' ), $answer, 'the entry another request added meanwhile counts' );
	}

	/** @return array<int,string> Holder lookups by their position in $queries. */
	private function holder_lookups_at( array $queries ): array {
		return array_filter( $queries, static fn( $sql ) => 0 === strpos( $sql, 'SELECT 1 FROM' ) );
	}

	public function test_noting_an_idp_takes_and_gives_back_the_registry_lock_and_keeps_what_another_request_wrote(): void {
		$this->bound_under_brand_b();

		$this->assertSame( array(), $GLOBALS['wpdb']->replay_rows( \WPVIP\SSO\Store\KIND_REGISTRY_LOCK ), 'given back' );
		$this->assertSame( 'brand-b', removed_idp_key( VIP_SSO_Test_Idps::entity_id( 'brand-b' ) ) );
	}
}
