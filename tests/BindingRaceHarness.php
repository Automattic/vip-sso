<?php
/**
 * Shared harness for the binding lock's forced-interleaving tests
 * (plan 0.13.0 sections 3.1 and 3.2).
 *
 * A test drives one request (a sign-in through VIP SSO's own
 * `wpsimplesaml_match_user` callbacks as bootstrap() registers them, or a
 * WP-CLI command) and lands another request at a named point of it through
 * the store shim's hooks (VIP_SSO_Test_Store_Wpdb::interleave() and stall()).
 * Nothing here sleeps and nothing leaves the process.
 *
 * The sign-in is verified by a real php-saml Settings and a response signed
 * with a key generated for the run, so Identity\verified_certs() finds a real
 * signer; the fixtures are genuine signatures, never altered ones.
 */

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

use function WPVIP\SSO\Identity\reset_request_state;
use function WPVIP\SSO\Security\name_id_hash;
use function WPVIP\SSO\Store\lock_account;
use function WPVIP\SSO\Store\name_id_key;
use function WPVIP\SSO\Store\name_id_owner;

use const WPVIP\SSO\Store\CLAIMED;
use const WPVIP\SSO\Store\KIND_BINDING_LOCK;

require_once __DIR__ . '/shims/identity-clock.php';
require_once __DIR__ . '/shims/wp-cli-recorder.php';
require_once dirname( __DIR__ ) . '/src/class-cli.php';

if ( ! class_exists( 'BindingRaceCommand' ) ) {
	/** The CLI with a terminal on standard input, so `unbind --yes` and `bind` run. */
	class BindingRaceCommand extends \WPVIP\SSO\CLI {
		protected function stdin_is_tty() {
			return true;
		}
	}
}

trait BindingRaceHarness {

	/** @var array<string, array{0: string, 1: string}> Keypair [ private key, certificate ] per label. */
	private static array $race_keys = [];

	/** @var array The harness's default role definitions. */
	private static array $race_roles = [];

	/** @var mixed The `$wpdb` before the test. */
	private $race_wpdb;

	/** @var int How many requests of this harness are running: above zero, the next one is another request landing inside it. */
	private $race_depth = 0;

	/** @var string[] Keypair labels the site lists as extra signing certificates, as pasted IdP metadata does. */
	private array $race_extras = [];

	/** @var string The NameID Format php-saml reports for the next sign-ins; '' is the email format. */
	private string $race_format = '';

	private static function race_boot(): void {
		self::$race_roles = self::$race_roles ?: $GLOBALS['__wp_roles'];

		foreach ( [ 'a', 'b', 'c' ] as $label ) {
			if ( isset( self::$race_keys[ $label ] ) ) {
				continue;
			}

			$pkey = openssl_pkey_new( [ 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ] );
			$x509 = openssl_csr_sign( openssl_csr_new( [ 'CN' => 'unit-test-race-' . $label ], $pkey ), null, $pkey, 1 );
			openssl_x509_export( $x509, $cert );
			openssl_pkey_export( $pkey, $key );
			self::$race_keys[ $label ] = [ $key, $cert ];
		}
	}

	private function race_set_up(): void {
		self::race_boot();
		$this->race_wpdb = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb'] = new VIP_SSO_Test_Store_Wpdb();
		$this->race_reset();
	}

	private function race_tear_down(): void {
		$this->race_reset();
		$GLOBALS['wpdb'] = $this->race_wpdb;
	}

	private function race_reset(): void {
		putenv( 'VIP_SAML_IDENTITY_BINDING' );
		putenv( 'WPVIP_SSO_IDENTITY_BINDING' );
		putenv( 'VIP_SAML_IDP_CERT_NEW' );
		unset(
			$_ENV['VIP_SAML_IDENTITY_BINDING'],
			$_ENV['WPVIP_SSO_IDENTITY_BINDING'],
			$_ENV['VIP_SAML_IDP_CERT_NEW'],
			$GLOBALS['__identity_clock_offset'],
			$GLOBALS['__store_clock_offset'],
			$GLOBALS['__meta_race'],
			$GLOBALS['__after_add_user_meta'],
			$GLOBALS['__before_add_user_meta'],
			$GLOBALS['__wp_meta_snapshot'],
			$GLOBALS['vip_simple_saml_authenticating']
		);
		$this->race_extras                = [];
		$this->race_format                = '';
		$_POST                            = [];
		$GLOBALS['__vip_env']             = [];
		$GLOBALS['__wp_filters']          = [];
		$GLOBALS['__wp_current_blog']     = 1;
		$GLOBALS['__wp_current_user_id']  = 0;
		$GLOBALS['__wp_session_token']    = '';
		$GLOBALS['__wp_sessions']         = [];
		$GLOBALS['__wp_users']            = [];
		$GLOBALS['__wp_user_meta']        = [];
		$GLOBALS['__wp_super_admins']     = [];
		$GLOBALS['__wp_is_multisite']     = false;
		$GLOBALS['__wp_write_calls']      = [];
		$GLOBALS['__wp_meta_value_scans'] = 0;
		$GLOBALS['__wp_site_transients']  = [];
		$GLOBALS['__wp_site_options']     = [];
		$GLOBALS['__wp_roles']            = self::$race_roles ?: $GLOBALS['__wp_roles'];
		$GLOBALS['__saml_instance']       = false;
		$GLOBALS['__wp_cli_output']       = [];
		reset_request_state();

		if ( ( $GLOBALS['wpdb'] ?? null ) instanceof VIP_SSO_Test_Store_Wpdb ) {
			$GLOBALS['wpdb']->reset();
		}
	}

	// --- the site ---------------------------------------------------------------

	private static function race_idp(): string {
		return 'https://idp.corp.example/realm';
	}

	/** The fingerprint a binding records for a keypair label. */
	private static function race_fp( string $label = 'a' ): string {
		self::race_boot();

		return (string) openssl_x509_fingerprint( self::$race_keys[ $label ][1], 'sha256' );
	}

	/** A multisite whose sites each have their own SSO config (VIP_SAML_NETWORK_MODE=false). */
	private function race_per_site_network(): void {
		$GLOBALS['__wp_is_multisite'] = true;
		$GLOBALS['__vip_env']         = [ 'WPVIP_SSO_NETWORK_MODE' => 'false' ];
		add_filter( 'wpsimplesaml_network_activated', '\\WPVIP\\SSO\\network_mode', 10 );
	}

	/** VIP SSO's `wpsimplesaml_match_user` callbacks, exactly as bootstrap() registers them. */
	private function race_install_chain(): void {
		$filters                 = $GLOBALS['__wp_filters'];
		$removed                 = $GLOBALS['__wp_removed_actions'] ?? [];
		$GLOBALS['__wp_filters'] = [];

		try {
			\WPVIP\SSO\bootstrap();
			$registered = $GLOBALS['__wp_filters']['wpsimplesaml_match_user'] ?? [];
		} finally {
			$GLOBALS['__wp_filters']         = $filters;
			$GLOBALS['__wp_removed_actions'] = $removed;
		}

		ksort( $registered );

		// The account-selecting part of the chain: support guard, email check, support re-check, binding (twice).
		$GLOBALS['__wp_filters']['wpsimplesaml_match_user'] = array_intersect_key( $registered, array_flip( [ 6, 7, 8, 18, 19 ] ) );
	}

	private function race_user( int $id, string $email, array $roles = [ 'editor' ] ): WP_User {
		$user                            = new WP_User( $id, $email );
		$user->roles                     = $roles;
		$user->user_login                = 'login' . $id;
		$GLOBALS['__wp_users'][ $email ] = $user;

		return $user;
	}

	private static function race_hash( string $name_id ): string {
		return name_id_hash( $name_id, 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' );
	}

	// --- one request ------------------------------------------------------------

	/** A response whose assertion is genuinely signed by keypair $label. */
	private static function race_signed_response( string $label, string $name_id ): string {
		$ns    = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';
		$now   = gmdate( 'Y-m-d\TH:i:s\Z' );
		$later = gmdate( 'Y-m-d\TH:i:s\Z', \time() + 300 );
		$doc   = new DOMDocument();

		$doc->loadXML(
			'<saml:Assertion ' . $ns . ' ID="_a' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::race_idp() . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' . $name_id . '</saml:NameID></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $now . '" NotOnOrAfter="' . $later . '"/>'
			. '</saml:Assertion>'
		);

		$root = $doc->documentElement;
		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
		$dsig->addReference(
			$root,
			XMLSecurityDSig::SHA256,
			[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
			[ 'id_name' => 'ID', 'overwrite' => false ]
		);

		$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
		$key->loadKey( self::$race_keys[ $label ][0] );
		$dsig->sign( $key );
		$dsig->add509Cert( self::$race_keys[ $label ][1], true );
		$dsig->insertSignature( $root, $root->firstChild->nextSibling );

		return '<samlp:Response ' . $ns . ' ID="_r' . bin2hex( random_bytes( 6 ) ) . '" Version="2.0" IssueInstant="' . $now . '">'
			. '<saml:Issuer>' . self::race_idp() . '</saml:Issuer>' . $doc->saveXML( $root ) . '</samlp:Response>';
	}

	/**
	 * The state php-saml leaves after it verified a response for $name_id: the
	 * Auth and the posted SAMLResponse. $signed_by null is a sign-in with no
	 * certificate to determine (no response document), as the plain binding
	 * tests use.
	 */
	private function race_asserting( string $name_id, ?string $signed_by = 'a', string $entity = '' ): void {
		self::race_boot();
		$entity = '' === $entity ? self::race_idp() : $entity;
		$xml    = null === $signed_by ? '' : self::race_signed_response( $signed_by, $name_id );

		$idp    = [
			'entityId'            => $entity,
			'singleSignOnService' => [ 'url' => $entity . '/sso' ],
			'x509cert'            => self::$race_keys['a'][1],
		];

		// Extra signing certificates, as pasted IdP metadata lists them (race_extras).
		if ( $this->race_extras ) {
			$idp['x509certMulti'] = [ 'signing' => array_map( static fn( $label ) => self::$race_keys[ $label ][1], $this->race_extras ) ];
		}

		$settings = new \OneLogin\Saml2\Settings(
			[
				'strict' => false,
				'sp'     => [
					'entityId'                 => 'https://sp.corp.example/',
					'assertionConsumerService' => [ 'url' => 'https://sp.corp.example/sso/verify/' ],
				],
				'idp'    => $idp,
			],
			false
		);

		$_POST  = '' === $xml ? [] : [ 'SAMLResponse' => base64_encode( $xml ) ];
		$format = '' === $this->race_format ? 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' : $this->race_format;

		$GLOBALS['__saml_instance'] = new class( $settings, $name_id, $xml, $format ) {
			public function __construct( private $settings, private $value, private $xml, private $format ) {}
			public function getNameId() { return $this->value; }
			public function getNameIdFormat() { return $this->format; }
			public function getSettings() { return $this->settings; }
			public function getLastRequestXML() { return ''; }
			public function getLastResponseXML() { return $this->xml; }
		};
	}

	/**
	 * One sign-in request, whole: a fresh request state, php-saml holding the
	 * NameID, the chain applied. Called from an interleave it is another
	 * request, and the outer one goes on as it was (race_request()).
	 *
	 * @return array{0: ?RuntimeException, 1: string} The refusal (null when the sign-in goes on) and the audit log.
	 */
	private function race_sign_in( string $email, string $name_id, ?string $signed_by = 'a', string $entity = '' ): array {
		$error = null;
		$log   = '';

		$this->race_request(
			function () use ( $email, $name_id, $signed_by, $entity, &$error, &$log ) {
				reset_request_state();
				$this->race_asserting( $name_id, $signed_by, $entity );

				$log = self::race_audit_log_of(
					static function () use ( $email, $name_id, &$error ) {
						try {
							apply_filters( 'wpsimplesaml_match_user', null, $email, [], $name_id );
						} catch ( RuntimeException $e ) {
							$error = $e;
						}
					}
				);
			}
		);

		return [ $error, $log ];
	}

	/**
	 * Run one request. PHP keeps a request's state in function statics, and a
	 * test runs every request in one process, so a request that lands inside
	 * another (an interleave) would otherwise overwrite the outer request's
	 * state: the locks it holds, why its last write failed, which accounts it
	 * has evaluated. In production they are separate processes. So the outer
	 * request's state is saved before a nested request and put back after it.
	 */
	private function race_request( callable $run ): void {
		$nested = $this->race_depth > 0;
		$saved  = $nested ? $this->race_request_state() : null;

		if ( $nested ) {
			// The other request starts with nothing held and nothing remembered.
			foreach ( array_keys( \WPVIP\SSO\Identity\held_binding_locks() ) as $id ) {
				\WPVIP\SSO\Identity\held_binding_locks( $id, 0 );
			}
		}

		++$this->race_depth;

		try {
			$run();
		} finally {
			--$this->race_depth;

			if ( $nested ) {
				$this->race_restore_request_state( $saved );
			}
		}
	}

	private function race_request_state(): array {
		$ids   = array_map( static fn( $user ) => (int) $user->ID, array_values( $GLOBALS['__wp_users'] ) );
		$state = [
			'saml'      => $GLOBALS['__saml_instance'] ?? false,
			'post'      => $_POST,
			'cli'       => $GLOBALS['__wp_cli_output'] ?? [],
			'held'      => \WPVIP\SSO\Identity\held_binding_locks(),
			'failure'   => \WPVIP\SSO\Identity\last_write_failure(),
			'evaluated' => \WPVIP\SSO\Identity\evaluated_accounts(),
			'approved'  => \WPVIP\SSO\Identity\approved_accounts(),
			'deferred'  => \WPVIP\SSO\Identity\deferred_binding(),
			'refused'   => \WPVIP\SSO\Identity\sign_in_refused(),
			'resolved'  => \WPVIP\SSO\Identity\resolved_account(),
			'lost'      => [],
			'residue'   => [],
		];

		foreach ( $ids as $id ) {
			// Absent on the base this suite is proven red against (0.12.1).
			if ( function_exists( 'WPVIP\\SSO\\Identity\\lost_binding_lock' ) ) {
				$state['lost'][ $id ] = \WPVIP\SSO\Identity\lost_binding_lock( $id );
			}

			if ( function_exists( 'WPVIP\\SSO\\Identity\\lock_residue' ) ) {
				$state['residue'][ $id ] = \WPVIP\SSO\Identity\lock_residue( $id );
			}
		}

		return $state;
	}

	private function race_restore_request_state( array $state ): void {
		$GLOBALS['__saml_instance'] = $state['saml'];
		$_POST                      = $state['post'];
		$GLOBALS['__wp_cli_output'] = $state['cli'];

		reset_request_state();

		foreach ( array_keys( \WPVIP\SSO\Identity\held_binding_locks() ) as $id ) {
			\WPVIP\SSO\Identity\held_binding_locks( $id, 0 );
		}

		foreach ( $state['held'] as $id => $token ) {
			\WPVIP\SSO\Identity\held_binding_locks( $id, $token );
		}

		foreach ( array_keys( $state['evaluated'] ) as $id ) {
			\WPVIP\SSO\Identity\evaluated_accounts( $id );
		}

		foreach ( array_keys( $state['approved'] ) as $id ) {
			\WPVIP\SSO\Identity\approved_accounts( $id );
		}

		if ( is_array( $state['deferred'] ) ) {
			\WPVIP\SSO\Identity\deferred_binding( $state['deferred'] );
		}

		if ( $state['refused'] ) {
			\WPVIP\SSO\Identity\resolved_account( false );
		} elseif ( $state['resolved'] instanceof WP_User ) {
			\WPVIP\SSO\Identity\resolved_account( $state['resolved'] );
		}

		foreach ( $state['lost'] as $id => $lost ) {
			\WPVIP\SSO\Identity\lost_binding_lock( $id, (bool) $lost );
		}

		foreach ( $state['residue'] as $id => $residue ) {
			\WPVIP\SSO\Identity\lock_residue( $id, is_array( $residue ) ? $residue : false );
		}

		\WPVIP\SSO\Identity\last_write_failure( $state['failure'] );
	}

	/** Run a WP-CLI command of the plugin; return its error text (null when it succeeded) and everything it printed. */
	private function race_cli( string $command, array $args, array $assoc = [] ): array {
		$error = null;
		$text  = '';

		$this->race_request(
			static function () use ( $command, $args, $assoc, &$error, &$text ) {
				$GLOBALS['__wp_cli_output'] = [];

				self::race_audit_log_of(
					static function () use ( $command, $args, $assoc, &$error ) {
						try {
							( new BindingRaceCommand() )->$command( $args, $assoc );
						} catch ( WP_CLI_Recorder_Exit $e ) {
							$error = $e->getMessage();
						}
					}
				);

				$text = (string) json_encode( $GLOBALS['__wp_cli_output'] );
			}
		);

		return [ $error, $text ];
	}

	/** Another request that is plain code (a direct call of a plugin function), with its own request state. */
	private function race_other( callable $run ) {
		$result = null;

		$this->race_request(
			static function () use ( $run, &$result ) {
				reset_request_state();
				$result = $run();
			}
		);

		return $result;
	}

	/** Run $fn with error_log() pointed at a temp file; return what was logged. Nests. */
	private static function race_audit_log_of( callable $fn ): string {
		$log      = (string) tempnam( sys_get_temp_dir(), 'vipsso' );
		$previous = ini_set( 'error_log', $log );

		try {
			$fn();
		} finally {
			ini_set( 'error_log', (string) $previous );
		}

		$text = (string) file_get_contents( $log );
		unlink( $log );

		return $text;
	}

	/** The audit lines of one event, decoded. */
	private static function race_events( string $log, string $event ): array {
		$found = [];

		foreach ( explode( "\n", $log ) as $line ) {
			$at = strpos( $line, 'vip-sso audit ' );

			if ( false !== $at ) {
				$data = json_decode( substr( $line, $at + strlen( 'vip-sso audit ' ) ), true );

				if ( is_array( $data ) && ( $data['event'] ?? '' ) === $event ) {
					$found[] = $data;
				}
			}
		}

		return $found;
	}

	// --- assertions and inspectors ---------------------------------------------

	private function race_assert_refused( ?RuntimeException $error, string $log, int $user_id, string $detail = 'binding_busy', string $reason = 'identity_mismatch', string $message = '' ): void {
		$this->assertInstanceOf( RuntimeException::class, $error, 'the sign-in ends' . ( '' === $message ? '' : ': ' . $message ) );
		$this->assertSame( 400, $error->getCode() );
		$this->assertSame( 'This sign-in could not be matched to an account.', $error->getMessage(), 'one text for every refusal' );

		$expected = [
			'event'   => 'identity_refused',
			'reason'  => $reason,
			'user_id' => $user_id,
			'mode'    => 'strict',
		];

		if ( '' !== $detail ) {
			$expected['detail'] = $detail;
		}

		$this->assertSame( [ $expected ], self::race_events( $log, 'identity_refused' ), $message );
	}

	private function race_assert_passed( ?RuntimeException $error, string $log, string $message = '' ): void {
		$this->assertNull( $error, 'the sign-in goes on' . ( '' === $message ? '' : ': ' . $message ) );
		$this->assertSame( [], self::race_events( $log, 'identity_refused' ), $message );
	}

	/** Every binding row of an account, read straight from the meta store. */
	private function race_rows( int $user_id, string $key = '_vip_saml_name_id_hash' ): array {
		return vip_sso_test_meta_values( $user_id, $key );
	}

	/** The meta keys an account has that belong to its binding or an approval. */
	private function race_binding_keys( int $user_id ): array {
		$keys = [];

		foreach ( array_keys( $GLOBALS['__wp_user_meta'][ $user_id ] ?? [] ) as $key ) {
			if ( 0 !== strpos( (string) $key, "\0" ) && ( 0 === strpos( (string) $key, '_vip_saml_n' ) || 0 === strpos( (string) $key, '_vip_saml_bind_next' ) ) ) {
				$keys[] = (string) $key;
			}
		}

		sort( $keys );

		return $keys;
	}

	/** Bind an account the way an operator's `bind --name-id` leaves it outside per-site mode: no certificate, no IdP. */
	private function race_bind_raw( int $user_id, string $name_id, bool $index = true ): string {
		$hash = self::race_hash( $name_id );

		$GLOBALS['__wp_user_meta'][ $user_id ]['_vip_saml_name_id_hash'] = $hash;

		if ( $index ) {
			$GLOBALS['__wp_user_meta'][ $user_id ][ '_vip_saml_nid_' . $hash ] = 'operator:1790000000';
		}

		$GLOBALS['wpdb']->name_id[ name_id_key( '', $hash ) ] = [
			'user_id'    => $user_id,
			'created_at' => \time(),
		];

		return $hash;
	}

	/** The account that holds the claim on a NameID hash, or null. */
	private function race_claim_owner( string $hash, string $scope = '' ): ?int {
		$owner = name_id_owner( $scope, $hash );

		return is_array( $owner ) ? (int) $owner['user_id'] : null;
	}

	/** Every NameID claim an account holds, as claim keys. */
	private function race_claims_of( int $user_id ): array {
		return array_keys( array_filter( $GLOBALS['wpdb']->name_id, static fn( $row ) => $row['user_id'] === $user_id ) );
	}

	/** The binding lock rows in the replay table. */
	private function race_lock_rows(): array {
		return $GLOBALS['wpdb']->replay_rows( KIND_BINDING_LOCK );
	}

	/** Another request holds the account's lock. Returns its token. */
	private function race_hold_lock( int $user_id ): int {
		$lock = lock_account( $user_id );
		$this->assertSame( CLAIMED, $lock['state'] );

		return $lock['token'];
	}

	/** The store statements issued since the queries were last emptied, by kind of statement. */
	private function race_statements(): array {
		return array_map(
			static function ( $sql ) {
				if ( 0 === strpos( $sql, 'INSERT IGNORE INTO `wp_vip_sso_replay`' ) ) {
					return 'lock';
				}

				if ( 1 === preg_match( '/^DELETE FROM `wp_vip_sso_replay` .* AND expires_at = \d+ LIMIT 1$/', $sql ) ) {
					return 'unlock';
				}

				if ( 1 === preg_match( '/^DELETE FROM `wp_vip_sso_replay` .* AND expires_at < \d+ LIMIT 1$/', $sql ) ) {
					return 'reap';
				}

				if ( 0 === strpos( $sql, 'INSERT IGNORE INTO `wp_vip_sso_name_id`' ) ) {
					return 'claim';
				}

				if ( 0 === strpos( $sql, 'SELECT user_id, created_at FROM `wp_vip_sso_name_id`' ) ) {
					return 'owner';
				}

				if ( 0 === strpos( $sql, 'DELETE FROM `wp_vip_sso_name_id`' ) ) {
					return 'release';
				}

				return 'other';
			},
			$GLOBALS['wpdb']->queries
		);
	}

	/**
	 * Give an account the takeover mark without recording a write: it models an
	 * account the plugin has already seen sign in (_vip_sso_takeover). For the
	 * tests that pin the exact writes of a sign-in; the one-time credential
	 * reset is FirstLoginCredentialResetTest's subject.
	 */
	private function race_settle( int $user_id ): void {
		$GLOBALS['__wp_user_meta'][ $user_id ]['_vip_sso_takeover'] = time();
	}

	/** Meta write calls since the last reset, by function name. */
	private function race_writes(): array {
		return array_values(
			array_filter(
				$GLOBALS['__wp_write_calls'],
				static fn( $call ) => in_array( $call, [ 'add_user_meta', 'update_user_meta', 'delete_user_meta', 'delete_metadata_by_mid' ], true )
			)
		);
	}

	/** Forget the statements and writes so far: the request under test starts here. */
	private function race_start_counting(): void {
		$GLOBALS['wpdb']->queries    = [];
		$GLOBALS['__wp_write_calls'] = [];
	}
}
