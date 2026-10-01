<?php
/**
 * PA-vip-sso-005 acceptance: static contract checks on src/security.php.
 *
 * Source: Acceptance Criteria "grep -n validateSign src/security.php shows
 * no call with a null fifth argument" and the verified_root_signature()
 * signature.
 */

use PHPUnit\Framework\TestCase;

class PA005StaticContractTest extends TestCase {

	private const SRC = __DIR__ . '/../../src/security.php';

	/**
	 * Top-level arguments of every validateSign( ... ) call, as source text.
	 *
	 * @return array<int, array{line:int, args:string[]}>
	 */
	private static function validate_sign_calls(): array {
		$tokens = token_get_all( file_get_contents( self::SRC ) );
		$calls  = [];
		$n      = count( $tokens );

		for ( $i = 0; $i < $n; $i++ ) {
			if ( ! is_array( $tokens[ $i ] ) || T_STRING !== $tokens[ $i ][0] || 'validateSign' !== $tokens[ $i ][1] ) {
				continue;
			}
			$j = $i + 1;
			while ( $j < $n && is_array( $tokens[ $j ] ) && T_WHITESPACE === $tokens[ $j ][0] ) {
				$j++;
			}
			if ( '(' !== ( $tokens[ $j ] ?? null ) ) {
				continue; // A mention, not a call.
			}
			$depth = 0;
			$args  = [ '' ];
			for ( $k = $j; $k < $n; $k++ ) {
				$t    = $tokens[ $k ];
				$text = is_array( $t ) ? $t[1] : $t;
				if ( in_array( $text, [ '(', '[', '{' ], true ) ) {
					$depth++;
					if ( 1 === $depth ) {
						continue;
					}
				} elseif ( in_array( $text, [ ')', ']', '}' ], true ) ) {
					$depth--;
					if ( 0 === $depth ) {
						break;
					}
				} elseif ( ',' === $text && 1 === $depth ) {
					$args[] = '';
					continue;
				}
				$args[ count( $args ) - 1 ] .= $text;
			}
			$calls[] = [ 'line' => $tokens[ $i ][2], 'args' => array_map( 'trim', $args ) ];
		}
		return $calls;
	}

	public function test_no_validate_sign_call_passes_a_null_xpath(): void {
		$calls = self::validate_sign_calls();
		$this->assertNotEmpty( $calls, 'src/security.php still verifies signatures via validateSign()' );

		foreach ( $calls as $call ) {
			$xpath = $call['args'][4] ?? 'null';
			$this->assertNotSame( 'null', strtolower( $xpath ), 'validateSign() at src/security.php:' . $call['line'] . ' passes a null (or omitted) xpath' );
		}
	}

	public function test_verified_root_signature_exists_with_the_specified_signature(): void {
		$fn = 'WPVIP\\SSO\\Security\\verified_root_signature';
		$this->assertTrue( function_exists( $fn ), "$fn() is defined" );

		$r      = new ReflectionFunction( $fn );
		$params = $r->getParameters();
		$this->assertCount( 4, $params );
		$this->assertSame( [ 'dom', 'root_xpath', 'idp_data', 'failure' ], array_map( fn( $p ) => $p->getName(), $params ) );
		$this->assertSame( 'DOMDocument', (string) $params[0]->getType() );
		$this->assertSame( 'string', (string) $params[1]->getType() );
		$this->assertSame( 'array', (string) $params[2]->getType() );
		$this->assertSame( '?string', (string) $params[3]->getType() );
		$this->assertTrue( $params[3]->isPassedByReference(), '$failure is by reference' );
		$this->assertTrue( $params[3]->isOptional() );
		$this->assertNull( $params[3]->getDefaultValue() );
		$this->assertSame( '?DOMElement', (string) $r->getReturnType() );
	}
}
