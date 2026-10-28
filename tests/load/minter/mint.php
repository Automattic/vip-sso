<?php
/**
 * Test-only SAML IdP for the VIP SSO load harness.
 *
 * Mints a pool of fresh, individually signed SAML messages ahead of a run, so
 * k6 can replay the browser's POST to the SP at any rate without an IdP in
 * the loop. Each message has its own ID, so the SP's replay protection treats
 * every one as new (exactly one use each, which is what a real sign-in is).
 *
 * The signing key is /keys/idp.key; the SP trusts /keys/idp.crt through
 * VIP_SAML_IDP_CERT (stack/wp/wp-config.php). Never used outside this stack.
 *
 * Run inside the php container (bin/mint.sh does this):
 *
 *   php /minter/mint.php --kind=login  --site=single --out=/pools/s1.txt \
 *       --count=15000 --users=10000 [--start=1] [--first-time] \
 *       [--groups=perf-editors] [--encrypt] [--validity=7200]
 *   php /minter/mint.php --kind=logout --site=single --out=/pools/s4.txt \
 *       --count=2000 --users=100000
 *
 * --kind=login   base64 SAMLResponse per line (HTTP-POST binding, unsolicited)
 * --kind=logout  SOAP envelope per line, base64 (the body k6 POSTs to /sso/sls)
 *
 * SP identity (entity ID, ACS URL, SLS URL) is read from /pools/sp-<site>.json,
 * written by bin/install.sh from the running plugin's own settings, so the
 * minter can never disagree with what the SP validates against.
 */

// Test fixture only - never deployed. A CLI script for the load stack: it does
// nothing under a web server, or without VIP_SSO_LOAD=1 in its environment
// (the stack's php service sets it; PA-vip-sso-109, redteam PR-07).
if ( 'cli' !== PHP_SAPI || '1' !== getenv( 'VIP_SSO_LOAD' ) ) {
	exit;
}

/*
 * Extra login inputs (S10, the two-principal races; PA-vip-sso-128):
 *   php /minter/mint.php --kind=login --site=single --out=/pools/bind-B.txt \
 *       --pairs=/seed/out/pairs-B.tsv --name-id-format=persistent
 * --pairs=FILE   one response per line of FILE, "<email><TAB><NameID>", in file order
 *                (--count, --users and --start are ignored). The NameID is what the
 *                subject is called; the email attribute names the account. S10 uses it
 *                to send one NameID for several accounts, or several NameIDs for one.
 * --name-id-format=persistent|email|<URN>   Format of the NameID (default email). With
 *                email the NameID is the email, as before, whatever --pairs says.
 */

// Paths are the container's; MINT_* env overrides let it run on the host too.
$vendor = getenv( 'MINT_VENDOR' ) ?: '/var/www/html/wp-content/plugins/vip-sso/vendor';
$keys   = getenv( 'MINT_KEYS' ) ?: '/keys';
$pools  = getenv( 'MINT_POOLS' ) ?: '/pools';
require $vendor . '/autoload.php';

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

const IDP_ENTITY_ID = 'https://idp.perf.test/';
const NS_SAMLP      = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_SAML       = 'urn:oasis:names:tc:SAML:2.0:assertion';
const EMAIL_FORMAT  = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
const PERSISTENT_FORMAT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';

$opt = getopt( '', [ 'kind:', 'site:', 'out:', 'count:', 'users:', 'start::', 'first-time', 'groups::', 'encrypt', 'validity::', 'email-domain::', 'pairs::', 'name-id-format::' ] );

$kind     = $opt['kind'] ?? 'login';
$site     = $opt['site'] ?? 'single';
$out      = $opt['out'] ?? null;
$count    = (int) ( $opt['count'] ?? 1000 );
$users    = max( 1, (int) ( $opt['users'] ?? 1000 ) );
$start    = (int) ( $opt['start'] ?? 1 );
$first    = isset( $opt['first-time'] );
$groups   = array_filter( explode( ',', (string) ( $opt['groups'] ?? 'perf-editors' ) ) );
$encrypt  = isset( $opt['encrypt'] );
$validity = (int) ( $opt['validity'] ?? 7200 );
$domain   = (string) ( $opt['email-domain'] ?? 'perf.test' );
$pairs    = isset( $opt['pairs'] ) ? (string) $opt['pairs'] : '';
$format   = (string) ( $opt['name-id-format'] ?? 'email' );
$format   = [ 'email' => EMAIL_FORMAT, 'persistent' => PERSISTENT_FORMAT ][ $format ] ?? $format;

if ( ! $out ) {
	fwrite( STDERR, "--out is required\n" );
	exit( 2 );
}

$sp = json_decode( (string) file_get_contents( "{$pools}/sp-{$site}.json" ), true );
if ( empty( $sp['entityId'] ) || empty( $sp['acs'] ) ) {
	fwrite( STDERR, "Missing {$pools}/sp-{$site}.json; run bin/install.sh first.\n" );
	exit( 2 );
}

$idp_key  = file_get_contents( "{$keys}/idp.key" );
$idp_cert = file_get_contents( "{$keys}/idp.crt" );
$sp_cert  = $encrypt ? file_get_contents( "{$keys}/sp.crt" ) : null;

function saml_id() {
	return '_' . bin2hex( random_bytes( 20 ) );
}

function saml_time( $ts ) {
	return gmdate( 'Y-m-d\TH:i:s\Z', $ts );
}

function x( $s ) {
	return htmlspecialchars( (string) $s, ENT_XML1 | ENT_QUOTES );
}

/**
 * Email for the n-th user. Returning users are the ones bin/seed.sh created
 * (user<n>@domain); first-time users do not exist yet (new-<run>-<n>@domain).
 */
function user_email( $n, $first, $domain ) {
	static $run;
	$run = $run ?? substr( bin2hex( random_bytes( 4 ) ), 0, 8 );
	return $first ? "new-{$run}-{$n}@{$domain}" : "user{$n}@{$domain}";
}

/**
 * Enveloped RSA-SHA256 signature over the root element, placed right after
 * its <saml:Issuer> as the SAML schema requires, keeping the element's own
 * ID. (php-saml's Utils::addSign() is an SP-side helper: it can place the
 * signature before Issuer, which the protocol schema rejects.)
 */
function sign_xml( $xml, $idp_key, $idp_cert ) {
	$dom = new DOMDocument();
	$dom->loadXML( $xml );
	$root = $dom->documentElement;

	$dsig = new XMLSecurityDSig();
	$dsig->setCanonicalMethod( XMLSecurityDSig::EXC_C14N );
	$dsig->addReference(
		$root,
		XMLSecurityDSig::SHA256,
		[ 'http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N ],
		[ 'id_name' => 'ID', 'overwrite' => false ]
	);

	$key = new XMLSecurityKey( XMLSecurityKey::RSA_SHA256, [ 'type' => 'private' ] );
	$key->loadKey( $idp_key );
	$dsig->sign( $key );
	$dsig->add509Cert( $idp_cert );

	$issuer = $root->getElementsByTagNameNS( NS_SAML, 'Issuer' )->item( 0 );
	$dsig->insertSignature( $root, $issuer->nextSibling );

	return $dom->saveXML( $root );
}

function signed_assertion( $sp, $email, array $groups, $validity, $idp_key, $idp_cert, $name_id = null, $format = EMAIL_FORMAT ) {
	$now   = time();
	$until = saml_time( $now + $validity );
	$attrs = '';

	foreach ( [ 'email' => [ $email ], 'groups' => $groups ] as $name => $values ) {
		if ( ! $values ) {
			continue;
		}
		$attrs .= '<saml:Attribute Name="' . x( $name ) . '" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">';
		foreach ( $values as $v ) {
			$attrs .= '<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">' . x( $v ) . '</saml:AttributeValue>';
		}
		$attrs .= '</saml:Attribute>';
	}

	$xml = '<saml:Assertion xmlns:saml="' . NS_SAML . '" ID="' . saml_id() . '" Version="2.0" IssueInstant="' . saml_time( $now ) . '">'
		. '<saml:Issuer>' . x( IDP_ENTITY_ID ) . '</saml:Issuer>'
		. '<saml:Subject>'
		. '<saml:NameID Format="' . x( $format ) . '">' . x( $name_id ?? $email ) . '</saml:NameID>'
		. '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
		. '<saml:SubjectConfirmationData NotOnOrAfter="' . $until . '" Recipient="' . x( $sp['acs'] ) . '"/>'
		. '</saml:SubjectConfirmation>'
		. '</saml:Subject>'
		. '<saml:Conditions NotBefore="' . saml_time( $now - 60 ) . '" NotOnOrAfter="' . $until . '">'
		. '<saml:AudienceRestriction><saml:Audience>' . x( $sp['entityId'] ) . '</saml:Audience></saml:AudienceRestriction>'
		. '</saml:Conditions>'
		. '<saml:AuthnStatement AuthnInstant="' . saml_time( $now ) . '" SessionIndex="' . saml_id() . '">'
		. '<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>'
		. '</saml:AuthnStatement>'
		. ( $attrs ? '<saml:AttributeStatement>' . $attrs . '</saml:AttributeStatement>' : '' )
		. '</saml:Assertion>';

	return sign_xml( $xml, $idp_key, $idp_cert );
}

/**
 * Replace the (signed) Assertion with an EncryptedAssertion to the SP cert:
 * AES-256-CBC content key, RSA-OAEP key transport, as Keycloak does.
 */
function encrypt_assertion( DOMDocument $doc, DOMElement $assertion, $sp_cert ) {
	$sym = new XMLSecurityKey( XMLSecurityKey::AES256_CBC );
	$sym->generateSessionKey();

	$rsa = new XMLSecurityKey( XMLSecurityKey::RSA_OAEP_MGF1P, [ 'type' => 'public' ] );
	$rsa->loadKey( $sp_cert, false, true );

	$enc = new XMLSecEnc();
	$enc->setNode( $assertion );
	$enc->type = XMLSecEnc::Element;
	$enc->encryptKey( $rsa, $sym );
	$data = $enc->encryptNode( $sym, false );

	$wrapper = $doc->createElementNS( NS_SAML, 'saml:EncryptedAssertion' );
	$wrapper->appendChild( $doc->importNode( $data, true ) );
	$assertion->parentNode->replaceChild( $wrapper, $assertion );
}

function login_response( $sp, $email, array $groups, $validity, $idp_key, $idp_cert, $sp_cert, $name_id = null, $format = EMAIL_FORMAT ) {
	$now = time();
	$doc = new DOMDocument();
	$doc->loadXML(
		'<samlp:Response xmlns:samlp="' . NS_SAMLP . '" xmlns:saml="' . NS_SAML . '" ID="' . saml_id() . '" Version="2.0" IssueInstant="' . saml_time( $now ) . '" Destination="' . x( $sp['acs'] ) . '">'
		. '<saml:Issuer>' . x( IDP_ENTITY_ID ) . '</saml:Issuer>'
		. '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
		. '</samlp:Response>'
	);

	$assertion_doc = new DOMDocument();
	$assertion_doc->loadXML( signed_assertion( $sp, $email, $groups, $validity, $idp_key, $idp_cert, $name_id, $format ) );
	$assertion = $doc->importNode( $assertion_doc->documentElement, true );
	$doc->documentElement->appendChild( $assertion );

	if ( $sp_cert ) {
		encrypt_assertion( $doc, $assertion, $sp_cert );
	}

	return base64_encode( $doc->saveXML( $doc->documentElement ) );
}

function soap_logout( $sp, $email, $idp_key, $idp_cert ) {
	$now = time();
	$req = '<samlp:LogoutRequest xmlns:samlp="' . NS_SAMLP . '" xmlns:saml="' . NS_SAML . '" ID="' . saml_id() . '" Version="2.0" IssueInstant="' . saml_time( $now ) . '" Destination="' . x( $sp['sls'] ) . '">'
		. '<saml:Issuer>' . x( IDP_ENTITY_ID ) . '</saml:Issuer>'
		. '<saml:NameID Format="' . EMAIL_FORMAT . '">' . x( $email ) . '</saml:NameID>'
		. '<samlp:SessionIndex>' . saml_id() . '</samlp:SessionIndex>'
		. '</samlp:LogoutRequest>';

	$signed = new DOMDocument();
	$signed->loadXML( sign_xml( $req, $idp_key, $idp_cert ) );

	$env = new DOMDocument();
	$env->loadXML( '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>' );
	$body = $env->getElementsByTagNameNS( 'http://schemas.xmlsoap.org/soap/envelope/', 'Body' )->item( 0 );
	$body->appendChild( $env->importNode( $signed->documentElement, true ) );

	return base64_encode( $env->saveXML( $env->documentElement ) );
}

$fh = fopen( $out, 'w' );
$t0 = microtime( true );

if ( '' !== $pairs ) {
	// One response per line of the pairs file: the account is named by the email attribute, the subject by the NameID.
	if ( 'login' !== $kind ) {
		fwrite( STDERR, "--pairs mints login responses only\n" );
		exit( 2 );
	}

	$count = 0;
	foreach ( file( $pairs, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) ?: [] as $row ) {
		$cols = explode( "\t", $row );
		if ( 2 !== count( $cols ) || '' === $cols[0] || '' === $cols[1] ) {
			fwrite( STDERR, "bad pairs line: expected <email><TAB><NameID>\n" );
			exit( 2 );
		}
		fwrite( $fh, login_response( $sp, $cols[0], $groups, $validity, $idp_key, $idp_cert, $sp_cert, EMAIL_FORMAT === $format ? $cols[0] : $cols[1], $format ) . "\n" );
		++$count;
	}

	fclose( $fh );
	fprintf( STDERR, "minted %d login messages from %s for %s in %.1fs -> %s\n", $count, $pairs, $site, microtime( true ) - $t0, $out );
	exit( 0 );
}

for ( $i = 0; $i < $count; $i++ ) {
	$n     = $start + ( $i % $users );
	$email = user_email( $first ? $start + $i : $n, $first, $domain );

	$line = 'logout' === $kind
		? soap_logout( $sp, $email, $idp_key, $idp_cert )
		: login_response( $sp, $email, $groups, $validity, $idp_key, $idp_cert, $sp_cert );

	fwrite( $fh, $line . "\n" );
}

fclose( $fh );
fprintf( STDERR, "minted %d %s messages for %s in %.1fs -> %s\n", $count, $kind, $site, microtime( true ) - $t0, $out );
