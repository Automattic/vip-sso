<?php
/**
 * Test stand-in for upstream's HumanMade\SimpleSaml\instance() factory: the
 * replay-protection filter reads the last processed assertion from it.
 */

namespace HumanMade\SimpleSaml;

function instance() {
	return $GLOBALS['__saml_instance'] ?? false;
}
