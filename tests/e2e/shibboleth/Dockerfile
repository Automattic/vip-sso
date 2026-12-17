# The e2e Shibboleth IdP (wordpress-shib's identity provider).
#
# BASE is the InCommon Trusted Access Platform (TAP) Shibboleth IdP image,
# published by Internet2 as i2incommon/shib-idp, pinned by digest in
# docker-compose.yml (the x-shib-image anchor). This file only lays the e2e
# configuration over it; the IdP keeps every Shibboleth default the files below
# do not name, in particular relying-party.xml, which is NOT touched, so the
# relying-party defaults (signed responses, unsigned assertions, assertions
# encrypted to the SP's key, transient NameID) are the ones Shibboleth ships.
#
# generated/ is written by tests/e2e/shibboleth-instance.sh on every run and is
# never committed: fresh IdP signing and encryption keys, the IdP metadata, the
# SP metadata the IdP trusts (fetched from wordpress-shib), the static users.
#
# Every RUN step below fails loudly if the image is not shaped the way this
# file assumes (a grep that must match). That is on purpose: the layout of the
# TAP image was read from its documentation, not from a run, until the first
# run on a throwaway stack (README, "The Shibboleth IdP instance").
ARG BASE

FROM ${BASE}

COPY generated/idp-signing.key generated/idp-signing.crt generated/idp-encryption.key generated/idp-encryption.crt /opt/shibboleth-idp/credentials/
COPY generated/idp-metadata.xml generated/sp-metadata.xml generated/sp-metadata-multiidp.xml /opt/shibboleth-idp/metadata/
COPY generated/htpasswd.txt /opt/shibboleth-idp/credentials/htpasswd.txt
COPY attribute-resolver.xml attribute-filter.xml metadata-providers.xml /opt/shibboleth-idp/conf/
COPY idp-properties.append /tmp/idp-properties.append

# idp.properties keeps the image's own sealer settings and everything else; the
# The image's own Tomcat 11 stays as it is: HTTPS on 443 with its own PEM
# certificate in /opt/certs. The image's usage beacon (sendtierbeacon.sh, run
# from cron) is replaced by a no-op: the stack makes no outbound requests, and
# docker-compose.yml also gives the container no working DNS.
#
# The lines appended last win (java.util.Properties). The static users are an
# htpasswd file behind Shibboleth's own HTPasswdValidator (the image's
# password-authn-config.xml lists it as a commented example; the active LDAP
# validator is replaced by it): no LDAP, no JAAS, no second container.
RUN set -eux; \
	home=/opt/shibboleth-idp; \
	test -f "$home/conf/idp.properties"; \
	cat /tmp/idp-properties.append >> "$home/conf/idp.properties"; \
	rm -f /tmp/idp-properties.append; \
	pw="$home/conf/authn/password-authn-config.xml"; \
	test "$(grep -c '<ref bean="shibboleth.LDAPValidator" */>' "$pw")" = 1; \
	sed -i 's#<ref bean="shibboleth.LDAPValidator" */>#<bean parent="shibboleth.HTPasswdValidator"><property name="resource" value="%{idp.home}/credentials/htpasswd.txt"/></bean>#' "$pw"; \
	grep -q 'shibboleth.HTPasswdValidator"><property' "$pw"; \
	test -f /usr/bin/sendtierbeacon.sh; \
	printf '#!/bin/sh\n# e2e: no outbound requests (the image sends a usage beacon to Internet2)\nexit 0\n' > /usr/bin/sendtierbeacon.sh; \
	chmod +x /usr/bin/sendtierbeacon.sh; \
	chmod -R a+rX "$home/conf" "$home/credentials" "$home/metadata"
