"""
SSSD kdcinfo / kpasswdinfo and Kerberos locator plugin tests.

Covers the krb5_use_kdcinfo option, upper-case realm info file generation,
stale case-variant cleanup, and sssd_krb5_locator_plugin fallback across
AD, Samba, IPA, LDAP+KRB5, IPA trusts, and AD forests.

:requirement: SSSD - Kerberos
"""

from __future__ import annotations

import time

import pytest
from sssd_test_framework.misc import realm_mixed_case
from sssd_test_framework.roles.ad import AD
from sssd_test_framework.roles.base import BaseLinuxRole
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericADProvider, GenericProvider
from sssd_test_framework.roles.ipa import IPA
from sssd_test_framework.roles.kdc import KDC
from sssd_test_framework.roles.samba import Samba
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup

# RFC 5737 TEST-NET-1, simulates the KDC of a decommissioned server
RETIRED_KDC = "192.0.2.1"
TEST_CCACHE = "/tmp/sssd_kdcinfo_test_ccache"


def _seed_unrelated_realm_file(host: BaseLinuxRole, address: str) -> None:
    """Plant an info file of an unrelated realm, which must never be removed."""
    host.fs.backup(host.kdcinfo.path("kdc", "OTHER.REALM"))
    host.fs.write(host.kdcinfo.path("kdc", "OTHER.REALM"), f"{address}\n")


def _wait_for_file_removal(host: BaseLinuxRole, filename: str, timeout: float = 5.0) -> bool:
    """Block until the file disappears from the pubconf directory."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if filename not in host.kdcinfo.files():
            return True
        time.sleep(0.25)

    return filename not in host.kdcinfo.files()


def _assert_upper_kdcinfo_and_cleanup(host: BaseLinuxRole, realm: str) -> None:
    """The upper-case kdcinfo file exists and stale same-realm case variants are gone."""
    files = host.kdcinfo.files()

    assert f"kdcinfo.{realm.upper()}" in files, f"Missing kdcinfo.{realm.upper()}: {files}!"
    assert f"kdcinfo.{realm.lower()}" not in files, f"Stale kdcinfo.{realm.lower()} not removed: {files}!"
    assert f"kdcinfo.{realm_mixed_case(realm)}" not in files, f"Stale mixed-case file not removed: {files}!"
    assert "kdcinfo.OTHER.REALM" in files, "Unrelated realm file should not be removed!"


def _assert_user_kinit_flows(
    client: Client,
    realm: str,
    username: str,
    password: str,
    *,
    case_insensitive_kdc: bool,
    locale: str | None = None,
) -> None:
    """Exercise user kinit with both realm cases through the info files.

    The kerberos configuration is replaced so that the info files are the only
    way to reach the KDC. An upper-case request finds the exact-case file,
    lower-case and mixed-case requests fall back to the upper-case file, an
    exact-case file takes precedence over the fallback, and an upper-case
    request never falls back to a lower-case file.
    """
    upper, lower, mixed = realm.upper(), realm.lower(), realm_mixed_case(realm)
    upper_kdcinfo = client.kdcinfo.path("kdc", upper)
    lower_kdcinfo = client.kdcinfo.path("kdc", lower)

    def kinit(principal: str, *, canonicalize: bool = False):
        env = f"KRB5CCNAME=FILE:{TEST_CCACHE} SSSD_KRB5_LOCATOR_DEBUG=1 KRB5_TRACE=/dev/stderr"
        if locale is not None:
            env += f" LC_ALL={locale} LANG={locale}"

        options = "-C " if canonicalize else ""
        return client.host.conn.run(
            f"printf '{password}\\n' | env {env} timeout 20 kinit {options}{principal}",
            raise_on_error=False,
        )

    def klist():
        return client.host.conn.run(f"env KRB5CCNAME=FILE:{TEST_CCACHE} klist", raise_on_error=False)

    def kdestroy():
        client.host.conn.run(f"env KRB5CCNAME=FILE:{TEST_CCACHE} kdestroy", raise_on_error=False)

    address = client.fs.read(client.kdcinfo.path("kdc", upper)).strip()
    assert address, f"{upper_kdcinfo} is empty!"

    client.kdcinfo.isolate_krb5_conf(upper)
    client.fs.backup(lower_kdcinfo)

    try:
        # 1. An upper-case request finds the exact-case file and obtains a TGT
        result = kinit(f"{username}@{upper}")
        assert result.rc == 0, f"kinit failed for {username}@{upper}: {result.stdout}\n{result.stderr}"

        listing = klist()
        assert (
            listing.rc == 0 and f"{username}@{upper}" in listing.stdout
        ), f"Expected TGT for {username}@{upper}: {listing.stdout}\n{listing.stderr}"
        kdestroy()

        # 2. Lower-case and mixed-case requests fall back to the upper-case file,
        #    the canonicalization makes the reply with the upper-cased realm acceptable
        for candidate in (lower, mixed):
            result = kinit(f"{username}@{candidate}", canonicalize=True)
            output = f"{result.stdout}\n{result.stderr}"
            assert (
                f"open failed [{client.kdcinfo.path('kdc', candidate)}]" in output
            ), f"Locator did not try the exact-case file first for {candidate}: {output}"
            assert (
                "Cannot find KDC for realm" not in output
            ), f"Locator did not fall back to {upper_kdcinfo} for {candidate}: {output}"
            assert (
                "Cannot contact any KDC" not in output
            ), f"Client contacted an unreachable KDC for {candidate}: {output}"

            if case_insensitive_kdc:
                assert result.rc == 0, f"kinit failed for {candidate}: {output}"

                listing = klist()
                assert listing.rc == 0, f"klist failed after the kinit for {candidate}: {listing.stderr}"
                kdestroy()

        # 3. An exact-case file takes precedence over the upper-case fallback,
        #    pointing it at the retired KDC must break the request
        client.fs.write(lower_kdcinfo, f"{RETIRED_KDC}\n")
        result = kinit(f"{username}@{lower}", canonicalize=True)
        output = f"{result.stdout}\n{result.stderr}"
        assert RETIRED_KDC in output, f"Locator did not prefer the exact-case {lower_kdcinfo}: {output}"
        assert result.rc != 0, f"kinit for {lower} unexpectedly succeeded using the retired KDC!"
        kdestroy()

        # 4. An upper-case request never falls back to a lower-case file
        client.fs.write(lower_kdcinfo, f"{address}\n")
        client.fs.rm(upper_kdcinfo)
        result = kinit(f"{username}@{upper}")
        output = f"{result.stdout}\n{result.stderr}"
        assert "Cannot find KDC for realm" in output, f"Expected KDC resolution failure, got: {output}"
    finally:
        client.fs.write(upper_kdcinfo, f"{address}\n")
        client.fs.rm(lower_kdcinfo)
        kdestroy()


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopologyGroup.AnyDC)
def test_kdcinfo__dc_providers_upper_case_and_kinit(client: Client, provider: GenericProvider):
    """
    :title: AD, Samba and IPA write upper-case kdcinfo files, remove stale case variants
            and support user kinit through the info files
    :setup:
        1. Create user "kdcuser1"
        2. Seed stale lower-case and mixed-case kdcinfo files and an unrelated realm file
    :steps:
        1. Start SSSD and log in as the user over SSH
        2. Check the pubconf directory for the upper-case kdcinfo file and stale-file removal
        3. Run user kinit with the upper, lower and mixed case realm, with an exact-case
           override and without the upper-case file
    :expectedresults:
        1. Login succeeds
        2. Only the upper-case kdcinfo file exists for the provider realm, unrelated
           files remain
        3. Every request discovers the KDC through the info files, the lower and mixed
           case requests obtain a TGT on AD and Samba, the exact-case override wins and
           the upper-case request never reads the lower-case file
    :customerscenario: False
    """
    provider.user("kdcuser1").add()
    realm = provider.realm

    address = client.kdcinfo.resolved_address(provider.host.hostname)
    client.kdcinfo.remove_all()
    client.kdcinfo.seed_stale(realm, address)
    _seed_unrelated_realm_file(client, address)
    client.sssd.start()

    result = client.tools.wait_for_condition(f"id {provider.fqn('kdcuser1')}")
    assert result.rc == 0, "User is not resolvable!"
    assert client.auth.ssh.password("kdcuser1", "Secret123"), "SSH login failed!"

    _assert_upper_kdcinfo_and_cleanup(client, realm)
    _assert_user_kinit_flows(
        client,
        realm,
        "kdcuser1",
        "Secret123",
        case_insensitive_kdc=isinstance(provider, (AD, Samba)),
    )


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_kdcinfo__ldap_gssapi_force_upper_case_toggle(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: LDAP SASL GSSAPI respects ldap_force_upper_case_realm and supports user kinit
    :setup:
        1. Create user "kdcuser1" in LDAP and its Kerberos principal
        2. Configure LDAP SASL GSSAPI with a lower-case krb5_realm and
           ldap_force_upper_case_realm = false, seed an upper-case kdcinfo file
    :steps:
        1. Start SSSD and resolve the user
        2. Stop SSSD, clear caches, set ldap_force_upper_case_realm = true,
           seed stale case-variant files and restart SSSD
        3. Resolve the user, verify the pubconf cleanup and run user kinit
        4. Bring SSSD offline while it keeps running
    :expectedresults:
        1. The lower-case kdcinfo file is written and the upper-case file is kept
        2. SSSD restarts with the upper-case realm forced
        3. The upper-case kdcinfo file replaces the lower-case and mixed-case ones,
           the kpasswdinfo file is kept, and every kinit discovers the KDC through
           the info files
        4. The offline callback removes the upper-case kdcinfo file
    :customerscenario: False
    """
    provider.user("kdcuser1").add()
    kdc.principal("kdcuser1").add()

    upper_realm = kdc.realm.upper()
    lower_realm = kdc.realm.lower()

    # Phase 1: with the option off, the configured realm case is kept
    client.sssd.common.sasl_gssapi(kdc)
    client.sssd.domain["krb5_realm"] = lower_realm
    client.sssd.domain["ldap_force_upper_case_realm"] = "false"

    address = client.kdcinfo.resolved_address(kdc.host.hostname)
    client.kdcinfo.remove_all()
    client.fs.backup(client.kdcinfo.path("kdc", upper_realm))
    client.fs.write(client.kdcinfo.path("kdc", upper_realm), f"{address}\n")
    client.sssd.start()
    result = client.tools.wait_for_condition("id kdcuser1")
    assert result.rc == 0, "User is not resolvable!"

    files = client.kdcinfo.files()
    assert f"kdcinfo.{lower_realm}" in files, f"Expected lower-case kdcinfo in {files}!"
    assert f"kdcinfo.{upper_realm}" in files, f"Upper-case file should not be removed: {files}!"

    # Phase 2: with the option on, the realm is upper-cased and case variants removed
    client.sssd.stop()
    client.sssd.clear(db=True, memcache=True, logs=True)
    client.fs.rm(client.kdcinfo.path("kdc", upper_realm))
    client.kdcinfo.seed_stale(kdc.realm, address)
    client.fs.backup(client.kdcinfo.path("kpasswd", lower_realm))
    client.fs.write(client.kdcinfo.path("kpasswd", lower_realm), f"{address}\n")
    _seed_unrelated_realm_file(client, address)

    client.sssd.domain["ldap_force_upper_case_realm"] = "true"
    client.sssd.start()
    result = client.tools.wait_for_condition("id kdcuser1")
    assert result.rc == 0, "User is not resolvable!"

    _assert_upper_kdcinfo_and_cleanup(client, kdc.realm)
    files = client.kdcinfo.files()
    assert f"kpasswdinfo.{lower_realm}" in files, "The kpasswdinfo file should not be removed!"

    _assert_user_kinit_flows(
        client,
        kdc.realm,
        "kdcuser1",
        "Secret123",
        case_insensitive_kdc=False,
    )

    # Phase 3: the offline callback removes the upper-case kdcinfo file,
    # SSSD itself keeps running
    client.sssd.bring_offline()
    removed = _wait_for_file_removal(client, f"kdcinfo.{upper_realm}")
    assert removed, f"Offline callback did not remove kdcinfo.{upper_realm}: {client.kdcinfo.files()}!"
    assert client.host.svc.is_active("sssd"), "SSSD exited after going offline!"


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_kdcinfo__plain_krb5_auth_preserves_realm_case(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: The krb5 auth and chpass providers keep the configured realm case in the
            info files
    :setup:
        1. Create user "kdcuser1" in LDAP and its Kerberos principal
        2. Configure SSSD with id_provider = ldap (no SASL GSSAPI), auth_provider = krb5,
           chpass_provider = krb5, a lower-case krb5_realm and
           ldap_force_upper_case_realm = true
        3. Plant an existing upper-case kdcinfo file
    :steps:
        1. Start SSSD, resolve the user and trigger an authentication attempt
        2. Check the info files in the pubconf directory
    :expectedresults:
        1. The authentication attempt makes the krb5 auth provider resolve its KDC
        2. The kdcinfo and kpasswdinfo files keep the configured realm case and the
           upper-case file is not removed
    :customerscenario: False
    """
    provider.user("kdcuser1").add()
    kdc.principal("kdcuser1").add()

    upper_realm = kdc.realm.upper()
    lower_realm = kdc.realm.lower()

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_realm"] = lower_realm
    client.sssd.domain["krb5_server"] = kdc.host.hostname
    client.sssd.domain["krb5_kpasswd"] = kdc.host.hostname
    client.sssd.domain["chpass_provider"] = "krb5"
    client.sssd.domain["ldap_force_upper_case_realm"] = "true"

    client.kdcinfo.remove_all()
    client.fs.backup(client.kdcinfo.path("kdc", upper_realm))
    client.fs.write(client.kdcinfo.path("kdc", upper_realm), f"{RETIRED_KDC}\n")
    client.sssd.start()

    result = client.tools.wait_for_condition("id kdcuser1")
    assert result.rc == 0, "User is not resolvable!"

    # The authentication itself fails on the case-sensitive KDB, but the attempt
    # already makes the krb5 auth provider resolve its KDC.
    client.auth.ssh.password("kdcuser1", "Secret123")

    files = client.kdcinfo.files()
    assert f"kdcinfo.{lower_realm}" in files, f"Plain krb5 auth should keep the configured case: {files}!"
    assert f"kpasswdinfo.{lower_realm}" in files, f"Plain krb5 chpass should keep the configured case: {files}!"
    assert f"kdcinfo.{upper_realm}" in files, "Plain krb5 auth should not remove the upper-case file!"


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_kdcinfo__kpasswdinfo_keeps_the_configured_realm_case(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: The kpasswdinfo file keeps the configured realm case while the kdcinfo file
            is upper-cased
    :setup:
        1. Create user "kdcuser1" in LDAP and its Kerberos principal
        2. Configure SSSD with a GSSAPI bind, a mixed-case krb5_realm,
           ldap_force_upper_case_realm = true and a krb5 chpass provider
        3. Start SSSD and resolve the user
    :steps:
        1. Trigger an authentication attempt over SSH
        2. List the info files in the pubconf directory
    :expectedresults:
        1. An authentication attempt is made
        2. The kdcinfo file is upper-cased, the kpasswdinfo file keeps the
           configured realm case
    :customerscenario: False
    """
    provider.user("kdcuser1").add()
    kdc.principal("kdcuser1").add()

    mixed_realm = realm_mixed_case(kdc.realm)

    client.sssd.common.sasl_gssapi(kdc)
    client.sssd.domain["krb5_realm"] = mixed_realm
    client.sssd.domain["ldap_force_upper_case_realm"] = "true"
    client.sssd.domain["chpass_provider"] = "krb5"
    client.sssd.domain["krb5_kpasswd"] = kdc.host.hostname

    client.kdcinfo.remove_all()
    client.sssd.start()
    result = client.tools.wait_for_condition("id kdcuser1")
    assert result.rc == 0, "User is not resolvable!"

    # The authentication fails on the case-sensitive KDB, but the attempt already
    # makes the krb5 auth provider resolve the KPASSWD service.
    client.auth.ssh.password("kdcuser1", "Secret123")

    files = client.kdcinfo.files()
    assert f"kdcinfo.{kdc.realm.upper()}" in files, f"Missing upper-case kdcinfo: {files}!"
    assert f"kpasswdinfo.{mixed_realm}" in files, f"Missing kpasswdinfo with the configured case: {files}!"
    assert f"kpasswdinfo.{kdc.realm.upper()}" not in files, f"kpasswdinfo must not be upper-cased: {files}!"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopologyGroup.IPATrust)
def test_kdcinfo__ipa_trust_subdomain_upper_case_and_kinit(client: Client, ipa: IPA, trusted: GenericADProvider):
    """
    :title: IPA trust writes upper-case subdomain kdcinfo and supports lower-case
            trusted kinit
    :setup:
        1. Create user "trustuser1" in the trusted AD or Samba domain
        2. Seed stale trusted-realm kdcinfo files on both the IPA server and
           the client, then restart SSSD on the IPA server
    :steps:
        1. Start SSSD on the client and log in as the trusted user over SSH
        2. Check the pubconf directories for upper-case kdcinfo and stale-file removal
        3. Run trusted-user kinit with the upper, lower and mixed case trusted realm,
           with an exact-case override and without the upper-case file
    :expectedresults:
        1. Trusted user SSH login succeeds
        2. kdcinfo.<TRUSTED-REALM> is upper-case and stale lower-case and mixed-case
           files are removed
        3. Every request discovers the KDC through the info files, the lower and mixed
           case requests obtain a TGT, the exact-case override wins and the upper-case
           request never reads the lower-case file
    :customerscenario: False
    """
    trusted.user("trustuser1").add()
    fqn = trusted.fqn("trustuser1")
    trusted_realm = trusted.realm

    # SSSD writes the kdcinfo file of a trusted domain only when it knows its
    # server, there is no site discovery in the test environment
    client.sssd.subdom(client.sssd.default_domain or "", trusted.domain)["ad_server"] = trusted.host.hostname

    ipa.sssd.clear(db=True, memcache=True, logs=True)
    ipa.kdcinfo.remove_all()
    ipa_address = ipa.kdcinfo.resolved_address(trusted.host.hostname)
    ipa.kdcinfo.seed_stale(trusted_realm, ipa_address)
    _seed_unrelated_realm_file(ipa, ipa_address)
    ipa.sssd.restart()

    address = client.kdcinfo.resolved_address(trusted.host.hostname)
    client.kdcinfo.remove_all()
    client.kdcinfo.seed_stale(trusted_realm, address)
    _seed_unrelated_realm_file(client, address)
    client.sssd.restart()

    result = client.tools.wait_for_condition(f"id {fqn}")
    assert result.rc == 0, "Trusted user is not resolvable!"
    assert client.auth.ssh.password(fqn, "Secret123"), "Trusted SSH login failed!"

    _assert_upper_kdcinfo_and_cleanup(client, trusted_realm)

    # The IPA server runs in server mode and does not write subdomain kdcinfo
    # files. If the file was written anyway, the full cleanup contract applies,
    # otherwise the seeded stale variants must be left untouched.
    ipa_files = ipa.kdcinfo.files()
    if f"kdcinfo.{trusted_realm.upper()}" in ipa_files:
        _assert_upper_kdcinfo_and_cleanup(ipa, trusted_realm)
    else:
        assert (
            f"kdcinfo.{trusted_realm.lower()}" in ipa_files
        ), f"Stale lower-case kdcinfo was removed without writing the upper-case one: {ipa_files}"
        assert (
            f"kdcinfo.{realm_mixed_case(trusted_realm)}" in ipa_files
        ), f"Stale mixed-case kdcinfo was removed without writing the upper-case one: {ipa_files}"

    _assert_user_kinit_flows(
        client,
        trusted_realm,
        "trustuser1",
        "Secret123",
        case_insensitive_kdc=isinstance(trusted, (AD, Samba)),
    )


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopologyGroup.AnyDC)
def test_kdcinfo__turkish_locale_user_login_and_kinit(client: Client, provider: GenericProvider):
    """
    :title: A user can kinit with a lower-case realm on a Turkish-locale client
    :setup:
        1. Skip if the tr_TR.UTF-8 locale is not available on the client or the
           provider realm does not contain "i"
        2. Create user "truser1"
        3. Simulate an upgraded deployment: configure SSSD with a lower-case
           krb5_realm (the case-insensitive KDCs accept it) and plant a stale
           lower-case kdcinfo file of a retired KDC
        4. Replace /etc/krb5.conf with a config that leaves the info files as
           the only way to reach the KDC
    :steps:
        1. Start SSSD and log in as the user over SSH
        2. Check that the stale lower-case kdcinfo file was replaced by the
           upper-case one
        3. Run user kinit with the upper, lower and mixed case realm under the
           Turkish locale
    :expectedresults:
        1. Login succeeds
        2. Only the upper-case file exists
        3. Every request discovers the KDC through the info files under the
           Turkish locale, the lower and mixed case requests obtain a TGT on
           AD and Samba
    :customerscenario: False
    """
    locale = client.host.conn.run("locale -a | grep -iE '^tr_TR\\.utf-?8$'", raise_on_error=False)
    if locale.rc != 0 or not locale.stdout.strip():
        pytest.skip("tr_TR.UTF-8 locale is not available on the client")
    tr_locale = locale.stdout.splitlines()[0].strip()

    realm = provider.realm
    if "i" not in realm.lower():
        pytest.skip(f"Realm {realm!r} does not contain 'i', the Turkish locale is not exercised")

    upper, lower = realm.upper(), realm.lower()
    username, password = "truser1", "Secret123"
    provider.user(username).add()

    if isinstance(provider, GenericADProvider):
        client.sssd.domain["krb5_realm"] = lower

    address = client.kdcinfo.resolved_address(provider.host.hostname)
    stale_kdcinfo = client.kdcinfo.path("kdc", lower)
    client.kdcinfo.remove_all()
    client.fs.backup(stale_kdcinfo)
    client.fs.write(stale_kdcinfo, f"{RETIRED_KDC}\n")
    _seed_unrelated_realm_file(client, address)
    client.kdcinfo.isolate_krb5_conf(upper)

    client.sssd.start()
    assert client.auth.ssh.password(username, password), "SSH login failed!"

    _assert_upper_kdcinfo_and_cleanup(client, realm)
    _assert_user_kinit_flows(
        client,
        realm,
        username,
        password,
        case_insensitive_kdc=isinstance(provider, GenericADProvider),
        locale=tr_locale,
    )


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.Client)
def test_kdcinfo__locator_uppercases_ascii_realms_in_turkish_locale(client: Client):
    """
    :title: The locator plugin upper-cases ASCII realms correctly in a Turkish locale
    :setup:
        1. Skip if the tr_TR.UTF-8 locale is not available on the client
        2. Replace /etc/krb5.conf with a config that can only reach the KDC through
           the locator plugin
        3. Plant an info file for IPA.EXAMPLE.TEST with a marker address
    :steps:
        1. kinit user@ipa.example.test with LC_ALL=tr_TR.UTF-8
    :expectedresults:
        1. The plugin upper-cases the realm to IPA.EXAMPLE.TEST (not to a dotted
           capital I) and uses the marker address
    :customerscenario: False
    """
    locale = client.host.conn.run("locale -a | grep -iE '^tr_TR\\.utf-?8$'", raise_on_error=False)
    if locale.rc != 0 or not locale.stdout.strip():
        pytest.skip("tr_TR.UTF-8 locale is not available on the client")
    tr_locale = locale.stdout.splitlines()[0].strip()

    client.kdcinfo.isolate_krb5_conf("IPA.EXAMPLE.TEST")
    client.fs.backup(client.kdcinfo.path("kdc", "IPA.EXAMPLE.TEST"))
    client.fs.write(client.kdcinfo.path("kdc", "IPA.EXAMPLE.TEST"), f"{RETIRED_KDC}:99\n")

    result = client.host.conn.run(
        f"printf 'Secret123\\n' | env LC_ALL={tr_locale} SSSD_KRB5_LOCATOR_DEBUG=1 KRB5_TRACE=/dev/stderr "
        "kinit user@ipa.example.test",
        raise_on_error=False,
    )
    diag = f"{result.stdout}\n{result.stderr}"
    assert RETIRED_KDC in diag, f"Turkish locale broke ASCII realm upper-casing: {diag}"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.ADForest)
def test_kdcinfo__ad_child_subdomain_upper_case_and_turkish_kinit(
    client: Client, ad: AD, ad_child: AD, join_ad_root: AD
):
    """
    :title: AD child subdomain writes upper-case kdcinfo, cleans leftovers and resolves
            a lower-case realm, under the Turkish locale when it is available
    :setup:
        1. Skip the Turkish locale if the tr_TR.UTF-8 locale is not available on the
           client or the child realm does not contain "i"
        2. Enroll the client in the root AD domain, import it into SSSD and create
           a user in the child AD domain
        3. Seed stale lower-case, mixed-case and unrelated-realm kdcinfo files for
           the child realm
    :steps:
        1. Start SSSD and log in as the child-domain user over SSH
        2. Inspect the pubconf directory for child, root and unrelated-realm files
        3. Run a lower-case child-user kinit, under the Turkish locale when it is
           available
    :expectedresults:
        1. Child-domain SSH login succeeds
        2. kdcinfo.<CHILD-REALM> is upper-case, stale case variants are removed and
           both the root and unrelated-realm files remain intact
        3. The lower-case request discovers the KDC through the info files and
           obtains a TGT, the Turkish locale does not break the ASCII realm
           upper-casing
    :customerscenario: False
    """
    locale = client.host.conn.run("locale -a | grep -iE '^tr_TR\\.utf-?8$'", raise_on_error=False)
    tr_locale = locale.stdout.splitlines()[0].strip() if locale.rc == 0 and locale.stdout.strip() else None

    child_realm = ad_child.realm
    kinit_locale = tr_locale if (tr_locale is not None and "i" in child_realm.lower()) else None

    username, password = "childuser1", "Secret123"
    ad_child.user(username).add()
    child_fqn = ad_child.fqn(username)

    # ADForest does not auto-import an SSSD domain, import the joined root
    # domain so the subdomain section below has a parent domain
    client.sssd.import_domain(ad.domain, ad)

    # SSSD writes the kdcinfo file of a subdomain only when it knows its server,
    # there is no site discovery in the test environment
    client.sssd.subdom(ad.domain, ad_child.domain)["ad_server"] = ad_child.host.hostname

    address = client.kdcinfo.resolved_address(ad_child.host.hostname)
    client.kdcinfo.remove_all()
    client.kdcinfo.seed_stale(child_realm, address)
    _seed_unrelated_realm_file(client, address)
    client.sssd.start()

    result = client.tools.wait_for_condition(f"id {child_fqn}")
    assert result.rc == 0, "Child-domain user is not resolvable!"
    assert client.auth.ssh.password(child_fqn, password), f"SSH login failed for {child_fqn}!"

    _assert_upper_kdcinfo_and_cleanup(client, child_realm)
    files = client.kdcinfo.files()
    assert f"kdcinfo.{ad.realm.upper()}" in files, f"Root domain kdcinfo missing after child cleanup: {files}!"

    if kinit_locale is None and tr_locale is not None:
        pytest.skip(f"Child realm {child_realm!r} does not contain 'i', the Turkish locale is not exercised")

    client.kdcinfo.isolate_krb5_conf(child_realm.upper())
    try:
        env = f"KRB5CCNAME=FILE:{TEST_CCACHE}"
        if kinit_locale is not None:
            env += f" LC_ALL={kinit_locale} LANG={kinit_locale}"

        result = client.host.conn.run(
            f"printf '{password}\\n' | env {env} timeout 20 kinit -C {username}@{child_realm.lower()}",
            raise_on_error=False,
        )
        assert result.rc == 0, f"kinit failed for {username}@{child_realm.lower()}: {result.stdout}\n{result.stderr}"

        listing = client.host.conn.run(f"env KRB5CCNAME=FILE:{TEST_CCACHE} klist", raise_on_error=False)
        assert (
            listing.rc == 0 and username.lower() in listing.stdout.lower()
        ), f"Expected TGT for {username}: {listing.stdout}\n{listing.stderr}"
    finally:
        client.host.conn.run(f"env KRB5CCNAME=FILE:{TEST_CCACHE} kdestroy", raise_on_error=False)
