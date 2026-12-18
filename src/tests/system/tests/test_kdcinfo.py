"""
SSSD kdcinfo / kpasswdinfo and Kerberos locator plugin realm-case tests.

Covers upper-case realm info file generation, stale case-variant cleanup, and
sssd_krb5_locator_plugin fallback across AD, Samba, IPA, LDAP+KRB5, and IPA trusts.

:requirement: SSSD - Kerberos
"""

from __future__ import annotations

import pytest
from sssd_test_framework.roles.ad import AD
from sssd_test_framework.roles.base import BaseLinuxRole
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericADProvider, GenericProvider
from sssd_test_framework.roles.ipa import IPA
from sssd_test_framework.roles.kdc import KDC
from sssd_test_framework.roles.samba import Samba
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup

PUBCONF = "/var/lib/sss/pubconf"


def _list_pubconf(host: BaseLinuxRole) -> set[str]:
    """List the files SSSD keeps in its pubconf directory."""
    result = host.host.conn.run(f"ls -1 {PUBCONF}", raise_on_error=False)
    if result.rc != 0 or not result.stdout.strip():
        return set()
    return set(result.stdout.splitlines())


def _mixed_case(realm: str) -> str:
    """Return the realm with a leading upper-case letter and the rest lower-case."""
    assert len(realm) >= 2, f"Expected multi-character realm, got {realm!r}"
    return realm[0].upper() + realm[1:].lower()


def _resolved_address(role: BaseLinuxRole, hostname: str) -> str:
    """Return the IPv4 address the host resolves the given name to."""
    result = role.host.conn.run(f"getent ahostsv4 {hostname} | head -1 | cut -d' ' -f1")
    address = result.stdout.strip()
    assert address, f"Failed to resolve {hostname} to an IPv4 address!"
    return address


def _seed_stale_kdcinfo_files(host: BaseLinuxRole, realm: str, address: str) -> None:
    """Plant stale lower-case and mixed-case kdcinfo files and an unrelated realm file.

    The files carry a working KDC address so that a consumer picking them up
    through the locator plugin is not broken by a dead address.
    """
    for name in (
        f"kdcinfo.{realm.lower()}",
        f"kdcinfo.{_mixed_case(realm)}",
        "kdcinfo.OTHER.REALM",
    ):
        host.fs.backup(f"{PUBCONF}/{name}")
        host.fs.write(f"{PUBCONF}/{name}", f"{address}\n")


def _assert_upper_kdcinfo_and_cleanup(host: BaseLinuxRole, realm: str) -> None:
    """The upper-case kdcinfo file exists and stale same-realm case variants are gone."""
    files = _list_pubconf(host)

    assert f"kdcinfo.{realm.upper()}" in files, f"Missing kdcinfo.{realm.upper()}: {files}!"
    assert f"kdcinfo.{realm.lower()}" not in files, f"Stale kdcinfo.{realm.lower()} not removed: {files}!"
    assert f"kdcinfo.{_mixed_case(realm)}" not in files, f"Stale mixed-case file not removed: {files}!"
    assert "kdcinfo.OTHER.REALM" in files, "Unrelated realm file should not be removed!"


def _isolate_krb5_conf(client: Client, realm: str) -> None:
    """Leave libkrb5 no other way to the KDC than the locator plugin."""
    client.fs.backup("/etc/krb5.conf")
    client.fs.write(
        "/etc/krb5.conf",
        "[libdefaults]\n" f" default_realm = {realm}\n" " dns_lookup_kdc = false\n" " dns_lookup_realm = false\n",
    )


def _assert_locator_fallback_and_precedence(
    client: Client,
    realm: str,
    username: str,
    password: str,
    *,
    case_insensitive_kdc: bool,
) -> None:
    """Exercise exact-case lookup, upper-case fallback, precedence and the one-way behaviour."""
    upper, lower, mixed = realm.upper(), realm.lower(), _mixed_case(realm)
    upper_kdcinfo = f"{PUBCONF}/kdcinfo.{upper}"
    lower_kdcinfo = f"{PUBCONF}/kdcinfo.{lower}"

    address = client.fs.read(upper_kdcinfo).strip()
    assert address, f"{upper_kdcinfo} is empty!"

    _isolate_krb5_conf(client, upper)

    # 1. An upper-case request finds the exact-case file on every KDC implementation
    result = client.host.conn.run(
        f"printf '{password}\\n' | env SSSD_KRB5_LOCATOR_DEBUG=1 kinit {username}@{upper}",
        raise_on_error=False,
    )
    assert result.rc == 0, f"Upper-case kinit failed via locator: {result.stderr}"

    # 2. Lower-case and mixed-case requests fall back to the upper-case file
    for candidate in (lower, mixed):
        result = client.host.conn.run(
            f"printf '{password}\\n' | env SSSD_KRB5_LOCATOR_DEBUG=1 KRB5_TRACE=/dev/stderr "
            f"kinit {username}@{candidate}",
            raise_on_error=False,
        )
        diag = f"{result.stdout}\n{result.stderr}"
        assert (
            f"open failed [{PUBCONF}/kdcinfo.{candidate}]" in diag
        ), f"Locator did not try the exact-case file first for {candidate}: {diag}"
        assert (
            "Cannot find KDC for realm" not in diag
        ), f"Locator did not fall back to {upper_kdcinfo} for {candidate}: {diag}"
        if case_insensitive_kdc:
            assert result.rc == 0, f"End-to-end kinit to case-insensitive KDC failed for {candidate}: {diag}"

    # 3. An exact-case file takes precedence over the upper-case fallback
    client.fs.backup(lower_kdcinfo)
    client.fs.write(lower_kdcinfo, "127.0.0.1:99\n")
    result = client.host.conn.run(
        f"printf '{password}\\n' | env SSSD_KRB5_LOCATOR_DEBUG=1 KRB5_TRACE=/dev/stderr " f"kinit {username}@{lower}",
        raise_on_error=False,
    )
    diag = f"{result.stdout}\n{result.stderr}"
    assert "127.0.0.1" in diag, f"Locator did not prefer the exact-case {lower_kdcinfo}: {diag}"
    assert f"open failed [{lower_kdcinfo}]" not in diag, f"Exact-case open unexpectedly failed: {diag}"

    # 4. An upper-case request never falls back to a lower-case file
    client.fs.write(lower_kdcinfo, f"{address}\n")
    client.fs.rm(upper_kdcinfo)
    result = client.host.conn.run(
        f"printf '{password}\\n' | env SSSD_KRB5_LOCATOR_DEBUG=1 KRB5_TRACE=/dev/stderr " f"kinit {username}@{upper}",
        raise_on_error=False,
    )
    diag = f"{result.stdout}\n{result.stderr}"
    assert "Cannot find KDC for realm" in diag, f"Expected KDC resolution failure, got: {diag}"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopologyGroup.AnyDC)
def test_kdcinfo__dc_providers_upper_case_and_locator_fallback(client: Client, provider: GenericProvider):
    """
    :title: AD, Samba and IPA write upper-case kdcinfo files, remove stale case variants
     and support locator fallback
    :setup:
        1. Create user "kdcuser1"
        2. Seed stale lower-case and mixed-case kdcinfo files and an unrelated realm file
    :steps:
        1. Start SSSD and authenticate the user over SSH
        2. Check the pubconf directory for the upper-case kdcinfo file and stale-file removal
        3. Verify locator plugin exact-case match, upper-case fallback, precedence and
           one-way behaviour
    :expectedresults:
        1. Authentication succeeds
        2. Only the upper-case kdcinfo file exists for the provider realm, unrelated
           files remain
        3. The locator resolves the KDC through the info files; kinit succeeds
           end-to-end on AD and Samba
    :customerscenario: True
    """
    provider.user("kdcuser1").add(password="Secret123")
    realm = provider.realm

    _seed_stale_kdcinfo_files(client, realm, _resolved_address(client, provider.host.hostname))
    client.sssd.start()

    result = client.tools.wait_for_condition(f"id {provider.fqn('kdcuser1')}")
    assert result.rc == 0, "User is not resolvable!"
    assert client.auth.ssh.password("kdcuser1", "Secret123"), "SSH login failed!"

    _assert_upper_kdcinfo_and_cleanup(client, realm)
    _assert_locator_fallback_and_precedence(
        client,
        realm,
        "kdcuser1",
        "Secret123",
        case_insensitive_kdc=isinstance(provider, (AD, Samba)),
    )


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_kdcinfo__ldap_gssapi_force_upper_case_toggle_and_locator_fallback(
    client: Client, provider: GenericProvider, kdc: KDC
):
    """
    :title: LDAP SASL GSSAPI respects ldap_force_upper_case_realm and supports locator fallback
    :setup:
        1. Create user "kdcuser1" in LDAP and its Kerberos principal
        2. Configure LDAP SASL GSSAPI with a lower-case krb5_realm and
           ldap_force_upper_case_realm = false, seed an upper-case kdcinfo file
    :steps:
        1. Start SSSD and resolve the user
        2. Stop SSSD, clear caches, set ldap_force_upper_case_realm = true,
           seed stale case-variant files and restart SSSD
        3. Resolve the user, verify the pubconf cleanup and the locator behaviour
    :expectedresults:
        1. The lower-case kdcinfo file is written and the upper-case file is kept
        2. SSSD restarts with the upper-case realm forced
        3. The upper-case kdcinfo file replaces the lower-case and mixed-case ones
           and the locator falls back to it
    :customerscenario: True
    """
    provider.user("kdcuser1").add(uid=50001, gid=50001, password="Secret123")
    kdc.principal("kdcuser1").add(password="Secret123")

    upper_realm = kdc.realm.upper()
    lower_realm = kdc.realm.lower()

    # Phase 1: with the option off, the configured realm case is kept
    client.sssd.common.sasl_gssapi(kdc)
    client.sssd.domain["krb5_realm"] = lower_realm
    client.sssd.domain["ldap_force_upper_case_realm"] = "false"

    client.fs.backup(f"{PUBCONF}/kdcinfo.{upper_realm}")
    client.fs.write(f"{PUBCONF}/kdcinfo.{upper_realm}", f"{_resolved_address(client, kdc.host.hostname)}\n")
    client.sssd.start()
    result = client.tools.wait_for_condition("id kdcuser1")
    assert result.rc == 0, "User is not resolvable!"

    files = _list_pubconf(client)
    assert f"kdcinfo.{lower_realm}" in files, f"Expected lower-case kdcinfo in {files}!"
    assert f"kdcinfo.{upper_realm}" in files, f"Upper-case file should not be removed: {files}!"

    # Phase 2: with the option on, the realm is upper-cased and case variants removed
    client.sssd.stop()
    client.sssd.clear(db=True, memcache=True, logs=True)
    client.fs.rm(f"{PUBCONF}/kdcinfo.{upper_realm}")
    _seed_stale_kdcinfo_files(client, kdc.realm, _resolved_address(client, kdc.host.hostname))

    client.sssd.domain["ldap_force_upper_case_realm"] = "true"
    client.sssd.start()
    result = client.tools.wait_for_condition("id kdcuser1")
    assert result.rc == 0, "User is not resolvable!"

    _assert_upper_kdcinfo_and_cleanup(client, kdc.realm)
    _assert_locator_fallback_and_precedence(
        client,
        kdc.realm,
        "kdcuser1",
        "Secret123",
        case_insensitive_kdc=False,
    )


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopologyGroup.IPATrust)
def test_kdcinfo__ipa_trust_subdomain_upper_case_and_locator_fallback(
    client: Client, ipa: IPA, trusted: GenericADProvider
):
    """
    :title: IPA trust writes upper-case subdomain kdcinfo and the locator resolves
     lower-case trusted realm requests
    :setup:
        1. Create user "trustuser1" in the trusted AD or Samba domain
        2. Restart SSSD on the IPA server and seed stale trusted-realm kdcinfo files
           on both the IPA server and the client
    :steps:
        1. Start SSSD on the client and authenticate the trusted user over SSH
        2. Check the pubconf directories for upper-case kdcinfo and stale-file removal
        3. Verify kinit with lower-case, mixed-case and upper-case trusted realm
           through the locator plugin
    :expectedresults:
        1. Trusted user SSH authentication succeeds
        2. kdcinfo.<TRUSTED-REALM> is upper-case and stale lower-case and mixed-case
           files are removed
        3. The locator falls back to the upper-case file and kinit succeeds end-to-end
    :customerscenario: True
    """
    trusted.user("trustuser1").add(password="Secret123")
    fqn = trusted.fqn("trustuser1")
    trusted_realm = trusted.realm

    ipa.sssd.stop()
    ipa.sssd.clear(db=True, memcache=True, logs=True)
    _seed_stale_kdcinfo_files(ipa, trusted_realm, _resolved_address(ipa, trusted.host.hostname))
    ipa.sssd.start()

    _seed_stale_kdcinfo_files(client, trusted_realm, _resolved_address(client, trusted.host.hostname))
    client.sssd.start()

    result = client.tools.wait_for_condition(f"id {fqn}")
    assert result.rc == 0, "Trusted user is not resolvable!"
    assert client.auth.ssh.password(fqn, "Secret123"), "Trusted SSH login failed!"

    _assert_upper_kdcinfo_and_cleanup(client, trusted_realm)
    if f"kdcinfo.{trusted_realm.upper()}" in _list_pubconf(ipa):
        _assert_upper_kdcinfo_and_cleanup(ipa, trusted_realm)

    _assert_locator_fallback_and_precedence(
        client,
        trusted_realm,
        "trustuser1",
        "Secret123",
        case_insensitive_kdc=isinstance(trusted, (AD, Samba)),
    )


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.Client)
def test_kdcinfo__locator_uppercases_ascii_realms_in_any_locale(client: Client):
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
    :customerscenario: True
    """
    locale = client.host.conn.run("locale -a | grep -i '^tr_TR.utf'", raise_on_error=False)
    if locale.rc != 0:
        pytest.skip("tr_TR.UTF-8 locale is not available on the client")

    _isolate_krb5_conf(client, "IPA.EXAMPLE.TEST")
    client.fs.backup(f"{PUBCONF}/kdcinfo.IPA.EXAMPLE.TEST")
    client.fs.write(f"{PUBCONF}/kdcinfo.IPA.EXAMPLE.TEST", "127.0.0.1:99\n")

    result = client.host.conn.run(
        "printf 'Secret123\\n' | env LC_ALL=tr_TR.UTF-8 SSSD_KRB5_LOCATOR_DEBUG=1 KRB5_TRACE=/dev/stderr "
        "kinit user@ipa.example.test",
        raise_on_error=False,
    )
    diag = f"{result.stdout}\n{result.stderr}"
    assert "127.0.0.1" in diag, f"Turkish locale broke ASCII realm upper-casing: {diag}"
