"""
SSSD AD Provider Test Cases

:requirement: ad
"""

from __future__ import annotations

from typing import cast

import pytest
from sssd_test_framework.hosts.ad import ADHost
from sssd_test_framework.hosts.samba import SambaHost
from sssd_test_framework.roles.ad import AD
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericADProvider, GenericProvider
from sssd_test_framework.roles.samba import Samba
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup

SMARTCARD_PIN = "123456"


def skip_unless_windows_server_2025(ad: AD) -> None:
    """
    Skip the test unless the domain controller runs Windows Server 2025.

    :param ad: AD role object.
    :type ad: AD
    """
    result = ad.host.conn.run(
        "Write-Host (Get-CimInstance Win32_OperatingSystem).Caption",
        raise_on_error=False,
    )
    caption = result.stdout.strip()
    if "2025" not in caption:
        pytest.skip(f"Windows Server 2025 domain controller required, got: {caption or 'unknown version'}")


def enroll_ad_smartcard(client: Client, ad: AD, username: str) -> None:
    """
    Request a certificate from the AD CA for *username* and enroll it onto the
    client's virtual smart card.

    :meth:`AD.ca.request` maps the certificate to the user in AD and returns the
    certificate together with its private key, regardless of whether the
    enrollment agent or the basic path is used.

    :param client: Client role object.
    :type client: Client
    :param ad: AD role object whose CA issues the certificate.
    :type ad: AD
    :param username: AD user the certificate is issued for.
    :type username: str
    """
    cert_path, key_path, _ = ad.ca.request("User", f"CN={username}")

    client.fs.write("/etc/sssd/pki/sssd_auth_ca_db.pem", ad.ca.get_ca_cert())

    client.smartcard.add_cert_key_by_path(cert_path, key_path, source=ad, name=username, pin=SMARTCARD_PIN)


def _setup_range_retrieval(ad: AD, max_val_range: int, number_of_users: int) -> None:
    # The lDAPAdminLimits list contains mutiple items in key=value format.
    # We retrieve the current lDAPAdminLimits, remove MaxValRange from it.
    # Then we append new MaxValRange and write it back.
    ad.host.conn.run(rf"""
        $basedn = '{ad.naming_context}'
        $policyDN = "CN=Default Query Policy,CN=Query-Policies,CN=Directory"+
        " Service,CN=Windows NT,CN=Services,CN=Configuration,$basedn"
        $currentLimits = (Get-ADObject -Identity $policyDN `
        -Properties lDAPAdminLimits).lDAPAdminLimits
        Write-Output "Current limits: $currentLimits"
        $regexPattern = "MaxValRange=.*"
        $newLimits = @()
        $newLimits += $currentLimits -notmatch $regexPattern
        $newLimits += "MaxValRange={max_val_range}"
        Write-Output "New limits: $newLimits"
        Set-ADObject -Identity $policyDN -Replace @{{lDAPAdminLimits = $newLimits}}
    """)
    # Provisioning users one by one using the framework takes too long.
    ad.host.conn.run(rf"""
        Import-Module ActiveDirectory
        $basedn = '{ad.naming_context}'
        $gidNumber = 30000
        New-ADGroup -Name "big-group" -GroupScope 'Global' -GroupCategory `
        'Security' -OtherAttributes @{{"gidNumber"="$gidNumber"}} -Path "cn=users,$basedn"
        $count = 0
        while ($count -lt {number_of_users}) {{
            $uidNumber = 10001 + $count
            $userName = "user-$count"
            New-ADUser -Name $userName -AccountPassword (ConvertTo-SecureString `
            "Secret123" -AsPlainText -force) -OtherAttributes @{{"uid"=$userName`
            ;"uidNumber"=$uidNumber;"gidNumber"=20001;"gecos"=$userName;"loginShell"=`
            "/bin/bash"}} -Enabled $True -Path "cn=users,$basedn" -EmailAddress `
            "$userName@$basedn" -GivenName dummyfirstname -Surname dummylastname `
            -UserPrincipalName "$userName@$basedn"
            Add-ADGroupMember -Identity "cn=big-group,cn=users,$basedn" `
            -Members "cn=$userName,cn=users,$basedn"
             $count++
        }}
    """)


def _teardown_range_retrieval(ad: AD) -> None:
    ad.host.conn.run(rf"""
        $basedn = '{ad.naming_context}'
        $policyDN = "CN=Default Query Policy,CN=Query-Policies,CN=Directory"+
        " Service,CN=Windows NT,CN=Services,CN=Configuration,$basedn"
        $currentLimits = (Get-ADObject -Identity $policyDN `
        -Properties lDAPAdminLimits).lDAPAdminLimits
        $regexPattern = "MaxValRange=.*"
        $newLimits = @()
        $newLimits += $currentLimits -notmatch $regexPattern
        $newLimits += "MaxValRange=1500"
        Set-ADObject -Identity $policyDN -Replace @{{lDAPAdminLimits = $newLimits}}
    """)


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyAD)
@pytest.mark.ticket(bz=1421622)
@pytest.mark.parametrize(
    "group_name",
    ["domain users", "Domain Users", "DOMAIN USERS", "dOmAiN uSeRs"],
    ids=["lower", "title_case", "upper", "mixed"],
)
def test_ad__lookup_group_is_case_insensitive(client: Client, group_name: str):
    """
    :title: Mixed-case group names resolve to the same group
    :setup:
        1. Start SSSD
    :steps:
        1. Look up the group with getent and sssctl using one spelling
    :expectedresults:
        1. The group is found and sssctl shows the cached group
    :customerscenario: True
    :requirement: ad_parameters
    """
    client.sssd.start()

    assert client.tools.getent.group(group_name) is not None, f"Group '{group_name}' was not found!"
    assert client.sssctl.group_show(group_name).rc == 0, f"sssctl group-show failed for '{group_name}'!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyAD)
@pytest.mark.ticket(bz=[1527149, 1549675])
@pytest.mark.parametrize(
    "group_name",
    [r"BUILTIN\Users", "Users@BUILTIN"],
    ids=["backslash", "qualified"],
)
def test_ad__lookup_excludes_builtin_group(client: Client, group_name: str):
    """
    :title: Built-in groups are not returned
    :setup:
        1. Start SSSD
    :steps:
        1. Look up the built-in group
    :expectedresults:
        1. The group is not found
    :customerscenario: True
    :requirement: ad_parameters
    """
    client.sssd.start()

    assert client.tools.getent.group(group_name, service="sss") is None, f"'{group_name}' was found!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyAD)
@pytest.mark.ticket(bz=1592964)
def test_ad__lookup_local_domain_group_when_pac_is_enabled(client: Client, provider: GenericADProvider):
    """
    :title: Domain-local group stays visible when the PAC responder is enabled
    :setup:
        1. Create a user and group with the user as a member
        2. Enable PAC, configure, and start SSSD
    :steps:
        1. Look up user
    :expectedresults:
        1. User is found and is a member of group1
    :customerscenario: True
    :requirement: ad_parameters
    """
    user = provider.user("user1").add()
    # samba-tool accepts Domain, Global, or Universal. Domain is the domain-local scope.
    scope = "Domain" if isinstance(provider, Samba) else "DomainLocal"
    provider.group("group1").add(scope=scope).add_member(user)  # type: ignore[call-arg]

    client.sssd.enable_responder("pac")
    client.sssd.start()
    client.auth.ssh.password("user1", "Secret123")
    client.sssd.clear(db=True)

    result = client.tools.id("user1")
    assert result is not None, "user1 was not found!"
    assert result.memberof("group1"), "group1 is missing from user1's groups!"


@pytest.mark.topology(KnownTopologyGroup.AnyAD)
@pytest.mark.ticket(jira="RHEL-65848", gh=7690)
@pytest.mark.parametrize("method", ["su", "ssh"])
@pytest.mark.importance("high")
def test_ad__user_authentication_when_provider_is_set_to_ldap_with_gss_spnego(
    client: Client, provider: GenericADProvider, method: str
):
    """
    :title: Login to AD when id_provider is set to ldap
    :setup:
        1. Add AD user
        2. Update sssd.conf with 'id_provider = ldap', 'ldap_schema = ad',
        'ldap_id_use_start_tls = false', 'auth_provider = ad' and
        'ldap_sasl_mech = gssspengo' and Start SSSD
    :steps:
        1. Check authentication of the user
        2. Check log message in krb5_child.log, UPN [user1@null] should not be logged
    :expectedresults:
        1. Authentication is successful
        2. Get required UPN [user1@<domain_name>] from krb5_child.log
    :customerscenario: False
    """
    provider.user("user1").add()

    client.sssd.config.remove_option("domain/test", "id_provider")

    configurations = {
        "id_provider": "ldap",
        "ldap_schema": "ad",
        "ldap_id_use_start_tls": "False",
        "auth_provider": "ad",
        "ldap_referrals": "False",
        "ldap_sasl_mech": "GSS-SPNEGO",
        "ldap_id_mapping": "True",
    }

    for key, value in configurations.items():
        client.sssd.domain[key] = value

    # id_provider = ldap will not add them automatically if they are not
    # defined on the server side.
    client.sssd.nss["default_shell"] = "/bin/bash"
    client.sssd.nss["override_homedir"] = "/home/%u"

    # `provider.host.domain` is ignored because it is dynamically added
    p_domain = f"{provider.host.domain}"  # type: ignore[attr-defined]

    client.sssd.domain["krb5_realm"] = f"{p_domain.upper()}"
    client.sssd.domain["dns_discovery_domain"] = f"{p_domain}"

    client.sssd.start()

    assert client.auth.parametrize(method).password("user1", "Secret123"), "User user1 failed login!"

    log_str = client.fs.read("/var/log/sssd/krb5_child.log")
    assert f"UPN [user1@{p_domain}]" in log_str, f"'UPN [user1@{p_domain}]' not in logs!"  # type: ignore


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(gh=7174)
@pytest.mark.parametrize("method", ["su", "ssh"])
@pytest.mark.parametrize("sssd_service_user", ("root", "sssd"))
@pytest.mark.importance("critical")
@pytest.mark.require(
    lambda client, sssd_service_user: (sssd_service_user == "root") or client.features["non-privileged"],
    "SSSD was built without support for running under non-root",
)
def test_ad__user_authentication_using_the_users_email_address(
    client: Client, ad: AD, method: str, sssd_service_user: str
):
    """
    :title: Login using the user's email address
    :description:
        Testing the feature to login using an email address instead of the userid. The username used,
        must match one of the user's LDAP attribute values, "EmailAddress". The login should be
        case-insensitive and permit special characters.
    :setup:
        1. Add AD users with different email addresses
        2. Start SSSD
    :steps:
        1. Authenticate users using their email address and in different cases
    :expectedresults:
        1. Authentication is successful using the email address and is case-insensitive
    :customerscenario: False
    """
    ad.user("user-1").add(password="Secret123", email=f"user-1@{ad.host.domain}")
    ad.user("user-2").add(password="Secret123", email="user-2@alias-domain.com")
    ad.user("user_3").add(password="Secret123", email="user_3@alias-domain.com")

    client.sssd.start(service_user=sssd_service_user)

    assert client.auth.parametrize(method).password(
        f"user-1@{ad.host.domain}", "Secret123"
    ), f"User user-1@{ad.host.domain} failed login!"
    assert client.auth.parametrize(method).password(
        "user-2@alias-domain.com", "Secret123"
    ), "User user-2@alias-domain.com failed login!"
    assert client.auth.parametrize(method).password(
        "uSEr_3@alias-dOMain.com", "Secret123"
    ), "User uSEr_3@alias-dOMain.com failed login!"


@pytest.mark.topology(KnownTopology.Samba)
@pytest.mark.importance("critical")
def test_ad__lookup_group_with_an_fsp_member(client: Client, provider: GenericADProvider):
    """
    :title: Lookup a group which has a foreign security principal (FSP) as member
    :description:
        Testing groups lookups for AD/Samba groups which have a foreign
        security principal as a member. Since SSSD currently cannot resolve the
        FSPs e.g. to determine if it is a user or a group they should be ignored
        by default without any extra setting in sssd.conf.
    :setup:
        1. Create a test user
        2. Create a test group
        3. Add test user and a FSP by SID to the test group
    :steps:
        1. Lookup test group
    :expectedresults:
        1. Lookup is successful and the test user is returned as a member of
           the test group
    :customerscenario: False
    """
    user = provider.user("testuser").add()
    group = provider.group("testgroup").add().add_member(user)

    # Samba automagically creates an FSP object if a random SID is added to a
    # group. I didn't find a similar way in AD to add a FSP entry to a group.
    # If someone finds a way, the test can be run against AD as well.
    provider.host.conn.run(f"samba-tool group addmembers {group.name} S-1-5-21-123-456-789-1234")

    client.sssd.start()

    result = client.tools.getent.group(group.name)
    assert result is not None, f"Failed to lookup group {group.name}!"
    assert len(result.members) == 1, f"Expecing 1 member of group {group.name} found {len(result.members)}"
    assert user.name in result.members, f"User {user.name} is not a member of {group.name}!"


@pytest.mark.ticket(bz=1762415)
@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.AD)
def test_ad__connect_using_ldaps(client: Client, ad: AD):
    """
    :title: Connect to AD using LDAPS
    :setup:
        1. Create user and block LDAP traffic
        2. Configure and start SSSD
    :steps:
        1. Lookup user
        2. Check SSSD domain logs
    :expectedresults:
        1. User information is returned correctly
        2. Logs show connection to ldaps:// URI
    :customerscenario: True
    """
    user = ad.user("ldapsuser").add()
    client.firewall.outbound.drop_port((389, "tcp"))

    cacert = client.ssl.install_ca_cert(ad.export_root_ca_certificate(), name="ad-ca.crt")
    client.sssd.common.ssl_tls(cast(GenericProvider, ad), cacert=cacert)
    client.sssd.domain["ldap_id_mapping"] = "true"
    client.sssd.start()

    result = client.tools.getent.passwd(f"{user.name}@{ad.domain}")
    assert result is not None, "User lookup failed when LDAPS is forced"
    assert result.name == user.name

    log = client.fs.read(client.sssd.logs.domain())
    assert f"ldaps://{ad.server}" in log, f"Logs should show LDAPS connection to {ad.server}"


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(jira="IDM-6828")
@pytest.mark.importance("high")
def test_ad__connect_using_starttls_with_sasl_sealing(client: Client, ad: AD):
    """
    :title: AD provider connects over StartTLS with SASL sealing
    :description:
        AD does not allow SASL sign/seal on a TLS-protected connection, so
        the SASL security layer is disabled and StartTLS provides the
        confidentiality. SSSD must connect, lookup and authenticate users
        without TLS negotiation failures.
    :setup:
        1. Add AD user
        2. Configure SSSD with StartTLS and start SSSD
    :steps:
        1. Lookup AD user
        2. Authenticate as the AD user
        3. Check SSSD domain logs
    :expectedresults:
        1. User information is returned correctly
        2. Authentication is successful
        3. Logs show StartTLS was executed without TLS failures
    :customerscenario: False
    """
    user = ad.user("starttlsuser").add()

    cacert = client.ssl.install_ca_cert(ad.export_root_ca_certificate(), name="ad-ca.crt")
    client.sssd.domain["ldap_tls_cacert"] = cacert
    client.sssd.domain["ldap_id_use_start_tls"] = "True"
    client.sssd.domain["ldap_sasl_minssf"] = "0"
    client.sssd.domain["ldap_sasl_maxssf"] = "0"
    client.sssd.domain["ldap_id_mapping"] = "true"
    client.sssd.start()

    result = client.tools.getent.passwd(f"{user.name}@{ad.domain}")
    assert result is not None, "User lookup failed with StartTLS enabled!"
    assert result.name == user.name

    assert client.auth.su.password(user.name, "Secret123"), "User login failed with StartTLS enabled!"

    log = client.fs.read(client.sssd.logs.domain())
    assert "Executing START TLS" in log, "Logs should show START TLS operation!"
    assert "Could not start TLS" not in log, "StartTLS negotiation failed!"


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(jira="IDM-6828")
@pytest.mark.importance("high")
def test_ad__connect_using_ldaps_tls13_negotiation(client: Client, ad: AD):
    """
    :title: SSSD uses TLS 1.3 for LDAPS connection to the domain controller
    :description:
        Windows Server 2025 enables TLS 1.3 by default. The domain controller
        must negotiate TLS 1.3 on the LDAPS endpoint and SSSD must connect to
        it with SASL sealing, without TLS negotiation failures or fallback to
        lower TLS versions. The OpenLDAP client library used by SSSD is
        configured to require TLS 1.3, so a fallback to a lower version would
        fail the connection.
    :setup:
        1. Add AD user
        2. Install the AD CA certificate and configure OpenLDAP channel binding
        3. Require TLS 1.3 in the OpenLDAP client configuration
        4. Check that the DC LDAPS endpoint negotiates TLS 1.3 with openssl
        5. Configure ``ad_use_ldaps`` and start SSSD
    :steps:
        1. Lookup AD user
        2. Authenticate as the AD user
        3. Check SSSD domain logs
    :expectedresults:
        1. User information is returned correctly
        2. Authentication is successful
        3. Logs show LDAPS connection to the domain controller
    :customerscenario: False
    """
    skip_unless_windows_server_2025(ad)

    user = ad.user("tls13user").add()

    cacert = client.ssl.install_ca_cert(ad.export_root_ca_certificate(), name="ad-ca.crt")
    # Prove that TLS 1.3 is used, not only available: SSSD reads the OpenLDAP
    # client configuration, so requiring TLS 1.3 makes any fallback fail.
    # ldap.conf(5): "To require TLS 1.x or higher, set this option to 3.(x+1)"
    # -- 3.4 is TLS 1.3, while 3.5 would disable TLS 1.3 on OpenLDAP 2.5+.
    client.fs.append("/etc/openldap/ldap.conf", "TLS_PROTOCOL_MIN 3.4\n", dedent=False)

    probe = client.host.conn.run(
        f"openssl s_client -connect {ad.server}:636 -brief </dev/null",
        raise_on_error=False,
    )
    if "Protocol version: TLSv1.3" not in (probe.stdout + probe.stderr):
        pytest.skip(f"DC does not negotiate TLS 1.3 over LDAPS: {(probe.stderr or probe.stdout).strip()}")

    client.sssd.common.ssl_tls(cast(GenericProvider, ad), cacert=cacert)
    client.sssd.domain["ldap_id_mapping"] = "true"
    client.sssd.domain["debug_level"] = "9"
    client.sssd.clear(db=True, memcache=True, logs=True)
    client.sssd.start()

    result = client.tools.getent.passwd(f"{user.name}@{ad.domain}")
    assert result is not None, "User lookup failed over LDAPS with TLS 1.3!"
    assert result.name == user.name

    assert client.auth.su.password(user.name, "Secret123"), "User login failed over LDAPS with TLS 1.3!"

    log = client.fs.read(client.sssd.logs.domain())
    assert f"ldaps://{ad.server}" in log, f"Logs should show LDAPS connection to {ad.server}!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.builtwith(client="virtualsmartcard")
def test_ad__user_authenticates_with_smartcard_certificate(client: Client, ad: AD):
    """
    :title: AD user authenticates using a certificate on a virtual smart card
    :setup:
        1. Add AD user
        2. Request a certificate from the AD CA and enroll it on the virtual smart card
        3. Configure SSSD for smart card authentication with a certmap rule and start SSSD
    :steps:
        1. Authenticate as the AD user using the smart card PIN
    :expectedresults:
        1. Authentication is successful
    :customerscenario: True
    """
    if not ad.ca.is_available:
        pytest.skip("AD Certificate Services is not available")

    username = "certuser1"
    ad.user(username).add()

    enroll_ad_smartcard(client, ad, username)

    base_dn = ",".join(f"DC={part}" for part in ad.domain.split("."))
    domain_name = client.sssd.default_domain

    client.authselect.select("sssd", ["with-smartcard"])
    client.sssd.domain["ldap_user_certificate"] = "userCertificate;binary"
    client.sssd.domain["local_auth_policy"] = "only"
    client.sssd.pam["pam_cert_auth"] = "True"

    certmap = client.sssd.section(f"certmap/{domain_name}/{username}")
    certmap["matchrule"] = f"<ISSUER>.*{base_dn}.*"
    certmap["maprule"] = f"(sAMAccountName={username})"

    client.svc.restart("virt_cacard.service")
    client.sssd.start()

    assert client.auth.su.smartcard(username, SMARTCARD_PIN), "Smart card authentication failed!"


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(jira="RHEL-75484")
@pytest.mark.importance("high")
def test_ad__range_retrieval_lookup_users_that_exceed_max_range(client: Client, ad: AD):
    """
    :title: Groups with more users than MaxValRange can be retrieved
    :description:
        Under certain circumstances in an AD environment, SSSD retrieves
        a group object with a multi-valued member attribute. For groups
        with many members, AD may return an incomplete object due to
        the MaxValRange policy. SSSD must retrieve the remaining members
        through subsequent LDAP requests.
    :setup:
        1. Setup Range retrieval test environment (MaxValRange, big-group, users in that group)
        2. Clear SSSD cache
        3. Start SSSD
    :steps:
        1. Retrieve all users one by one using getent passwd
        2. Retrieve the group running getent group and check cached content
    :expectedresults:
        1. Users are evaluated
        2. No users are missing from the group
    :customerscenario: True
    """
    try:
        number_of_users = 152
        max_val_range = 50
        _setup_range_retrieval(ad, max_val_range, number_of_users)
        client.sssd.clear()
        client.sssd.start()
        # Populate cache with users.
        for a in range(0, number_of_users):
            user = client.tools.getent.passwd(f"user-{a}@{client.sssd.default_domain}")
            assert user is not None, f"Failed to read user `user-{a}`, infrastructure issue?"
        result = client.tools.getent.group(f"big-group@{client.sssd.default_domain}")
        assert result is not None, "Failed to resolve big-group!"
        assert len(result.members) == number_of_users, "Some users are missing in the group!"
    finally:
        _teardown_range_retrieval(ad)


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopologyGroup.AnyAD)
@pytest.mark.ticket(bz=1431858)
def test_ad__keytab_contains_the_host_principal_for_this_client(client: Client, provider: GenericADProvider):
    """
    :title: Long hostname uses the truncated machine principal
    :description:
        Active Directory machine accounts are limited to 15 characters.
        When the hostname is longer, SSSD must authenticate with the
        truncated ``SHORT$@REALM`` principal from the host keytab.
    :setup:
        1. Set a hostname whose first label is longer than 15 characters
        2. Join a computer account and start SSSD with that keytab
    :steps:
        1. Look up a user
        2. List the host keytab and the domain log
    :expectedresults:
        1. The user is found
        2. The keytab contains the truncated machine principal and SSSD selects it
    :customerscenario: False
    :requirement: ad_parameters
    """
    short_hostname = "client0123456789"
    hostname = f"{short_hostname}.{provider.domain}"
    netbios = short_hostname[:15]
    keytab_path = "/etc/krb5.keytab"
    machine = f"{netbios.upper()}$"

    client.hostnameutils.name = hostname
    ad_host = cast(ADHost | SambaHost, provider.host)
    joined = client.adcli.join(
        domain=provider.domain,
        password=ad_host.adminpw,
        login_user=ad_host.adminuser,
        args=[
            f"--domain-controller={provider.host.hostname}",
            f"--host-fqdn={hostname}",
            f"--computer-name={netbios.upper()}",
            f"--host-keytab={keytab_path}",
            "--show-details",
        ],
    )
    assert joined.rc == 0, f"adcli join failed!\n{joined.stdout}\n{joined.stderr}"
    client.sssd.domain["krb5_keytab"] = keytab_path
    client.sssd.domain["ldap_krb5_keytab"] = keytab_path
    provider.user("user1").add()
    client.sssd.start()

    user = client.tools.getent.passwd("user1")
    assert user is not None, "user1 was not found!"

    keytab = client.host.conn.run(f"klist -kt {keytab_path}").stdout
    domain_log = client.fs.read(client.sssd.logs.domain())
    assert machine.lower() in keytab.lower(), f"Keytab {keytab_path} is missing {machine}!"
    assert f"ldap_sasl_authid set to {machine}" in domain_log, f"SSSD did not select {machine} from the keytab!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyAD)
@pytest.mark.ticket(bz=1527662)
def test_ad__user_login_does_not_require_email_match(client: Client, provider: GenericADProvider):
    """
    :title: User login does not require email match
    :setup:
        1. Create user1 with email user2@domain
        2. Create user2 with a different email
        3. Start SSSD
    :steps:
        1. Look up both users
        2. Authenticate as both users
    :expectedresults:
        1. Both users are found and have different ids
        2. Both users authenticate
    :customerscenario: True
    :requirement: ad_parameters
    """
    provider.user("user1").add(password="Secret123", email=f"user2@{provider.domain}")
    provider.user("user2").add(password="Secret123", email=f"user2-other@{provider.domain}")

    client.sssd.start()

    user1 = client.tools.getent.passwd("user1")
    user2 = client.tools.getent.passwd("user2")
    assert user1 is not None, "user1 was not found!"
    assert user2 is not None, "user2 was not found!"
    assert user1.uid != user2.uid, "user1 and user2 resolved to the same id!"

    assert client.auth.ssh.password("user1", "Secret123"), "user1 failed to log in!"
    assert client.auth.ssh.password("user2", "Secret123"), "user2 failed to log in!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyAD)
@pytest.mark.ticket(bz=1794016)
def test_ad__backend_does_not_crash_with_domains_configured(client: Client, provider: GenericADProvider):
    """
    :title: Backend stays up with cache refresh and a second domain
    :setup:
        1. Create AD and local users
        2. Configure and start SSSD
    :steps:
        1. Look up both users and check for a backend core dump
    :expectedresults:
        1. Both users are found and sssd_be did not dump core
    :customerscenario: False
    :requirement: ad_parameters
    """
    provider.user("user1").add()
    client.local.user("user2").add()

    client.sssd.domain["entry_cache_timeout"] = "5400"
    client.sssd.domain["refresh_expired_interval"] = "4000"
    client.sssd.dom("local").update(
        id_provider="proxy",
        proxy_lib_name="files",
        proxy_pam_target="system-auth",
    )
    client.sssd.sssd["domains"] = f"local, {client.sssd.default_domain}"
    client.sssd.start()

    directory_user = client.tools.getent.passwd("user1", service="sss")
    local_user = client.tools.getent.passwd("user2", service="sss")
    assert directory_user is not None, "user1 was not found through SSSD!"
    assert local_user is not None, "user2 was not found through SSSD!"

    cores = [dump for dump in client.coredumpd.list_coredumps() if "sssd_be" in dump.get("exe", "")]
    assert not cores, f"sssd_be dumped core: {cores}!"
