"""
SSSD AD Provider Test Cases

:requirement: ad
"""

from __future__ import annotations

import time

import pytest
from pytest_mh import mh_fixture
from sssd_test_framework.roles.ad import AD
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericADProvider
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup

SMARTCARD_PIN = "123456"

MANAGED_PASSWORD_CHECKER = r"""
# Parse an MSDS-MANAGEDPASSWORD_BLOB (ldapsearch LDIF on stdin) and report
# whether its header is sane. The password itself is never written anywhere:
# it is random UTF-16 data that often contains surrogate code units, so it
# cannot be turned into text a user or PAM could type.
import base64
import struct
import sys

encoded = ""
for line in sys.stdin.read().splitlines():
    if line.startswith("msDS-ManagedPassword::"):
        encoded = line.split("::", 1)[1].strip()
if not encoded:
    sys.exit("msDS-ManagedPassword was not returned")

blob = base64.b64decode(encoded)
version, _reserved, length, current_offset, _previous_offset = struct.unpack_from("<HHIHH", blob, 0)
if version != 1 or current_offset < 16 or length > len(blob) or current_offset >= length:
    sys.exit(f"unexpected blob header: version={version} length={length} offset={current_offset}")
print(f"blob-ok version={version} length={length} password-offset={current_offset}")
"""


def configure_ad_tls(client: Client, ad: AD) -> None:
    """
    Prepare the client for secure LDAP communication with the AD domain controller.

    Installs the AD CA certificate for TLS verification and configures OpenLDAP
    with tls-endpoint channel binding, which is the binding compatible with
    TLS 1.3 (tls-unique is not available in TLS 1.3).

    :param client: Client role object.
    :type client: Client
    :param ad: AD role object.
    :type ad: AD
    """
    # Remote CI labs may not resolve the DC; SSSD looks up ad_server via DNS.
    ssh_target = ad.host.config.get("conn", {}).get("host", ad.server)
    lookup = client.host.conn.run(f"getent ahostsv4 {ssh_target}", raise_on_error=False)
    if lookup.rc == 0 and lookup.stdout.strip():
        ad_ip = lookup.stdout.split()[0]
        client.fs.write("/etc/resolv.conf", f"search {ad.domain}\nnameserver {ad_ip}\n")

    try:
        ca = ad.export_root_ca_certificate()
    except RuntimeError:
        pytest.skip("AD CA certificate not available; install AD Certificate Services on the DC")

    client.fs.mkdir_p("/etc/openldap/certs")
    client.fs.write("/etc/openldap/certs/cacert.pem", ca)
    client.fs.write(
        "/etc/openldap/ldap.conf",
        "SASL_CBINDING tls-endpoint\nTLS_CACERT /etc/openldap/certs/cacert.pem\nSASL_NOCANON on\n",
    )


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

    client.smartcard.add_cert_key_by_path(cert_path, key_path, source=ad, name=username)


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


@mh_fixture()
def managed_service_account(ad: AD, account_type: str):
    """
    Create a group (``gmsa``) or delegated (``dmsa``) managed service account
    and remove it on teardown.

    Both account types get their password from the KDS root key, which has to
    exist in the domain. Delegated managed service accounts are only available
    on Windows Server 2025, so the test is skipped on older domain controllers.

    Yields the account's sAMAccountName, which ends with a dollar sign, and its
    distinguished name. Group membership needs the distinguished name, the
    framework treats a bare name as a cross-domain member.
    """
    if account_type == "dmsa":
        skip_unless_windows_server_2025(ad)

    name = f"{account_type}1"
    dn = f"CN={name},CN=Managed Service Accounts,{ad.naming_context}"
    delegated = "-CreateDelegatedServiceAccount" if account_type == "dmsa" else ""

    # Backdating the effective time makes a newly added KDS root key usable
    # right away instead of after the 10 hour replication safety window.
    ad.host.conn.run(f"""
        Import-Module ActiveDirectory
        if (-not (Get-KdsRootKey)) {{
            Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null
        }}
        New-ADServiceAccount -Name '{name}' -DNSHostName '{name}.{ad.domain}' {delegated}
    """)

    if account_type == "dmsa":
        # A new dMSA is readable only by SYSTEM, Account Operators, Domain
        # Admins and itself, so the client machine account cannot see it at
        # all. Grant Authenticated Users (S-1-5-11) read, which is what a gMSA
        # gets by default. The managed password stays protected by the
        # msDS-ManagedPassword deny ACE.
        ad.host.conn.run(f"""
            $account = New-Object System.DirectoryServices.DirectoryEntry('LDAP://{dn}')
            $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')
            $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, 'GenericRead', 'Allow')
            $account.ObjectSecurity.AddAccessRule($rule)
            $account.CommitChanges()
        """)

    yield f"{name}$", dn

    ad.host.conn.run(f"Remove-ADServiceAccount -Identity '{name}' -Confirm:$false")


@mh_fixture()
def managed_password_reader(ad: AD, client: Client, managed_service_account):
    """
    Allow the client's computer account to retrieve the managed password of
    the service account created by :func:`managed_service_account`, and make
    sure the client can run ``ldapsearch``.

    This is what an administrator has to do before a host can use a gMSA or a
    dMSA; without it the ``msDS-ManagedPassword`` attribute is not returned to
    the client at all.
    """
    name = managed_service_account[0].removesuffix("$")
    # The topology controller renames the client to <short>.<ad.domain> before
    # joining the domain, so that is the DNSHostName of its computer account.
    joined = f"{client.host.hostname.split('.')[0]}.{ad.domain}"

    ad.host.conn.run(f"""
        Import-Module ActiveDirectory
        $computer = Get-ADComputer -Filter "DNSHostName -eq '{joined}'"
        if (-not $computer) {{
            throw "No computer account for {joined}, is the client joined?"
        }}
        Set-ADServiceAccount -Identity '{name}' -PrincipalsAllowedToRetrieveManagedPassword $computer
    """)

    client.host.conn.run("command -v ldapsearch || dnf install -y openldap-clients")

    yield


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
    lambda client, sssd_service_user: ((sssd_service_user == "root") or client.features["non-privileged"]),
    "SSSD was built without support for running under non-root",
)
def test_authentication__using_the_users_email_address(client: Client, ad: AD, method: str, sssd_service_user: str):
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
def test_ad__group_with_fsp_member(client: Client, provider: GenericADProvider):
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
def test_ad__force_ldaps_over_636(client: Client, ad: AD):
    """
    :title: Force LDAPS over 636 with AD provider
    :description:
        When plain LDAP port 389 is blocked, SSSD must use LDAPS on port 636 to
        contact the AD domain controller.
    :setup:
        1. Create user
        2. Install AD CA certificate and configure OpenLDAP for LDAPS channel bindings
        3. Block outbound port 389
        4. Configure ``ad_use_ldaps`` and ``ldap_id_mapping``
    :steps:
        1. Lookup user
        2. Check SSSD domain logs
    :expectedresults:
        1. User information is returned correctly
        2. Logs show connection to ldaps:// URI
    :customerscenario: True
    """
    user = ad.user("ldapsuser").add()

    # Remote CI labs may not resolve the DC; SSSD looks up ad_server via DNS.
    ssh_target = ad.host.config.get("conn", {}).get("host", ad.server)
    lookup = client.host.conn.run(f"getent ahostsv4 {ssh_target}", raise_on_error=False)
    if lookup.rc == 0 and lookup.stdout.strip():
        ad_ip = lookup.stdout.split()[0]
        client.fs.write("/etc/resolv.conf", f"search {ad.domain}\nnameserver {ad_ip}\n")

    # getadcacert.ps1: export enterprise CA for LDAPS channel bindings.
    ca = ad.host.conn.run(
        r"""
Import-Module ActiveDirectory
$c = Get-ChildItem cert:\LocalMachine\My | Where-Object { $_.Subject -like "*CA*" } | Select-Object -First 1
if (-not $c) {
    $c = Get-ChildItem Cert:\LocalMachine\Root | Where-Object {
        $_.Issuer -eq $_.Subject -and $_.Subject -like '*CA*'
    } | Select-Object -First 1
}
if (-not $c) { Write-Error "CA not found"; exit 1 }
"-----BEGIN CERTIFICATE-----`r`n" + [Convert]::ToBase64String($c.RawData, 'InsertLineBreaks') `
    + "`r`n-----END CERTIFICATE-----"
""".strip(),
        raise_on_error=False,
    )
    if ca.rc != 0 or "BEGIN CERTIFICATE" not in (ca.stdout or ""):
        pytest.skip("AD CA certificate not available; install AD Certificate Services on the DC")

    client.fs.mkdir_p("/etc/openldap/certs")
    client.fs.write("/etc/openldap/certs/cacert.pem", ca.stdout.strip() + "\n")
    client.fs.write(
        "/etc/openldap/ldap.conf",
        "SASL_CBINDING tls-endpoint\n" "TLS_CACERT /etc/openldap/certs/cacert.pem\n" "SASL_NOCANON on\n",
    )

    client.firewall.outbound.drop_port((389, "tcp"))

    client.sssd.domain["ad_use_ldaps"] = "True"
    client.sssd.domain["ldap_id_mapping"] = "true"
    client.sssd.domain["debug_level"] = "9"
    client.sssd.clear(db=True, memcache=True, logs=True)
    client.sssd.start()

    time.sleep(3)

    result = client.tools.getent.passwd(f"{user.name}@{ad.domain}")
    assert result is not None, "User lookup failed when LDAPS is forced"
    assert result.name == user.name

    log = client.fs.read(client.sssd.logs.domain())
    assert f"ldaps://{ad.server}" in log, f"Logs should show LDAPS connection to {ad.server}"


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(jira="IDM-6828")
@pytest.mark.importance("high")
def test_ad__starttls_with_sasl_sealing(client: Client, ad: AD):
    """
    :title: AD provider connects over StartTLS with SASL sealing
    :description:
        AD does not allow SASL sign/seal on a TLS-protected connection, so
        the SASL security layer is disabled and StartTLS provides the
        confidentiality. SSSD must connect, lookup and authenticate users
        without TLS negotiation failures.
    :setup:
        1. Add AD user
        2. Install the AD CA certificate and configure OpenLDAP channel binding
        3. Configure ``ldap_id_use_start_tls`` and start SSSD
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

    configure_ad_tls(client, ad)

    client.sssd.domain["ldap_id_use_start_tls"] = "True"
    # AD rejects SASL sign/seal on a TLS-protected connection ("Cannot bind
    # using sign/seal on a connection on which TLS or SSL is in effect",
    # 00002029). StartTLS provides the confidentiality, so no SASL security
    # layer is requested.
    client.sssd.domain["ldap_sasl_minssf"] = "0"
    client.sssd.domain["ldap_sasl_maxssf"] = "0"
    client.sssd.domain["ldap_id_mapping"] = "true"
    client.sssd.domain["debug_level"] = "9"
    client.sssd.clear(db=True, memcache=True, logs=True)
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
def test_ad__ldaps_tls13_negotiation(client: Client, ad: AD):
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

    configure_ad_tls(client, ad)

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

    client.sssd.domain["ad_use_ldaps"] = "True"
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


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(jira="IDM-6826")
@pytest.mark.importance("high")
@pytest.mark.parametrize("account_type", ["gmsa", "dmsa"])
def test_ad__managed_service_account_is_resolved_through_nss(
    client: Client, ad: AD, managed_service_account: tuple[str, str]
):
    """
    :title: Managed service account is resolved through NSS
    :description:
        Windows Server 2025 adds delegated managed service accounts (dMSA),
        which evolved from group managed service accounts (gMSA). Both are
        security principals derived from the user object class, so SSSD has to
        resolve them and their group memberships. The gMSA case is run as well
        to catch a regression of the already working account type.
    :setup:
        1. Create a gMSA or a dMSA account
        2. Create a group and add the service account as its member
        3. Enable ID mapping and start SSSD
    :steps:
        1. Lookup the service account with getent passwd
        2. Lookup the group with getent group
    :expectedresults:
        1. The service account is resolved
        2. The group is resolved and the service account is one of its members
    :customerscenario: False
    """
    account, account_dn = managed_service_account

    # Service accounts have no POSIX attributes, their ids come from the SID.
    client.sssd.domain["ldap_id_mapping"] = "true"

    group = ad.group("msa-group").add()
    group.add_member(account_dn)

    client.sssd.start()

    domain = client.sssd.default_domain
    result = client.tools.getent.passwd(f"{account}@{domain}")
    assert result is not None, f"Service account {account} is not resolvable!"
    assert result.name == account, f"Service account name {result.name} does not match {account}!"

    members = client.tools.getent.group(f"{group.name}@{domain}")
    assert members is not None, f"Group {group.name} is not resolvable!"
    assert account in members.members, f"Service account {account} is not a member of {group.name}!"


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(jira="IDM-6826")
@pytest.mark.importance("high")
@pytest.mark.parametrize("account_type", ["gmsa", "dmsa"])
def test_ad__managed_service_account_pam_access(client: Client, ad: AD, managed_service_account: tuple[str, str]):
    """
    :title: Managed service account is usable by the PAM stack
    :description:
        A gMSA or dMSA has no password an administrator could hand out: the
        password is generated by Active Directory and only principals listed
        in msDS-GroupMSAMembership may read it as a binary blob, and the
        random UTF-16 data usually contains surrogate code units, so it cannot
        even be represented as text that PAM or kinit would accept. The PAM
        stack must still handle the account: the account phase succeeds and
        password authentication is refused cleanly.
    :setup:
        1. Create a gMSA or a dMSA account
        2. Enable ID mapping and start SSSD
    :steps:
        1. Run the PAM account phase for the service account
        2. Run the PAM auth phase with a made up password
    :expectedresults:
        1. The account phase succeeds
        2. Authentication is refused
    :customerscenario: False
    """
    account, _ = managed_service_account

    client.sssd.domain["ldap_id_mapping"] = "true"
    # GPO access control would deny the account phase for the unmapped
    # system-auth service regardless of the account, the test is about the
    # account itself.
    client.sssd.domain["ad_gpo_access_control"] = "disabled"
    client.sssd.start()

    name = f"{account}@{client.sssd.default_domain}"

    # sssctl user-checks always exits zero, the PAM verdict is in the output.
    acct = client.sssctl.user_checks(name, action="acct")
    assert "pam_acct_mgmt: Success" in acct.stderr, f"PAM account phase failed for {account}!"

    auth = client.sssctl.user_checks(name, action="auth", auth_input="Secret123")
    assert f"pam_authenticate for user [{name}]: Authentication failure" in auth.stderr, (
        f"PAM authentication succeeded for {account} with a made up password!"
    )


@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.ticket(jira="IDM-6826")
@pytest.mark.importance("medium")
@pytest.mark.parametrize("account_type", ["gmsa"])
def test_ad__managed_service_account_password_retrieval(
    client: Client, ad: AD, managed_service_account: tuple[str, str], managed_password_reader: None
):
    """
    :title: Host allowed by a group managed service account can read its managed password
    :description:
        The msDS-ManagedPassword blob is the only way a host can ever obtain
        credentials of a managed service account, so a host listed in
        msDS-GroupMSAMembership must be able to read it with its machine
        credentials and the blob must be a well formed
        MSDS-MANAGEDPASSWORD_BLOB.

        Only the gMSA case is covered: on the Windows Server 2025 domain
        controller used here the KDS refuses to hand out the password of a
        dMSA to any caller (event 3090, error 8995), even with identical
        msDS-GroupMSAMembership and functional level.
    :setup:
        1. Create a gMSA account
        2. Allow the client's computer account to retrieve the managed password
    :steps:
        1. Get machine credentials as the computer account
        2. Read msDS-ManagedPassword over LDAP with GSSAPI
    :expectedresults:
        1. The computer account can authenticate with its keytab
        2. The attribute is returned and its blob header is well formed
    :customerscenario: False
    """
    account, account_dn = managed_service_account

    # The KDC does not issue a TGT for the host/ service principal kinit -k
    # would pick, authenticate as the computer account explicitly.
    principal = f"{client.host.hostname.split('.')[0].upper()}$@{ad.realm}"
    machine = client.host.conn.run(f"kinit -k -t /etc/krb5.keytab '{principal}'", raise_on_error=False)
    assert machine.rc == 0, f"Machine credentials for {principal} are not usable: {machine.stderr}"

    client.fs.write("/opt/managed-password.py", MANAGED_PASSWORD_CHECKER)
    result = client.host.conn.run(
        f"ldapsearch -Y GSSAPI -N -o ldif-wrap=no -H ldap://{ad.server} "
        f"-b '{account_dn}' -s base 'msDS-ManagedPassword' | python3 /opt/managed-password.py",
        raise_on_error=False,
    )
    assert result.rc == 0, (
        f"Managed password of {account} is not readable by the client computer account: {result.stderr}"
    )
    assert "blob-ok" in result.stdout, f"Managed password blob of {account} is malformed: {result.stderr}"
