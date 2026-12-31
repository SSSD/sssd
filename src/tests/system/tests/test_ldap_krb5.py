"""
SSSD LDAP/KRB5 Tests.

Tests where the ``id_provider`` is set to ``ldap`` and the ``auth_provider``
is set to ``krb5``. They use ``KnownTopology.LDAP_KRB5`` (client + LDAP + KDC,
host keytab provisioned by the topology controller).

Misc krb cases ported from sssd-qe krb_misc, the credential cache location
cases from sssd-qe krb_credential_cache, the SASL GSSAPI bind cases and
the ticket validation cases from sssd-qe krb_provider are included in
this module.

:requirement: SSSD - Kerberos
"""

from __future__ import annotations

import time
from datetime import datetime
from fnmatch import fnmatch

import pytest
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericProvider
from sssd_test_framework.roles.kdc import KDC
from sssd_test_framework.topology import KnownTopology

NOBODY_C_SOURCE = (
    "#include <unistd.h>\n"
    "int main(void) {\n"
    "    setuid(-1);\n"
    "    while (1) { sleep(60); }\n"
    "    return 0;\n"
    "}\n"
)


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.ticket(bz=773660)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__clock_skew_errors_logged_to_syslog(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: Clock skew errors are logged to syslog

    This test requires a working ``chronyd``/``chronyc`` pair. The test is skipped
    if ``chronyc`` is missing, or if :meth:`client.chrony.time_skew` cannot enable
    chronyd manual mode (for example ``506 Cannot talk to daemon`` on restricted
    images).

    :setup:
        1. Create user and kerberos principal
        2. Configure SSSD
        3. Disable time sync and start SSSD
    :steps:
        1. Log in as user
        2. Skew clock one day ahead
        3. Log in again
        4. Check syslog
    :expectedresults:
        1. Login successful
        2. System time has changed
        3. Login fails
        4. Logs contain a time skew message
    :customerscenario: True
    """
    if not client.chrony.is_available():
        pytest.skip("chronyc not available")

    provider.user("a1m2user").add(uid=10341, gid=10341, password="Secret123")
    kdc.principal("a1m2user").add(password="Secret123", requires_preauth=True)

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["chpass_provider"] = "krb5"
    client.sssd.domain["cache_credentials"] = "true"

    krb5_conf = client.fs.read("/etc/krb5.conf")
    krb5_conf = krb5_conf.replace(
        "forwardable = yes",
        "forwardable = yes\nkdc_timesync = 0",
    )
    client.fs.write("/etc/krb5.conf", krb5_conf)

    client.sssd.restart(clean=True)

    with client.chrony.time_skew(86400):  # +1 day; skips if chronyd manual mode fails
        auth_ok = client.auth.ssh.password("a1m2user", "Secret123")
        assert not auth_ok, "Auth should fail due to clock skew!"

    result = client.host.conn.run(
        "journalctl -b -o cat 2>/dev/null | grep -i 'Clock skew too great' || true",
        raise_on_error=False,
    )
    assert "Clock skew" in result.stdout, f"'Clock skew too great' not found in syslog: {result.stdout}!"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.ticket(bz=869150)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__ldap_child_handles_missing_keytab_without_segfault(
    client: Client, provider: GenericProvider, kdc: KDC
):
    """
    :title: LDAP child does not segfault when keytab file is missing

    :setup:
        1. Create user and kerberos principal
        2. Configure SSSD
        3. Remove the provisioned keytab and start SSSD
    :steps:
        1. Trigger user lookup
        2. Check journal for segfault messages
        3. Check coredumpd for ldap_child core files
    :expectedresults:
        1. Lookup completes without crash
        2. No segfault in journal
        3. No ldap_child core dumps
    :customerscenario: True
    """
    provider.user("puser1").add(uid=1001, gid=1001, password="12345678")
    kdc.principal("puser1").add(password="12345678")

    client.sssd.common.sasl_gssapi(kdc)
    keytab = client.sssd.domain["ldap_krb5_keytab"]
    client.fs.rm(keytab)

    client.sssd.restart(clean=True)

    client.tools.id("puser1")

    result = client.host.conn.run(
        "journalctl -b -o cat 2>/dev/null | grep -i segfault || true",
        raise_on_error=False,
    )
    assert "segfault" not in result.stdout, f"LDAP child segfaulted when keytab was missing: {result.stdout}!"

    core_dumps = client.coredumpd.list_coredumps()
    ldap_child_cores = [dump for dump in core_dumps if "ldap_child" in dump.get("exe", "")]
    assert not ldap_child_cores, f"ldap_child produced core dumps when keytab was missing: {ldap_child_cores}!"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.ticket(bz=805281)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__keytab_selects_correct_principal_with_multiple_realms(
    client: Client, provider: GenericProvider, kdc: KDC
):
    """
    :title: SSSD uses correct key when keytab has multiple realms

    This test requires ``ktutil`` on the client; the test will skip if mixed
    keytab creation fails.

    :setup:
        1. Create user and kerberos principal
        2. Build mixed keytab (wrong nfs principal first, then host principal)
        3. Install keytab and configure SSSD with LDAP+KRB5 and GSSAPI
        4. Start SSSD
    :steps:
        1. Trigger user lookup
        2. Read ldap_child.log for selected principal
    :expectedresults:
        1. User lookup completes
        2. Wrong nfs principal is not selected; correct host principal is in the log
    :customerscenario: True
    """
    provider.user("puser1").add(uid=1001, gid=1001, password="12345678")
    kdc.principal("puser1").add(password="12345678")

    keytab = client.sssd.domain["ldap_krb5_keytab"]
    valid_keytab = "/tmp/sssd_client_valid.keytab"
    client.fs.copy(keytab, valid_keytab)

    wrong_principal = f"nfs/{client.host.hostname}@TEST.EXAMPLE.COM"
    mixed_keytab = "/tmp/first_invalid.keytab"
    result = client.auth.kerberos().ktutil_create_mixed_keytab(
        wrong_principal=wrong_principal,
        valid_keytab=valid_keytab,
        output_keytab=mixed_keytab,
        raise_on_error=False,
    )
    if result.rc != 0:
        pytest.skip(f"ktutil failed to create mixed keytab: {result.stderr or result.stdout}")

    client.fs.rm(keytab)
    client.fs.copy(mixed_keytab, keytab, mode="0600")

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_realm"] = "TEST.EXAMPLE.COM"
    client.sssd.domain["ldap_sasl_mech"] = "GSSAPI"
    client.sssd.domain["debug_level"] = "0xFFF0"
    client.sssd.start()

    client.tools.id("puser1")

    # `id` can return before ldap_child finishes appending to ldap_child.log.
    time.sleep(2)

    ldap_child_log = "/var/log/sssd/ldap_child.log"
    wrong_pattern = f"nfs/{client.host.hostname}@TEST.EXAMPLE.COM"
    correct_pattern = f"host/{client.host.hostname}@{kdc.realm}"
    selected_ok = f"Selected principal: {correct_pattern}"

    log_content = client.fs.read(ldap_child_log)

    assert f"Selected principal: {wrong_pattern}" not in log_content, f"SSSD incorrectly selected {wrong_pattern}!"
    assert f"Principal name is: [{wrong_pattern}]" not in log_content, f"SSSD incorrectly used {wrong_pattern}!"
    assert (
        selected_ok in log_content
    ), f"SSSD should select {correct_pattern}; log missing line after wait: {log_content[:500]!r}"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.ticket(bz=847039)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__auth_succeeds_when_kpasswd_unresolvable(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: Auth succeeds when krb5_kpasswd is unresolvable

    BZ 847039: login works when krb5_kpasswd is unresolvable (kpasswd not needed for auth)

    :setup:
        1. Add user puser1 to LDAP and KDC
        2. Configure SSSD with LDAP+KRB5
        3. Set krb5_kpasswd to an unresolvable hostname
        4. Restart SSSD and clear cache
    :steps:
        1. Run id for puser1 so NSS resolution goes through SSSD before SSH login
        2. Authenticate puser1 with SSH password
    :expectedresults:
        1. id succeeds for puser1
        2. SSH password authentication succeeds despite unresolvable kpasswd
    :customerscenario: True
    """
    provider.user("puser1").add(uid=50001, gid=50001, password="12345678")
    kdc.principal("puser1").add(password="12345678")

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_realm"] = kdc.realm
    client.sssd.domain["krb5_server"] = kdc.host.hostname
    client.sssd.domain["krb5_kpasswd"] = "invalid.cannotresolve.invalid"

    client.sssd.restart(clean=True)

    assert client.tools.id("puser1"), "id failed for puser1!"

    assert client.auth.ssh.password("puser1", "12345678"), "Auth failed when krb5_kpasswd is unresolvable!"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.ticket(bz=798655)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__auth_succeeds_when_uid_minus_one_helper_running(
    client: Client, provider: GenericProvider, kdc: KDC
):
    """
    :title: Auth succeeds when a process with UID -1 is running

    BZ 798655: auth and logs stay clean with a setuid(-1) helper process running

    :setup:
        1. Add user puser1 to LDAP and KDC
        2. Configure SSSD with LDAP+KRB5
        3. Restart SSSD and clear cache
        4. Verify auth succeeds for puser1
        5. Compile and run a process with setuid(-1) in background (unique paths under ``/tmp``)
    :steps:
        1. Authenticate puser1 while the UID -1 process is running
        2. Check SSSD backend log for "strtol failed" error
    :expectedresults:
        1. Authentication succeeds
        2. No "strtol failed [Numerical result out of range]" in log
    :customerscenario: True
    """
    provider.user("puser1").add(uid=50001, gid=50001, password="12345678")
    kdc.principal("puser1").add(password="12345678")

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_realm"] = kdc.realm
    client.sssd.domain["krb5_server"] = kdc.host.hostname
    client.sssd.domain["krb5_kpasswd"] = kdc.host.hostname

    client.sssd.restart(clean=True)

    assert client.auth.ssh.password("puser1", "12345678"), "Auth failed before starting UID -1 process!"

    result = client.host.conn.run("which gcc", raise_on_error=False)
    if result.rc != 0:
        pytest.skip("gcc not available")

    nobody_src = "/tmp/sssd_test_bz798655_nobody.c"
    nobody_bin = "/tmp/sssd_test_bz798655_nobody"
    client.fs.write(nobody_src, NOBODY_C_SOURCE)
    result = client.host.conn.run(
        f"gcc -o {nobody_bin} {nobody_src}",
        raise_on_error=False,
    )
    if result.rc != 0:
        pytest.skip(f"Failed to compile nobody.c: {result.stderr}")

    nobody_pid = ""
    proc = client.host.conn.run(
        f"nohup {nobody_bin} </dev/null >/dev/null 2>&1 & echo $!",
        raise_on_error=False,
    )
    if proc.stdout:
        nobody_pid = proc.stdout.strip()

    try:
        assert client.auth.ssh.password("puser1", "12345678"), "Auth failed while UID -1 process is running!"

        domain = client.sssd.default_domain
        log_content = client.fs.read(f"/var/log/sssd/sssd_{domain}.log")
        assert (
            "strtol failed [Numerical result out of range]" not in log_content
        ), "strtol error found in SSSD log with UID -1 process running!"
    finally:
        if nobody_pid.isdigit():
            client.host.conn.run(f"kill {nobody_pid}", raise_on_error=False)
        client.host.conn.run(
            f"rm -f {nobody_bin} {nobody_src}",
            raise_on_error=False,
        )


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__password_change_via_ssh(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: Password change via SSH triggers krb5_child initial auth

    GH 677: SSH passwd with chpass_provider=krb5 logs initial auth in krb5_child.log

    :setup:
        1. Add user puser1 to LDAP and KDC
        2. Configure SSSD with LDAP+KRB5, chpass_provider=krb5
        3. Restart SSSD and clear cache
    :steps:
        1. Run id for puser1 so NSS resolution goes through SSSD before SSH login
        2. Change puser1 password via SSH passwd
        3. Check ``krb5_child.log`` for the initial-auth line for password change
        4. Authenticate over SSH using the new password
    :expectedresults:
        1. id and initial SSH login succeed
        2. Password change succeeds
        3. krb5_child.log contains 'Initial authentication for change password'
        4. SSH login with the new password succeeds
    :customerscenario: True
    """
    provider.user("puser1").add(uid=50001, gid=50001, password="12345678")
    kdc.principal("puser1").add(password="12345678")

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_realm"] = kdc.realm
    client.sssd.domain["krb5_server"] = kdc.host.hostname
    client.sssd.domain["krb5_kpasswd"] = kdc.host.hostname
    client.sssd.domain["chpass_provider"] = "krb5"

    client.sssd.restart(clean=True)

    client.tools.id("puser1")

    assert client.auth.ssh.password("puser1", "12345678"), "Auth failed before password change!"

    new_password = "NewSecret123!"

    assert client.auth.ssh.passwd.password(
        "puser1",
        "12345678",
        new_password,
    ), "Password change via SSH failed!"
    log_content = client.fs.read("/var/log/sssd/krb5_child.log")
    assert (
        "Initial authentication for change password" in log_content
    ), f"krb5_child initial auth message not found: {log_content[:500]}!"

    assert client.auth.ssh.password("puser1", new_password), "Auth with new password failed after password change!"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.ticket(bz=1734094)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__access_provider_krb5_enforces_k5login(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: access_provider krb5 enforces .k5login based access control

    BZ 1734094: access_provider=krb5 must honor the user's ~/.k5login file. As documented
    in sssd-krb5(5), an empty .k5login denies all access to the user, a .k5login that lists
    the user's principal permits access, and with no .k5login the default rule permits the
    user's own principal.

    :setup:
        1. Add user puser1 to LDAP and KDC
        2. Add a matching group puser1 so the name resolves for file ownership
        3. Configure SSSD with LDAP+KRB5 and access_provider=krb5
        4. Start SSSD
        5. Resolve puser1 so NSS can resolve the name for file ownership
        6. Create puser1 home directory
    :steps:
        1. Log in as puser1 via SSH password with no .k5login present
        2. Create an empty .k5login and log in again
        3. Write puser1's principal into .k5login and log in again
    :expectedresults:
        1. Login succeeds, default rule permits the user's own principal
        2. Login fails and the domain log confirms access was denied for the user
        3. Login succeeds, the listed principal is permitted
    :customerscenario: True
    """
    user = provider.user("puser1").add(uid=50001, gid=50001)
    # Matching group so puser1 resolves as both user and group for file ownership.
    provider.group("puser1").add(gid=50001).add_member(user)
    kdc.principal("puser1").add()

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["access_provider"] = "krb5"
    client.sssd.domain["cache_credentials"] = "true"
    client.sssd.start()

    # Resolve user so SSSD caches the entry and NSS can resolve the name for chown.
    assert client.tools.id("puser1") is not None, "puser1 should be resolvable via SSSD!"

    # access_provider=krb5 reads ~/.k5login for access decisions; the home dir must exist to write it.
    client.fs.mkdir_p("/home/puser1", mode="0700", user="puser1", group="puser1")

    # With no .k5login the default rule permits the user's own principal.
    assert client.auth.ssh.password("puser1", "Secret123"), "Login failed with no .k5login present!"

    # An empty .k5login denies all access (sssd-krb5(5)).
    client.fs.write("/home/puser1/.k5login", "", user="puser1", group="puser1", mode="0640")
    domain_log = client.sssd.logs.domain()
    denied_message = f"Access denied for user [puser1@{client.sssd.default_domain}]"
    denied_count = client.fs.read(domain_log).count(denied_message)
    assert not client.auth.ssh.password("puser1", "Secret123"), "Login succeeded with empty .k5login!"
    assert (
        client.fs.read(domain_log).count(denied_message) > denied_count
    ), "No new access-denied message for puser1 with empty .k5login!"

    # A .k5login that lists the user's principal permits access again.
    client.fs.write(
        "/home/puser1/.k5login",
        f"puser1@{kdc.realm}\n",
        user="puser1",
        group="puser1",
        mode="0640",
        dedent=False,
    )
    assert client.auth.ssh.password("puser1", "Secret123"), "Login failed with principal listed in .k5login!"


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.parametrize(
    "cache_dir, ccname_template, expected_ccache",
    [
        ("/tmp/krb5_cache", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache/krb5cc_{user}"),
        (None, "FILE:/tmp/krb5cc_%U", "FILE:/tmp/krb5cc_{uid}"),
        (None, "/tmp/krb5cc_%U", "FILE:/tmp/krb5cc_{uid}"),
        ("/tmp/krb5_cache", "%d/krb5cc_%u", "FILE:/tmp/krb5_cache/krb5cc_{user}"),
        (None, "%h/krb5cc_%u", "FILE:{home}/krb5cc_{user}"),
        ("/tmp/krb5_cache", "FILE:%d/krb5cc_%u_XXXXXX", "FILE:/tmp/krb5_cache/krb5cc_{user}_??????"),
        ("/tmp/krb5_cache", "DIR:%d/krb5cc_%u", "DIR:/tmp/krb5_cache/krb5cc_{user}"),
        (None, "KEYRING:persistent:%U", "KEYRING:persistent:{uid}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%U", "FILE:/tmp/krb5_cache/cc_{uid}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%p", "FILE:/tmp/krb5_cache/cc_{user}@{realm}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%r", "FILE:/tmp/krb5_cache/cc_{realm}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%P", "FILE:/tmp/krb5_cache/cc_[0-9]*"),
        ("/tmp/krb5_cache", "FILE:%d/my_%%_cc", "FILE:/tmp/krb5_cache/my_%_cc"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%u_%u", "FILE:/tmp/krb5_cache/cc_{user}_{user}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%{uid}", "FILE:/tmp/krb5_cache/cc_{uid}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%{USERID}", "FILE:/tmp/krb5_cache/cc_{uid}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%{euid}", "FILE:/tmp/krb5_cache/cc_{uid}"),
        ("/tmp/krb5_cache", "FILE:%d/cc_%{username}", "FILE:/tmp/krb5_cache/cc_{user}"),
        ("/tmp/krb5_cache_%u", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache_{user}/krb5cc_{user}"),
        ("/tmp/krb5_cache_%U", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache_{uid}/krb5cc_{user}"),
        ("/tmp/krb5_cache_%p", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache_{user}@{realm}/krb5cc_{user}"),
        ("/tmp/krb5_cache_%r", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache_{realm}/krb5cc_{user}"),
        ("/tmp/krb5_cache_%h", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache_{home}/krb5cc_{user}"),
        ("/tmp/my_%%_krb5", "FILE:%d/krb5cc_%u", "FILE:/tmp/my_%_krb5/krb5cc_{user}"),
        ("/tmp/krb5_cache_%{uid}", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache_{uid}/krb5cc_{user}"),
        ("/tmp/krb5_cache_%{username}", "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5_cache_{user}/krb5cc_{user}"),
        (None, "FILE:%d/krb5cc_%u", "FILE:/tmp/krb5cc_{user}"),
        ("/tmp/ccaches/%r/%u", "FILE:%d/krb5cc_%u", "FILE:/tmp/ccaches/{realm}/{user}/krb5cc_{user}"),
        ("%h/.ccaches", "FILE:%d/krb5cc_%u", "FILE:{home}/.ccaches/krb5cc_{user}"),
        ("/tmp/unused_ccachedir", "FILE:/tmp/krb5cc_%U", "FILE:/tmp/krb5cc_{uid}"),
    ],
)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__krb5_ccachedir_substitutions_are_created_correctly(
    client: Client,
    provider: GenericProvider,
    kdc: KDC,
    cache_dir: str | None,
    ccname_template: str,
    expected_ccache: str,
):
    """
    :title: krb5_ccachedir substitutions are created correctly

    :setup:
        1. Create user "user1" and its kerberos principal
        2. Configure SSSD with LDAP id provider and krb5 auth provider
        3. Set krb5_ccachedir, unless the case exercises the /tmp default
        4. Set krb5_ccname_template
        5. Start SSSD with a clean cache
        6. Resolve user1 to read its uid and home directory
        7. Create the parent directory owned by user1 when it is missing
    :steps:
        1. Authenticate user1 over SSH
        2. Check that the user session is given the expected KRB5CCNAME
        3. Check that the credential cache exists where the templates expand to
        4. Check credential cache permissions
        5. Check that the credential cache holds a TGT for user1 and the realm
        6. Check that krb5_ccachedir is left alone when the template has no %d
    :expectedresults:
        1. Authentication is successful
        2. KRB5CCNAME in the user session points at the credential cache
        3. Credential cache is created in the location the templates expand to
        4. Permissions are 0600 for a FILE cache and 0700 for a DIR collection
        5. Credential cache holds a TGT for user1 and the realm
        6. An unreferenced krb5_ccachedir is not created
    :customerscenario: False
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    client.sssd.common.krb5_auth(kdc)
    if cache_dir is not None:
        client.sssd.domain["krb5_ccachedir"] = cache_dir
    client.sssd.domain["krb5_ccname_template"] = ccname_template
    client.sssd.start(clean=True)

    passwd = client.tools.getent.passwd("user1")
    assert passwd is not None, "User user1 is not resolvable!"

    expected_ccache = expected_ccache.format(
        realm=kdc.realm,
        user="user1",
        uid=passwd.uid,
        home=passwd.home,
    )
    cctype, _, residual = expected_ccache.partition(":")

    if cctype in ("FILE", "DIR"):
        parent = residual.rsplit("/", 1)[0]

        # SELinux in enforcing mode does not allow krb5_child, running in the
        # sssd_t domain, to write to user home directories, so the
        # authentication fails when the credential cache is placed there.
        if passwd.home is not None and (parent == passwd.home or parent.startswith(passwd.home + "/")):
            result = client.host.conn.run("getenforce", raise_on_error=False)
            if result.rc == 0 and result.stdout.strip() == "Enforcing":
                pytest.skip("SELinux is in enforcing mode, krb5_child cannot write to user home directories")

        if not client.fs.exists(parent):
            client.fs.mkdir_p(parent, mode="0700", user="user1")

    with client.ssh("user1", "Secret123") as ssh:
        krb5ccname = ssh.run("echo $KRB5CCNAME", raise_on_error=False).stdout.strip()
        assert fnmatch(krb5ccname, expected_ccache) or fnmatch(
            krb5ccname, residual
        ), f"KRB5CCNAME in the session of user1 is {krb5ccname}, expected {expected_ccache}!"

        if cctype in ("FILE", "DIR"):
            if any(char in residual for char in "?*["):
                matches = client.host.conn.run(f"ls -1d {residual}", raise_on_error=False).stdout.splitlines()
                assert (
                    len(matches) == 1
                ), f"Expected exactly one credential cache matching {residual}, found {matches}!"
                expected_ccache = f"{cctype}:{matches[0]}"
                residual = matches[0]

            assert client.fs.exists(residual), f"Credential cache {residual} was not created!"

            expected_mode = "0600" if cctype == "FILE" else "0700"
            stat = client.fs.stat(residual)
            assert (
                stat.access == expected_mode
            ), f"Credential cache {residual} has permissions {stat.access}, expected {expected_mode}!"
            assert stat.user == "user1", f"Credential cache {residual} is owned by {stat.user}, expected user1!"

            if cctype == "DIR":
                assert client.fs.exists(f"{residual}/primary"), f"Collection {residual} has no primary cache!"

        klist = ssh.run(f"klist -c '{expected_ccache}'", raise_on_error=False)
        assert klist.rc == 0, f"Credential cache {expected_ccache} cannot be read by user1!"
        assert (
            f"Default principal: user1@{kdc.realm}" in klist.stdout
        ), f"Credential cache {expected_ccache} does not hold a TGT for user1@{kdc.realm}!"
        assert (
            f"krbtgt/{kdc.realm}@{kdc.realm}" in klist.stdout
        ), f"Credential cache {expected_ccache} does not hold a TGT for the realm {kdc.realm}!"

    if cache_dir is not None and "%" not in cache_dir and "%d" not in ccname_template:
        assert not client.fs.exists(cache_dir), f"Unreferenced krb5_ccachedir {cache_dir} was created!"


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.parametrize(
    "cache_dir, expected_error",
    [
        ("/tmp/krb5_cache_%d", "'%d' is not allowed in this template."),
        ("/tmp/krb5_cache_%P", "'%P' is not allowed in this template."),
        ("/tmp/%u_%d", "'%d' is not allowed in this template."),
        ("/tmp/%u_%P", "'%P' is not allowed in this template."),
        ("/tmp/krb5_cache_%x", "format error, unknown template [%x]."),
        ("/tmp/krb5_cache_%", "format error, single % at the end of the template."),
        (
            "/tmp/krb5_cache_%{uid",
            "Missing closing '}' in [/tmp/krb5_cache_%{uid]",
        ),
    ],
)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__krb5_ccachedir_invalid_substitution_rejects_authentication(
    client: Client, provider: GenericProvider, kdc: KDC, cache_dir: str, expected_error: str
):
    """
    :title: Mistyped krb5_ccachedir makes authentication fail with a clear log message

    :setup:
        1. Create user "user1" and its kerberos principal
        2. Configure SSSD with LDAP id provider and krb5 auth provider
        3. Set krb5_ccachedir to a path containing the rejected sequence
        4. Set krb5_ccname_template to FILE:%d/krb5cc_%u so krb5_ccachedir is expanded
        5. Start SSSD
        6. Resolve user1
    :steps:
        1. Authenticate user1 over SSH
        2. Check the domain log
    :expectedresults:
        1. Authentication fails
        2. Domain log reports why the template was rejected
    :customerscenario: False
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_ccachedir"] = cache_dir
    client.sssd.domain["krb5_ccname_template"] = "FILE:%d/krb5cc_%u"
    client.sssd.start()

    assert client.tools.id("user1"), "User user1 is not resolvable!"

    assert not client.auth.ssh.password(
        "user1", "Secret123"
    ), f"Authentication succeeded with krb5_ccachedir set to {cache_dir}!"

    log = client.fs.read(client.sssd.logs.domain())
    assert expected_error in log, f"Domain log does not report {expected_error!r} for krb5_ccachedir {cache_dir}!"


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__access_provider_krb5_allows_cross_user_access_via_k5login(
    client: Client, provider: GenericProvider, kdc: KDC
):
    """
    :title: access_provider krb5 honors a second principal listed in another user's .k5login

    With access_provider=krb5, a .k5login listing a second user's Kerberos principal lets that
    user log into the file owner's account using their own ticket (GSSAPI). Here user1's .k5login
    lists both user1 and user2, so user2 (holding user2's TGT) may access user1's account.

    :setup:
        1. Create LDAP users with matching groups and Kerberos principals
        2. Configure SSSD with LDAP+KRB5 and access_provider=krb5, then start SSSD
        3. Link the keytab provisioned by the topology controller as the system default
        4. Enable GSSAPI authentication, relax the strict acceptor check and reload SSHD
        5. Create home directories for both users and user1's .k5login listing both principals
    :steps:
        1. Log in as user1 directly with user1's password
        2. Log in as user2, then from that session use the cached ticket to SSH as user1 via GSSAPI
    :expectedresults:
        1. user1 login succeeds (own principal is listed)
        2. user2 reaches user1's account because user2's principal is listed in user1's .k5login
    :customerscenario: True
    """
    user1 = provider.user("user1").add()
    provider.group("user1").add().add_member(user1)
    user2 = provider.user("user2").add()
    provider.group("user2").add().add_member(user2)
    kdc.principal("user1").add()
    kdc.principal("user2").add()

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["access_provider"] = "krb5"
    client.sssd.domain["cache_credentials"] = "true"
    client.sssd.start()

    # sshd picks its GSSAPI acceptor key from the system default keytab,
    # link it to the keytab provisioned by the topology controller.
    client.fs.backup("/etc/krb5.keytab")
    keytab = client.sssd.domain["ldap_krb5_keytab"]
    client.host.conn.run(f"ln -sf {keytab} /etc/krb5.keytab")

    client.sshd.config_set([{"GSSAPIAuthentication": "yes", "GSSAPIStrictAcceptorCheck": "no"}])
    client.sshd.reload()

    client.fs.mkdir_p("/home/user1", mode="0700", user="user1", group="user1")
    client.fs.mkdir_p("/home/user2", mode="0700", user="user2", group="user2")
    client.fs.write(
        "/home/user1/.k5login",
        f"user1@{kdc.realm}\nuser2@{kdc.realm}\n",
        user="user1",
        group="user1",
        mode="0640",
        dedent=False,
    )

    assert client.auth.ssh.password("user1", "Secret123"), "user1 direct login should succeed!"

    with client.ssh("user2", "Secret123") as user2_ssh:
        result = user2_ssh.run(
            "export KRB5CCNAME=FILE:/tmp/user2.ccache; "
            'echo "Secret123" | kinit user2 && '
            "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            "-o PasswordAuthentication=no -o PreferredAuthentications=gssapi-with-mic "
            "-o GSSAPIAuthentication=yes "
            f"user1@{client.host.hostname} whoami",
            raise_on_error=False,
        )
    assert result.rc == 0 and "user1" in result.stdout, (
        "user2 should reach user1's account via .k5login (GSSAPI)! "
        f"rc={result.rc}, out={result.stdout!r}, err={result.stderr!r}"
    )


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__access_provider_krb5_denies_deleted_user_with_k5login(
    client: Client, provider: GenericProvider, kdc: KDC
):
    """
    :title: access_provider krb5 denies a deleted LDAP user even if listed in a .k5login

    When user1 is removed from LDAP, their account can no longer be resolved, so login is denied
    regardless of the .k5login that still lists their principal, while an unrelated user (user2)
    keeps its own access.

    :setup:
        1. Create LDAP users with matching groups and Kerberos principals
        2. Configure SSSD with LDAP+KRB5 and access_provider=krb5, then start SSSD
        3. Create user1's home directory with a .k5login listing both principals
    :steps:
        1. Log in as user1 with user1's password
        2. Delete user1 from LDAP and restart SSSD with a clean cache
        3. Attempt to log in as user1
        4. Log in as user2
    :expectedresults:
        1. user1 login succeeds before deletion
        2. user1 is removed from LDAP
        3. user1 login fails after deletion
        4. user2 login still succeeds
    :customerscenario: True
    """
    user1 = provider.user("user1").add()
    provider.group("user1").add().add_member(user1)
    user2 = provider.user("user2").add()
    provider.group("user2").add().add_member(user2)
    kdc.principal("user1").add()
    kdc.principal("user2").add()

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["access_provider"] = "krb5"
    client.sssd.start()

    client.fs.mkdir_p("/home/user1", mode="0700", user="user1", group="user1")
    client.fs.write(
        "/home/user1/.k5login",
        f"user1@{kdc.realm}\nuser2@{kdc.realm}\n",
        user="user1",
        group="user1",
        mode="0640",
        dedent=False,
    )

    assert client.auth.ssh.password("user1", "Secret123"), "user1 login should succeed before deletion!"

    user1.delete()
    client.sssd.restart(clean=True)

    assert not client.auth.ssh.password("user1", "Secret123"), "user1 login should fail after LDAP deletion!"
    assert client.auth.ssh.password("user2", "Secret123"), "user2 login should still succeed!"


@pytest.mark.importance("medium")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
@pytest.mark.parametrize(
    "rcache_dir",
    [
        pytest.param("/var/lib/sss/rcache", id="dedicated-directory"),
        pytest.param("__LIBKRB5_DEFAULTS__", id="libkrb5-defaults"),
    ],
)
def test_ldap_krb5__krb5_rcache_dir_is_honored_by_sssd_processes(
    client: Client, provider: GenericProvider, kdc: KDC, rcache_dir: str
):
    """
    :title: krb5_rcache_dir points SSSD processes at the chosen replay cache directory

    :setup:
        1. Create user "user1" and its Kerberos principal
        2. Configure SSSD with LDAP id provider and krb5 auth provider
        3. Point krb5_rcache_dir at a dedicated directory, and at __LIBKRB5_DEFAULTS__
        4. Start SSSD
    :steps:
        1. Inspect the environment of the SSSD back end
        2. Authenticate user1 over SSH to check that SSSD stays functional
    :expectedresults:
        1. KRB5RCACHEDIR is set to the dedicated directory, and is left unset
           when SSSD defers to the libkrb5 default
        2. Authentication succeeds with the replay cache directory relocated,
           and with SSSD deferring to the libkrb5 default
    :customerscenario: False
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    client.sssd.common.krb5_auth(kdc)
    client.sssd.sssd["krb5_rcache_dir"] = rcache_dir
    client.sssd.start()

    pid = client.host.conn.run("pidof sssd_be").stdout.strip().split()[0]
    assert pid, "sssd_be is not running!"

    env = client.host.conn.run(f"tr '\\0' '\\n' < /proc/{pid}/environ").stdout.splitlines()

    if rcache_dir == "__LIBKRB5_DEFAULTS__":
        assert not any(
            variable.startswith("KRB5RCACHEDIR=") for variable in env
        ), "KRB5RCACHEDIR is set even though SSSD should defer to the libkrb5 default!"
    else:
        assert f"KRB5RCACHEDIR={rcache_dir}" in env, f"sssd_be does not run with KRB5RCACHEDIR={rcache_dir}!"

    assert client.auth.ssh.password(
        "user1", "Secret123"
    ), f"Authentication failed with krb5_rcache_dir set to {rcache_dir}!"


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.parametrize("lifetime", [120, 600])
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__ldap_krb5_ticket_lifetime_is_used_for_the_gssapi_bind_tgt(
    client: Client, provider: GenericProvider, kdc: KDC, lifetime: int
):
    """
    :title: The TGT of the GSSAPI bind is valid for the configured ldap_krb5_ticket_lifetime

    :setup:
        1. Create user "user1" and its kerberos principal
        2. Configure SSSD with a GSSAPI bind and ldap_krb5_ticket_lifetime
        3. Start SSSD
    :steps:
        1. Resolve user1
        2. Check the service credential cache and the lifetime of the TGT in it
    :expectedresults:
        1. User is resolvable
        2. The TGT is valid for exactly ldap_krb5_ticket_lifetime seconds
    :customerscenario: False
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    client.sssd.common.sasl_gssapi(kdc)
    client.sssd.domain["ldap_krb5_ticket_lifetime"] = str(lifetime)
    client.sssd.start()

    assert client.tools.id("user1"), "User user1 is not resolvable!"

    ccache = f"/var/lib/sss/db/ccache_{kdc.realm}"
    assert client.fs.exists(ccache), f"GSSAPI service credential cache {ccache} was not created!"

    service = f"ldap/{provider.host.hostname}@{kdc.realm}"
    tgt = f"krbtgt/{kdc.realm}@{kdc.realm}"
    result = client.host.conn.run(f"LC_ALL=C klist -c FILE:{ccache}")

    lifetimes = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) != 5 or fields[4] not in (service, tgt):
            continue

        start = datetime.strptime(f"{fields[0]} {fields[1]}", "%m/%d/%y %H:%M:%S")
        expires = datetime.strptime(f"{fields[2]} {fields[3]}", "%m/%d/%y %H:%M:%S")
        lifetimes[fields[4]] = int((expires - start).total_seconds())

    assert service in lifetimes, f"No ticket for {service} in {ccache}:\n{result.stdout}"
    assert tgt in lifetimes, f"No TGT for {tgt} in {ccache}:\n{result.stdout}"
    granted = lifetimes[tgt]
    assert granted == lifetime, f"TGT in {ccache} is valid for {granted} seconds, expected {lifetime}!"


KRB5_CHILD_LOG = "/var/log/sssd/krb5_child.log"
OTHER_REALM = "OTHER.TEST"


def _prepare_keytab_state(client: Client, kdc: KDC, keytab: str, keytab_state: str) -> str | None:
    """
    Put ``keytab`` into the requested state and return the principal expected
    to be tried by ``validate_tgt`` (or ``None`` when the keytab file is absent).
    """
    host_princ = f"host/{client.host.hostname}@{kdc.realm}"

    if keytab_state == "valid":
        return host_princ

    if keytab_state == "missing":
        client.fs.rm(keytab)
        return None

    if keytab_state == "deleted_principal":
        princ = "host/deleted.keytab.test"
        client.fs.backup(keytab)
        kdc.host.create_keytab(princ, client.host, keytab)
        kdc.principal(princ).delete()
        client.host.conn.run(f"chmod 600 {keytab} && chown root:root {keytab} && restorecon -F {keytab}")
        return f"{princ}@{kdc.realm}"

    if keytab_state == "stale_kvno":
        princ = "host/stale.keytab.test"
        client.fs.backup(keytab)
        kdc.host.create_keytab(princ, client.host, keytab)
        kdc.kadmin(f"cpw -randkey {princ}")
        client.host.conn.run(f"chmod 600 {keytab} && chown root:root {keytab} && restorecon -F {keytab}")
        return f"{princ}@{kdc.realm}"

    if keytab_state == "wrong_key":
        tmp_kt = "/tmp/sssd-test-wrong-key.keytab"
        client.fs.backup(keytab)
        client.fs.backup(tmp_kt)
        client.auth.kerberos().ktutil_create_mixed_keytab(
            wrong_principal=host_princ,
            valid_keytab=None,
            output_keytab=tmp_kt,
            install_as=keytab,
        )
        return host_princ

    raise ValueError(f"Unsupported keytab_state: {keytab_state}")


@pytest.mark.importance("critical")
@pytest.mark.authentication
@pytest.mark.ticket(bz=548423)
@pytest.mark.parametrize(
    "keytab_state, authenticates",
    [
        ("valid", True),
        ("missing", False),
        ("deleted_principal", False),
        ("stale_kvno", False),
        ("wrong_key", False),
    ],
)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__krb5_validate_true_requires_a_usable_keytab(
    client: Client, provider: GenericProvider, kdc: KDC, keytab_state: str, authenticates: bool
):
    """
    :title: Authentication requires a usable keytab when krb5_validate is true

    :setup:
        1. Create user "user1" and its Kerberos principal
        2. Configure SSSD with krb5_validate = true and the host keytab in the given state
        3. Start SSSD
    :steps:
        1. Resolve user1
        2. Log in as user1 over SSH
        3. Inspect krb5_child.log for the TGT verification outcome
    :expectedresults:
        1. User is resolvable
        2. Login succeeds only when the keytab can decrypt the service ticket
        3. krb5_child.log records verification success, keytab read failure, or
           verification failure against the expected principal
    :customerscenario: True
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    keytab = client.sssd.domain["ldap_krb5_keytab"]
    expected_princ = _prepare_keytab_state(client, kdc, keytab, keytab_state)

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_validate"] = "true"
    client.sssd.domain["krb5_keytab"] = keytab
    client.sssd.clear(db=False, memcache=False, logs=True)
    client.sssd.start()

    assert client.tools.id("user1"), "User user1 is not resolvable!"

    result = client.auth.ssh.password("user1", "Secret123")
    log = client.fs.read(KRB5_CHILD_LOG)

    if authenticates:
        assert result, f"Authentication failed with krb5_validate = true and {keytab_state} keytab!"
        assert f"TGT verified using key for [{expected_princ}]" in log
    else:
        assert not result, f"Authentication succeeded with krb5_validate = true and {keytab_state} keytab!"
        assert "TGT verified using key for" not in log
        if expected_princ is None:
            assert "is not readable" in log, f"Expected keytab read failure in log: {log[-300:]}!"
        else:
            assert f"TGT failed verification using key for [{expected_princ}]" in log


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.parametrize(
    "validate, keytab_state",
    [
        ("false", "missing"),
        ("false", "stale_kvno"),
        ("false", "wrong_key"),
        (None, "missing"),
    ],
)
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__krb5_validate_false_ignores_unusable_keytab(
    client: Client, provider: GenericProvider, kdc: KDC, validate: str | None, keytab_state: str
):
    """
    :title: Authentication succeeds without TGT validation when krb5_validate is false or unset

    :setup:
        1. Create user "user1" and its Kerberos principal
        2. Put the configured keytab into a missing, stale-KVNO, or wrong-key state
        3. Configure SSSD with krb5_validate = false (or omitted for the krb5 default)
        4. Start SSSD
    :steps:
        1. Resolve user1
        2. Log in as user1 over SSH
        3. Read krb5_child.log
    :expectedresults:
        1. User is resolvable
        2. Login succeeds despite the unusable keytab
        3. krb5_child.log shows no TGT validation attempt
    :customerscenario: True
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    keytab = client.sssd.domain["ldap_krb5_keytab"]
    _prepare_keytab_state(client, kdc, keytab, keytab_state)

    client.sssd.common.krb5_auth(kdc)
    if validate is not None:
        client.sssd.domain["krb5_validate"] = validate
    client.sssd.domain["krb5_keytab"] = keytab
    client.sssd.clear(db=False, memcache=False, logs=True)
    client.sssd.start()

    assert client.tools.id("user1"), "User user1 is not resolvable!"
    assert client.auth.ssh.password(
        "user1", "Secret123"
    ), f"Authentication failed with krb5_validate={validate!r} and {keytab_state} keytab!"

    log = client.fs.read(KRB5_CHILD_LOG)
    assert "TGT verified using key for" not in log
    assert "TGT failed verification using key for" not in log


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__realm_match_is_preferred_over_an_earlier_wrong_realm_entry(
    client: Client, provider: GenericProvider, kdc: KDC
):
    """
    :title: Validation stops at the first keytab entry matching the realm of the credential

    :setup:
        1. Create user "user1" and its Kerberos principal
        2. Build a keytab ordered as:
           [leading wrong-realm entry, valid host entries, trailing bogus same-realm entry, trailing wrong-realm entry]
        3. Configure SSSD with krb5_validate = true
        4. Start SSSD
    :steps:
        1. Resolve user1
        2. Log in as user1 over SSH
        3. Read the krb5_child log
    :expectedresults:
        1. User is resolvable
        2. Login succeeds
        3. Log confirms the first matching-realm host principal verified the TGT
           and neither trailing entry was used
    :customerscenario: False
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    keytab = client.sssd.domain["ldap_krb5_keytab"]
    stage1_kt = "/tmp/sssd-test-realm-match-stage1.keytab"
    trailing_out_kt = "/tmp/sssd-test-realm-match-trailing-out.keytab"
    trailing_kt = "/tmp/sssd-test-realm-match-trailing.keytab"
    merged_kt = "/tmp/sssd-test-realm-match-merged.keytab"

    for path in (keytab, stage1_kt, trailing_out_kt, trailing_kt, merged_kt):
        client.fs.backup(path)

    leading_wrong = f"nfs/{client.host.hostname}@LEADING.{OTHER_REALM}"
    trailing_same_realm_bogus = f"bogus/{client.host.hostname}@{kdc.realm}"
    trailing_wrong = f"cifs/{client.host.hostname}@TRAILING.{OTHER_REALM}"
    valid_host_princ = f"host/{client.host.hostname}@{kdc.realm}"

    # Stage 1: [leading wrong-realm entry, valid host entries]
    client.auth.kerberos().ktutil_create_mixed_keytab(
        wrong_principal=leading_wrong,
        valid_keytab=keytab,
        output_keytab=stage1_kt,
        install_as=keytab,
    )
    # Stage 2: [trailing bogus same-realm entry, trailing wrong-realm entry]
    client.auth.kerberos().ktutil_create_mixed_keytab(
        wrong_principal=[trailing_same_realm_bogus, trailing_wrong],
        valid_keytab=None,
        output_keytab=trailing_out_kt,
        install_as=trailing_kt,
    )
    # Merge Stage 1 + Stage 2 so the trailing entries sit after the valid host entries
    client.host.conn.run(
        f"printf '%s\\n' 'rkt {keytab}' 'rkt {trailing_kt}' 'wkt {merged_kt}' 'q' | ktutil && "
        f"install -m 600 -o root -g root {merged_kt} {keytab} && "
        f"restorecon -F {keytab}"
    )

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_validate"] = "true"
    client.sssd.domain["krb5_keytab"] = keytab
    client.sssd.clear(db=False, memcache=False, logs=True)
    client.sssd.start()

    assert client.tools.id("user1"), "User user1 is not resolvable!"
    assert client.auth.ssh.password("user1", "Secret123"), "Authentication failed for user1!"

    log = client.fs.read(KRB5_CHILD_LOG)
    assert "Found keytab entry with the realm of the credential" in log, "Realm matching entry was not selected!"
    assert "Using the last entry" not in log
    assert f"TGT verified using key for [{valid_host_princ}]" in log
    assert trailing_same_realm_bogus not in log
    assert trailing_wrong not in log


@pytest.mark.importance("high")
@pytest.mark.authentication
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
def test_ldap_krb5__last_entry_is_used_when_no_realm_matches(client: Client, provider: GenericProvider, kdc: KDC):
    """
    :title: Validation falls back to the last keytab entry when no realm matches

    :setup:
        1. Create user "user1" and its Kerberos principal
        2. Build a keytab with two wrong realm entries
        3. Configure SSSD with krb5_validate = true
        4. Start SSSD
    :steps:
        1. Resolve user1
        2. Try to log in as user1 over SSH
        3. Read the krb5_child log
    :expectedresults:
        1. User is resolvable
        2. Login fails
        3. Log reports that the last entry was selected and TGT verification failed against it
    :customerscenario: False
    """
    provider.user("user1").add()
    kdc.principal("user1").add()

    keytab = client.sssd.domain["ldap_krb5_keytab"]
    output_kt = "/tmp/sssd-test-last-entry.keytab"
    first_wrong = f"nfs/{client.host.hostname}@FIRST.{OTHER_REALM}"
    last_wrong = f"host/{client.host.hostname}@LAST.{OTHER_REALM}"

    client.fs.backup(keytab)
    client.fs.backup(output_kt)

    client.auth.kerberos().ktutil_create_mixed_keytab(
        wrong_principal=[first_wrong, last_wrong],
        valid_keytab=None,
        output_keytab=output_kt,
        install_as=keytab,
    )

    client.sssd.common.krb5_auth(kdc)
    client.sssd.domain["krb5_validate"] = "true"
    client.sssd.domain["krb5_keytab"] = keytab
    client.sssd.clear(db=False, memcache=False, logs=True)
    client.sssd.start()

    assert client.tools.id("user1"), "User user1 is not resolvable!"

    assert not client.auth.ssh.password(
        "user1", "Secret123"
    ), "Authentication succeeded for user1 with an unusable keytab!"

    log = client.fs.read(KRB5_CHILD_LOG)
    assert "Found keytab entry with the realm of the credential" not in log
    assert "Using the last entry" in log, "SSSD did not fall back to the last keytab entry!"
    assert f"TGT failed verification using key for [{last_wrong}]" in log
    assert first_wrong not in log
