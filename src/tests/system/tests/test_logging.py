"""
SSSD Logging Tests.

client.sssd.start(debug_level=None), means no configuration. It is the same
as if the parameter is omitted from 'sssd.conf'.

The default debug level 2.
It is handled and reported as a bitmask.
See: https://github.com/SSSD/sssd/blob/77fc6ff1d83f1d8e20f519df7194a95d0abf7491/src/util/debug.h#L101


:requirement: SSSD - Default debug level
"""

from __future__ import annotations

import re
import time

import pytest
from sssd_test_framework.markers import require_sssd_version
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericProvider
from sssd_test_framework.roles.kdc import KDC
from sssd_test_framework.roles.ldap import LDAP
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.Client)
def test_logging__default_debug_level(client: Client):
    """
    :title: Default log level 0x0070 is written to logs
    :setup:
        1. Configure SSSD for local system authentication
        2. Clear logs and start SSSD with default debug level
    :steps:
        1. Check log files
    :expectedresults:
        1. Logs messages contain default debug level 0x0070
    :customerscenario: False
    """
    client.sssd.common.local()
    client.sssd.clear(logs=True)
    client.sssd.start(debug_level=None)

    log_files = [
        client.sssd.logs.monitor,
        client.sssd.logs.domain(),
        client.sssd.logs.nss,
        client.sssd.logs.pam,
    ]
    for file in log_files:
        log_str = client.fs.read(file)
        assert "level = 0x0070" in log_str, "Logs should contain debug_level = 0x0070!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.Client)
def test_logging__debug_level_is_written_to_logs(client: Client):
    """
    :title: Domain log level from configuration is honored
    :setup:
        1. Configure SSSD for local system authentication
        2. Clear logs and start SSSD with debug level 9
    :steps:
        1. Check log files
    :expectedresults:
        1. Logs messages contain expected debug level 0x2f7f0
    :customerscenario: False
    """
    client.sssd.common.local()
    client.sssd.domain["debug_level"] = "9"
    client.sssd.clear(logs=True)
    client.sssd.start(debug_level=None)
    log_str = client.fs.read(client.sssd.logs.domain())

    assert "level = 0x2f7f0" in log_str, "Logs should contain debug level = 0x2f7f0!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.Client)
def test_logging__change_debug_level_during_runtime(client: Client):
    """
    :title: Domain log level set in runtime is honored
    :setup:
        1. Configure SSSD for local system authentication
        2. Clear logs and start SSSD with default level
    :steps:
        1. Check log file
        2. Change domain debug level in runtime using sssctl debug-level
        3. Check log file again
    :expectedresults:
        1. Logs messages contain default debug level 0x0070
        2. Debug level change command succeeds
        3. sssctl debug-level output contains default debug level 0x2f7f0
    :customerscenario: False
    """
    client.sssd.common.local()
    client.sssd.clear(logs=True)
    client.sssd.start(debug_level=None)

    log_str = client.fs.read(client.sssd.logs.domain())
    sssctl_set = client.host.conn.run("sssctl debug-level --domain local 9")
    sssctl_get = client.host.conn.run("sssctl debug-level --domain local")

    assert "level = 0x0070" in log_str, "Logs should contain debug level = 0x0070!"
    assert sssctl_set.rc == 0, "'sssctl debug-level' command failed!"
    assert sssctl_get.rc == 0, "'sssctl debug-level' command failed!"
    assert "0x2f7f0" in sssctl_get.stdout, "sssctl debug-level output should contain 0x2f7f0!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.skip(reason="There are some error messages that need to have log level increased.")
def test_logging__user_logins_are_not_written_to_logs(client: Client, provider: GenericProvider):
    """
    :title: Default debug level does not log user logins
    :setup:
        1. Create user
        2. Configure SSSD for system authentication
        3. Clear cache and logs and start SSSD with default debug level
    :steps:
        1. Store current logs and authenticate as a user
        2. Compare stored logs with the current ones
    :expectedresults:
        1. Login was successful
        2. The login event did not generate any new log lines
    :customerscenario: False
    """
    # IPA
    # [ssh] [cache_req_common_process_dp_reply] (0x3f7c0): [CID#1] CR #0:
    #  Data Provider Error: 3, 22, Invalid argument
    # ldap
    # [ssh] [cache_req_common_process_dp_reply] (0x3f7c0): [CID#1] CR #0:
    #  Data Provider Error: 3, 22, Invalid argument
    # samba
    # [ssh] [cache_req_common_process_dp_reply] (0x3f7c0): [CID#1] CR #0:
    # Could not get account info [1432158215]: DP target is not configured
    # AD
    # [ssh] [cache_req_common_process_dp_reply] (0x3f7c0): [CID#1] CR #0:
    #  Could not get account info [1432158215]: DP target is not configured
    provider.user("user1").add(password="Secret123")
    client.sssd.domain["fallback_homedir"] = "/home/%%u"
    client.sssd.sssd["services"] = "nss, pam, ssh"
    client.sssd.clear(logs=True, config=False)
    client.sssd.start(debug_level=None)
    time.sleep(30)

    client.fs.copy("/var/log/sssd", "/tmp/copy")
    assert client.auth.parametrize("ssh").password("user1", "Secret123"), "User failed login!"
    assert not client.host.conn.run("diff /var/log/sssd /tmp/copy").stdout, "Debug messages were generated!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.Client)
def test_logging__local_user_logins_are_not_written_to_log(client: Client):
    """
    :title: Default debug level does not log local user logins
    :setup:
        1. Create a local user
        2. Configure SSSD for local system authentication
        3. Clear cache and logs and start SSSD with default debug level
    :steps:
        1. Store current logs and authenticate as a local user
        2. Compare stored logs with the current ones
    :expectedresults:
        1. Login was successful
        2. Before event did not generate any new logs lines
    :customerscenario: False
    """

    client.local.user("user1").add()
    client.sssd.common.local()
    client.sssd.default_domain = "local"
    client.sssd.domain["fallback_homedir"] = "/home/%%u"

    client.sssd.clear(logs=True, config=False)
    client.sssd.start(debug_level=None)

    client.fs.copy("/var/log/sssd", "/tmp/copy")
    assert client.auth.ssh.password("user1", "Secret123"), "Login failed!"
    assert not client.host.conn.run("diff /var/log/sssd /tmp/copy").stdout, "Debug messages were generated!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.Client)
def test_logging__domain_configuration_errors(client: Client):
    """
    :title: Default debug_level logs domain configuration errors
    :setup:
        1. Configure SSSD with an invalid domain
    :steps:
        1. Start SSSD with default debug level
        2. Check logs
    :expectedresults:
        1. SSSD failed to start
        2. Logs contain the error message
    :customerscenario: False
    """
    client.sssd.sssd["domains"] = "non_existing_domain"

    assert client.sssd.start(debug_level=None, raise_on_error=False).rc != 0, "SSSD erroneously started!"
    assert "No properly configured domains, fatal error!" in client.fs.read(
        client.sssd.logs.monitor
    ), "Domain is configured!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.LDAP)
def test_logging__dns_resolution_issue_in_logs(client: Client):
    """
    :title: Default debug_level logs backend dns resolution issue
    :setup:
        1. Configure SSSD with an invalid uri
        2. Enable infopipe responder
        3. Start SSSD with default debug level

    :steps:
        1. Check default domain status until LDAP is not connected
        2. Check logs
    :expectedresults:
        1. SSSD is not connected
        2. Logs contain the DNS name resolution error message
    :customerscenario: False
    """
    client.sssd.domain["ldap_uri"] = "ldap://typo.invalid"
    client.sssd.enable_responder("ifp")
    client.sssd.start(debug_level=None, raise_on_error=False)
    if not client.sssd.default_domain:
        client.sssd.default_domain = "ldap.test"

    # domain_status triggers the async LDAP connect/DNS resolve; wait until it
    # completes so the failure is present in the domain log (startup alone is racy).
    # Default dns_resolver_timeout is 6s, so ~10s is enough (10 × 1s).
    result = None
    for _ in range(10):
        result = client.sssctl.domain_status(client.sssd.default_domain)
        if result is not None and "LDAP: not connected" in result.stdout:
            break
        time.sleep(1)
    else:
        pytest.fail("Could not get domain status or LDAP is still connected!")

    logs = client.fs.read(client.sssd.logs.domain())
    assert (
        "Failed to resolve server 'typo.invalid': Domain name not found" in logs
    ), "'Domain name not found' error message is not in logs!"
    assert "LDAP: not connected" in result.stdout, "LDAP is connected!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.LDAP)
def test_logging__offline_errors_are_written_to_logs_and_syslog(client: Client, ldap: LDAP):
    """
    :title: Default debug_level logs offline errors also to syslog
    :setup:
        1. Configure SSSD with ifp responder and LDAP backend
        2. Reduce ldap_network_timeout to 1 second
        3. Block LDAP access using firewall
        4. Start SSSD with default debug level
    :steps:
        1. Check default domain status
        2. Check domain log
        3. Check syslog/journal
    :expectedresults:
        1. SSSD is not connected
        2. Logs contain connection/timeout errors
        3. Syslog contains the offline message
    :customerscenario: False
    """
    client.sssd.stop()
    client.firewall.outbound.reject_host(ldap)
    client.sssd.domain["ldap_network_timeout"] = "1"
    client.sssd.enable_responder("ifp")
    client.sssd.start(debug_level=None, raise_on_error=False)
    if not client.sssd.default_domain:
        client.sssd.default_domain = "ldap.test"

    for _ in range(1, 50):
        result = client.sssctl.domain_status(client.sssd.default_domain)
        if result is not None and "Online status: Offline" in result.stdout:
            break
        time.sleep(2)
    else:
        pytest.fail("Could not get domain status or sssd is not offline!")

    logs = client.fs.read(client.sssd.logs.domain())
    assert "Failed to connect, going offline" in logs, "Offline error message is not in domain log!"
    assert (
        "No available servers for service 'LDAP'" in logs
    ), "'No available servers for service' error message is not in logs!"
    assert "Connection timed out [ldap_network_timeout]" in logs, (
        "'Connection timed out [ldap_network_timeout]' error message " "is not in logs!"
    )

    for _ in range(1, 50):
        log = client.journald.journalctl(grep="Backend is offline", unit="sssd")
        if log.rc == 0:
            break
        time.sleep(2)
    else:
        pytest.fail("Offline error message is not in syslog!")


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.ticket(bz=[1115508, 1460724])
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_logging__sssd_processes_send_logs_to_journald_with_distinct_identifiers(
    client: Client, provider: GenericProvider
):
    """
    :title: SSSD processes send debug logs to journald under their own distinct SYSLOG_IDENTIFIER
    :setup:
        1. Create user "user1" in the provider
        2. Set ``DEBUG_LOGGER=--logger=journald`` in ``/etc/sysconfig/sssd``
        3. Set ``debug_level = 9`` on the domain to guarantee log output
        4. Start SSSD
    :steps:
        1. Look up "user1" via getent to trigger NSS and backend activity
        2. Query journald for sssd_nss, sssd_be and sssd_pam syslog identifiers
        3. Verify each returned JSON entry carries the correct SYSLOG_IDENTIFIER field
    :expectedresults:
        1. User lookup succeeds
        2. Journal contains entries from all identifiers
        3. Every JSON entry for identifier X has ``"SYSLOG_IDENTIFIER": "X"``
    :customerscenario: False
    """
    provider.user("user1").add(password="Secret123")
    client.fs.backup("/etc/sysconfig/sssd")
    client.fs.write("/etc/sysconfig/sssd", "DEBUG_LOGGER=--logger=journald")
    client.sssd.domain["debug_level"] = "9"
    client.sssd.start()

    assert client.tools.getent.passwd("user1"), "User lookup failed!"

    for identifier in ("sssd_nss", "sssd_be", "sssd_pam"):
        result = client.journald.journalctl(identifier=identifier, output="json")
        assert (
            result.rc == 0 and result.stdout.strip()
        ), f"No journald entries found with SYSLOG_IDENTIFIER={identifier}!"
        pattern = re.compile(r'"SYSLOG_IDENTIFIER"\s*:\s*"' + re.escape(identifier) + r'"')
        assert pattern.search(result.stdout), f"SYSLOG_IDENTIFIER={identifier!r} not found in JSON journal output!"


@pytest.mark.integration
@pytest.mark.importance("low")
@pytest.mark.ticket(bz=2372533)
@pytest.mark.topology(KnownTopology.Client)
@pytest.mark.require(
    require_sssd_version("2.14.0", distro_shortnames=None),
    "Needs sssd >= 2.14.0 with the logrotate policy signaling SSSD via systemd (bz 2372533)",
)
def test_logging__logrotate_policy_signals_sssd_via_systemd(client: Client):
    """
    :title: Logrotate policy signals SSSD services through systemd
    :description:
        SSSD built with systemd support must ask systemd to deliver SIGHUP to the
        monitor and to the KCM responder instead of using the PID file and pkill.
    :setup:
        1. Read the installed logrotate policy
    :steps:
        1. Check that the policy selects the systemd path
        2. Check that the postrotate script uses systemctl to signal SSSD services
    :expectedresults:
        1. The policy contains SYSTEMD="yes"
        2. The postrotate script signals sssd.service and sssd-kcm.service with systemctl kill
    :customerscenario: False
    """
    policy = client.fs.read("/etc/logrotate.d/sssd")

    assert 'SYSTEMD="yes"' in policy, "Logrotate policy does not select the systemd path!"
    assert (
        "systemctl kill --signal=HUP --kill-whom=main sssd.service sssd-kcm.service" in policy
    ), "Logrotate policy does not signal SSSD services with 'systemctl kill'!"


@pytest.mark.integration
@pytest.mark.importance("medium")
@pytest.mark.ticket(bz=2372533)
@pytest.mark.topology(KnownTopology.Client)
@pytest.mark.require(
    require_sssd_version("2.14.0", distro_shortnames=None),
    "Needs sssd >= 2.14.0 with the logrotate policy signaling SSSD via systemd (bz 2372533)",
)
def test_logging__logrotate_reopens_logs_and_sssd_keeps_running(client: Client):
    """
    :title: Log rotation reopens SSSD logs and SSSD keeps running
    :setup:
        1. Create local user "user1"
        2. Configure SSSD for local system authentication
        3. Clear logs and start SSSD
    :steps:
        1. Force log rotation using the installed SSSD logrotate policy
        2. Check the rotated monitor log for the SIGHUP message
        3. Check that SSSD created fresh log files
        4. Authenticate as "user1" over SSH
        5. Check that SSSD is running and the fresh logs received new messages
    :expectedresults:
        1. Log rotation succeeds
        2. The monitor received SIGHUP
        3. Fresh log files are created
        4. Authentication is successful
        5. SSSD is running and new messages are written to the fresh log files
    :customerscenario: False
    """
    if not client.fs.exists("/usr/bin/logrotate"):
        pytest.skip("logrotate is not available, skipping test")

    client.local.user("user1").add(password="Secret123")
    client.sssd.common.local()
    client.sssd.domain["fallback_homedir"] = "/home/%%u"
    client.sssd.clear(logs=True)
    client.sssd.start()

    rotation = client.host.conn.run("logrotate -f /etc/logrotate.d/sssd")
    assert rotation.rc == 0, f"Forced log rotation failed: {rotation.stderr}"

    rotated = client.fs.read(f"{client.sssd.logs.monitor}.1")
    assert "Received SIGHUP. Rotating logfiles." in rotated, "Monitor did not receive SIGHUP!"

    for log in (client.sssd.logs.monitor, client.sssd.logs.nss, client.sssd.logs.pam, client.sssd.logs.domain()):
        for _ in range(10):
            if client.host.conn.run(f"test -f {log}", raise_on_error=False).rc == 0:
                break
            time.sleep(1)
        else:
            pytest.fail(f"Fresh log file '{log}' was not created after log rotation!")

    assert client.sssd.svc.is_active("sssd"), "SSSD is not running after log rotation!"
    assert client.auth.ssh.password("user1", "Secret123"), "User failed to login after log rotation!"
    assert "user1" in client.fs.read(client.sssd.logs.pam), "No new messages in the fresh PAM log!"


@pytest.mark.integration
@pytest.mark.importance("medium")
@pytest.mark.ticket(bz=2372533)
@pytest.mark.topology(KnownTopology.Client)
@pytest.mark.require(
    require_sssd_version("2.14.0", distro_shortnames=None),
    "Needs sssd >= 2.14.0 with the logrotate policy signaling SSSD via systemd (bz 2372533)",
)
def test_logging__logrotate_signals_kcm_and_reopens_its_log(client: Client, kdc: KDC):
    """
    :title: Log rotation signals the KCM responder and its log is reopened
    :setup:
        1. Add Kerberos principal "user1" and local user "user1"
        2. Configure SSSD with the KCM responder
        3. Clear logs, start SSSD and acquire a Kerberos ticket as "user1"
    :steps:
        1. Force log rotation using the installed SSSD logrotate policy
        2. Check the rotated KCM log for the SIGHUP message
        3. Check that the KCM responder created a fresh log file
        4. Acquire a new Kerberos ticket as "user1"
    :expectedresults:
        1. Log rotation succeeds
        2. The KCM responder received SIGHUP
        3. A fresh KCM log file is created
        4. The KCM responder is running and the ticket is acquired
    :customerscenario: False
    """
    if not client.fs.exists("/usr/bin/logrotate"):
        pytest.skip("logrotate is not available, skipping test")

    kdc.principal("user1").add(password="Secret123")
    client.local.user("user1").add(password="Secret123")
    client.sssd.common.kcm(kdc)
    client.sssd.clear(logs=True)
    client.sssd.start()

    with client.ssh("user1", "Secret123") as ssh:
        with client.auth.kerberos(ssh) as krb:
            assert krb.kinit("user1", password="Secret123").rc == 0, "kinit failed!"

    assert client.sssd.svc.is_active("sssd-kcm.service"), "KCM responder is not running!"

    rotation = client.host.conn.run("logrotate -f /etc/logrotate.d/sssd")
    assert rotation.rc == 0, f"Forced log rotation failed: {rotation.stderr}"

    kcm_log = client.sssd.logs.kcm
    rotated = client.fs.read(f"{kcm_log}.1")
    assert "Received SIGHUP. Rotating logfiles." in rotated, "KCM responder did not receive SIGHUP!"

    for _ in range(10):
        if client.host.conn.run(f"test -f {kcm_log}", raise_on_error=False).rc == 0:
            break
        time.sleep(1)
    else:
        pytest.fail(f"Fresh log file '{kcm_log}' was not created after log rotation!")

    assert client.sssd.svc.is_active("sssd-kcm.service"), "KCM responder is not running after log rotation!"

    with client.ssh("user1", "Secret123") as ssh:
        with client.auth.kerberos(ssh) as krb:
            assert krb.kinit("user1", password="Secret123").rc == 0, "kinit failed after log rotation!"
