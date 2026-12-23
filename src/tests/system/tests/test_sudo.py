"""
SUDO Responder Tests.

:requirement: sudo
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta

import pytest
from sssd_test_framework.markers import require_sssd_version
from sssd_test_framework.roles.ad import AD
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericADProvider, GenericProvider
from sssd_test_framework.roles.ldap import LDAP
from sssd_test_framework.roles.samba import Samba
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.parametrize("sssd_service_user", ("root", "sssd"))
@pytest.mark.require(
    lambda client, sssd_service_user: ((sssd_service_user == "root") or client.features["non-privileged"]),
    "SSSD was built without support for running under non-root",
)
def test_sudo__user_allowed(client: Client, provider: GenericProvider, sssd_service_user: str):
    """
    :title: One user is allowed to run command, other user is not
    :setup:
        1. Create user "user-1"
        2. Create user "user-2"
        3. Create sudorule to allow "user-1" run "/bin/ls on all hosts
        4. Enable SSSD sudo responder
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
        2. Run "sudo /bin/ls root" as user-1
        3. List sudo rules for "user-2"
        4. Run "sudo /bin/ls root" as user-2
    :expectedresults:
        1. User is able to run /bin/ls as root
        2. Command is successful
        3. User is not able to run /bin/ls as root
        4. Command failed
    :customerscenario: False
    """
    u = provider.user("user-1").add()
    provider.user("user-2").add()
    provider.sudorule("test").add(user=u, host="ALL", command="/bin/ls")

    client.sssd.common.sudo()
    client.sssd.start(service_user=sssd_service_user)

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(root) /bin/ls"]), "Sudo list failed!"
    assert client.auth.sudo.run("user-1", "Secret123", command="/bin/ls /root"), "Sudo command failed!"

    assert not client.auth.sudo.list("user-2", "Secret123"), "Sudo list successful!"
    assert not client.auth.sudo.run("user-2", "Secret123", command="/bin/ls /root"), "Sudo command successful!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.topology(KnownTopology.Samba)
def test_sudo__duplicate_sudo_user(client: Client, provider: GenericProvider):
    """
    :title: User is mentioned twice in sudoUser attribute, once with shortname and once with fully qualified name
    :setup:
        1. Create users "user-1", "user-2", "user-3", "user-4"
        3. Create sudorule to allow "user-1", "user-2", "user-2@test", "user-3" run "/bin/ls on all hosts
        4. Enable SSSD sudo responder
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1", "user-2", "user-3"
        2. Run "sudo /bin/ls root" as "user-1", "user-2", "user-3"
        3. List sudo rules for "user-4"
        4. Run "sudo /bin/ls root" as "user-4"
    :expectedresults:
        1. User is able to run /bin/ls as root
        2. Command is successful
        3. User is not able to run /bin/ls as root
        4. Command failed
    :customerscenario: False

    Note: This test can not run on IPA since it will not allow this case to happen.
    """
    provider.user("user-1").add()
    provider.user("user-2").add()
    provider.user("user-3").add()
    provider.user("user-4").add()
    provider.sudorule("test").add(
        user=["user-1", "user-2", f"user-2@{client.sssd.default_domain}", "user-3"], host="ALL", command="/bin/ls"
    )

    client.sssd.common.sudo()
    client.sssd.start()

    # Try several users to make sure we don't mangle the list
    for user in ["user-1", "user-2", "user-3"]:
        assert client.auth.sudo.list(user, "Secret123", expected=["(root) /bin/ls"]), "Sudo list failed!"
        assert client.auth.sudo.run(user, "Secret123", command="/bin/ls /root"), "sudo command failed!"

    assert not client.auth.sudo.list("user-4", "Secret123"), "Sudo list successful!"
    assert not client.auth.sudo.run("user-4", "Secret123", command="/bin/ls /root"), "Sudo command successful!"


@pytest.mark.importance("critical")
@pytest.mark.ticket(bz=1380436, gh=4236)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
def test_sudo__case_sensitive_false(client: Client, provider: GenericProvider):
    """
    :title: Sudo rules work correctly for case-insensitive domains
    :setup:
        1. Create user "USER-1"
        2. Create sudorule to allow "user-1" run "/bin/ls on all hosts
        3. Create sudorule to allow "USER-1" run "/bin/cat on all hosts
        4. Enable SSSD sudo responder
        5. Set "case_sensitive" to "false"
        6. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
        2. Run "sudo /bin/ls root" as user-1
        3. Run "sudo /bin/cat /root/test" as user-1
        4. List sudo rules for "USER-1"
        5. Run "sudo /bin/ls root" as USER-1
        6. Run "sudo /bin/cat /root/test" as USER-1
    :expectedresults:
        1. User is able to run /bin/ls and /bin/cat as root
        2. Command is successful
        3. Command is successful
        4. User is able to run /bin/ls and /bin/cat as root
        5. Command is successful
        6. Command is successful
    :customerscenario: False
    """
    provider.user("USER-1").add()
    provider.sudorule("lowercase").add(user="user-1", host="ALL", command="/bin/ls")
    provider.sudorule("uppsercase").add(user="USER-1", host="ALL", command="/bin/cat")
    client.fs.write("/root/test", "test")

    client.sssd.common.sudo()
    client.sssd.domain["case_sensitive"] = "false"
    client.sssd.start()

    assert client.auth.sudo.list(
        "user-1", "Secret123", expected=["(root) /bin/ls", "(root) /bin/cat"]
    ), "Sudo list failed!"
    assert client.auth.sudo.run("user-1", "Secret123", command="/bin/ls /root"), "Sudo command failed!"
    assert client.auth.sudo.run("user-1", "Secret123", command="/bin/cat /root/test"), "Sudo command failed!"

    assert client.auth.sudo.list(
        "USER-1", "Secret123", expected=["(root) /bin/ls", "(root) /bin/cat"]
    ), "Sudo list failed!"
    assert client.auth.sudo.run("USER-1", "Secret123", command="/bin/ls /root"), "Sudo command failed!"
    assert client.auth.sudo.run("USER-1", "Secret123", command="/bin/cat /root/test"), "Sudo command failed!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.parametrize("sssd_service_user", ("root", "sssd"))
@pytest.mark.require(
    lambda client, sssd_service_user: ((sssd_service_user == "root") or client.features["non-privileged"]),
    "SSSD was built without support for running under non-root",
)
def test_sudo__rules_refresh(client: Client, provider: GenericProvider, sssd_service_user: str):
    """
    :title: Sudo rules refresh works
    :setup:
        1. Create user "user-1"
        2. Create sudorule to allow "user-1" run "/bin/ls on all hosts
        3. Enable SSSD sudo responder
        4. Set "entry_cache_sudo_timeout" to "2"
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
        2. Modify the rule to allow only "/bin/less" command
        3. Wait until the cached rule is expired (3 seconds)
        4. List sudo rules for "user-1"
    :expectedresults:
        1. User is able to run only /bin/ls
        2. Rule was modified
        3. Time passed
        4. User is able to run only /bin/less
    :customerscenario: False
    """
    u = provider.user("user-1").add()
    r = provider.sudorule("test").add(user=u, host="ALL", command="/bin/ls")

    client.sssd.common.sudo()
    client.sssd.domain["entry_cache_sudo_timeout"] = "2"
    client.sssd.start(service_user=sssd_service_user)

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(root) /bin/ls"]), "Sudo list failed!"
    r.modify(command="/bin/less")
    time.sleep(3)
    assert client.auth.sudo.list("user-1", "Secret123", expected=["(root) /bin/less"]), "Sudo command failed!"


@pytest.mark.importance("critical")
@pytest.mark.ticket(bz=1372440, gh=4236)
@pytest.mark.contains_workaround_for(gh=4483)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
def test_sudo__user_is_group(client: Client, provider: GenericProvider):
    """
    :title: POSIX groups can be set in sudoUser attribute
    :setup:
        1. Create user "user-1"
        2. Create group "group-1" with "user-1" as a member
        3. Create sudorule to allow "group-1" run "/bin/ls on all hosts
        4. Enable SSSD sudo responder
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
        2. Run "sudo /bin/ls" as "user-1"
    :expectedresults:
        1. User is able to run only /bin/ls
        2. Command is successful
    :customerscenario: False
    """
    u = provider.user("user-1").add()
    g = provider.group("group-1").add().add_member(u)
    provider.sudorule("test").add(user=g, host="ALL", command="/bin/ls")

    client.sssd.common.sudo()
    client.sssd.start()

    # Until https://github.com/SSSD/sssd/issues/4483 is resolved
    # Running 'id user-1' will resolve SIDs into group names
    if isinstance(provider, (AD, Samba)):
        client.tools.id("user-1")

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(root) /bin/ls"]), "Sudo list failed!"
    assert client.auth.sudo.run("user-1", "Secret123", command="/bin/ls /root"), "Sudo command failed!"


@pytest.mark.importance("critical")
@pytest.mark.ticket(bz=1826272, gh=5119)
@pytest.mark.topology(KnownTopologyGroup.AnyAD)
def test_sudo__user_is_nonposix_group(client: Client, provider: GenericADProvider):
    """
    :title: Non-POSIX groups can be set in sudoUser attribute
    :setup:
        1. Create user "user-1"
        2. Create group "group-1" with "user-1" as a member
        3. Create sudorule to allow "group-1" run "/bin/ls on all hosts
        4. Enable SSSD sudo responder
        5. Disable ldap_id_mapping
        6. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
        2. Run "sudo /bin/ls" as "user-1"
    :expectedresults:
        1. User is able to run only /bin/ls
        2. Command is successful
    :customerscenario: False
    """
    u = provider.user("user-1").add(uid=10001, gid=10001)
    g = provider.group("group-1").add().add_member(u)
    provider.sudorule("test").add(user=g, host="ALL", command="/bin/ls")

    client.sssd.common.sudo()
    client.sssd.domain["ldap_id_mapping"] = "false"
    client.sssd.start()

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(root) /bin/ls"]), "Sudo list failed!"
    assert client.auth.sudo.run("user-1", "Secret123", command="/bin/ls /root"), "Sudo command failed!"


@pytest.mark.importance("critical")
@pytest.mark.ticket(bz=1910131)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
def test_sudo__runasuser_shortname(client: Client, provider: GenericADProvider):
    """
    :title: sudoRunAsUser contains shortname
    :setup:
        1. Create user "user-1"
        2. Create user "user-2"
        3. Create sudorule to allow "user-1" run "/bin/ls on all hosts as "user-2" using shortname
        4. Enable SSSD sudo responder
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
    :expectedresults:
        1. User is able to run /bin/ls as "user-2"
    :customerscenario: True
    """
    u1 = provider.user("user-1").add()
    provider.user("user-2").add()
    provider.sudorule("test").add(user=u1, host="ALL", command="/bin/ls", runasuser="user-2")

    client.sssd.common.sudo()
    client.sssd.start()

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(user-2) /bin/ls"]), "Sudo list failed!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopology.AD)
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.topology(KnownTopology.Samba)
def test_sudo__runasuser_fqn(client: Client, provider: GenericProvider):
    """
    :title: sudoRunAsUser contains fully qualified name
    :setup:
        1. Create user "user-1"
        2. Create user "user-2"
        3. Create sudorule to allow "user-1" run "/bin/ls on all hosts as "user-2" using fully qualified name
        4. Enable SSSD sudo responder
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
    :expectedresults:
        1. User is able to run /bin/ls as "user-2"
    :customerscenario: False

    Note: This test can not run on IPA since it does not allow fully qualified name here.
    """
    u1 = provider.user("user-1").add()
    provider.user("user-2").add()
    provider.sudorule("test").add(
        user=u1, host="ALL", command="/bin/ls", runasuser=f"user-2@{client.sssd.default_domain}"
    )

    client.sssd.common.sudo()
    client.sssd.start()

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(user-2) /bin/ls"]), "Sudo list failed!"


@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.LDAP)
def test_sudo__sudonotbefore_shorttime(client: Client, provider: LDAP):
    """
    :title: sudoNotBefore and sudoNotAfter do not require minutes and seconds
    :description: Test that sudoNotBefore and sudoNotAfter works even without minutes and seconds specifier.
    :setup:
        1. Create user "user-1"
        2. Create sudorule to allow "user-1" run "/bin/ls on all hosts within given time in %Y%m%d%H format
        3. Enable SSSD sudo responder
        4. Set "sudo_timed" to "true"
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
    :expectedresults:
        1. User is able to run /bin/ls within given time
    :customerscenario: False

    Note: IPA does not support these attributes and AD/Samba time schema
    requires minutes and seconds to be set. Therefor this test only applies to
    LDAP.
    """

    def shorttime(t: datetime) -> str:
        return t.strftime("%Y%m%d%H") + "Z"

    def fulltime(t: datetime) -> str:
        return t.strftime("%Y%m%d%H%M%S") + "Z"

    now = datetime.today().replace(minute=0, second=0, microsecond=0)
    notbefore = now - timedelta(days=1)
    notafter = now + timedelta(days=1)

    u = provider.user("user-1").add()
    provider.sudorule("test").add(
        user=u,
        host="ALL",
        command="/bin/ls",
        notbefore=shorttime(datetime.today() - timedelta(days=1)),
        notafter=shorttime(datetime.today() + timedelta(days=1)),
    )

    client.sssd.common.sudo()
    client.sssd.sudo["sudo_timed"] = "true"
    client.sssd.start()

    assert client.auth.sudo.list(
        "user-1",
        "Secret123",
        expected=[f"(root) NOTBEFORE={fulltime(notbefore)} NOTAFTER={fulltime(notafter)} /bin/ls"],
    ), "Sudo list failed!"


# This test is testing randomized values, therefore it is possible that
# the same refresh interval is generated multiple times (i.e. full refresh
# is always 4 seconds) and therefore the test fails. However, we want to check
# that random values are assigned so we must repeat the test in this case.
@pytest.mark.flaky(max_runs=5)
@pytest.mark.importance("low")
@pytest.mark.slow(seconds=15)
@pytest.mark.ticket(bz=1925514, gh=5609)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
def test_sudo__refresh_random_offset(client: Client):
    """
    :title: Random offset is applied to sudo full and smart refresh.
    :setup:
        1. Set ldap_sudo_full_refresh_interval to 2
        2. Set ldap_sudo_smart_refresh_interval to 1
        3. Set ldap_sudo_random_offset to 5
        4. Start SSSD
    :steps:
        1. Grep domain log to see when the full refresh was scheduled
        2. Grep domain log to see when the smart refresh was scheduled
    :expectedresults:
        1. It was scheduled to multiple random times
        2. It was scheduled to multiple random times
    :customerscenario: True
    """
    client.sssd.domain.update(
        ldap_sudo_full_refresh_interval="2",
        ldap_sudo_smart_refresh_interval="1",
        ldap_sudo_random_offset="5",
    )

    # Start SSSD and wait for few sudo updates to occur
    client.sssd.start()
    time.sleep(15)

    # Stop SSSD to ensure that all logs are written
    client.sssd.stop()

    log = client.fs.read(client.sssd.logs.domain())
    smart = set()
    full = set()
    for m in re.findall(r"Task \[SUDO (Smart|Full) Refresh\]: scheduling task (\d+) seconds", log):
        match m[0]:
            case "Smart":
                smart.add(m[1])
            case "Full":
                full.add(m[1])

    assert len(smart) > 1, "Smart refresh scheduling tasks is > 1!"
    assert len(full) > 1, "Full refresh scheduling tasks is > 1!"


@pytest.mark.importance("low")
@pytest.mark.slow(seconds=10)
@pytest.mark.ticket(bz=1925505, gh=5604)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.parametrize(["full_interval", "smart_interval"], [(2, 1), (3, 2)])
def test_sudo__prefer_full_refresh_over_smart_refresh(client: Client, full_interval: int, smart_interval: int):
    """
    :title: Sudo smart refresh does not occur at the same time as full refresh
    :setup:
        1. Set ldap_sudo_full_refresh_interval to @full_interval
        2. Set ldap_sudo_smart_refresh_interval to @smart_interval
        3. Set ldap_sudo_random_offset to 0
        4. Start SSSD
    :steps:
        1. Sleep for 10 seconds
        2. Grep domain log to see when the smart and full refresh happened
    :expectedresults:
        1. Time passed
        2. Smart refresh does not occur at the same time as full refresh
    :customerscenario: True
    """

    def is_task_start(task: str, line: str) -> bool:
        return f"Task [{task}]: executing task" in line

    def is_task_end(task: str, line: str) -> bool:
        return f"Task [{task}]: finished successfully" in line or f"Task [{task}]: failed" in line

    def is_smart_skipped(line: str) -> bool:
        return "Skipping smart refresh because there is ongoing full refresh." in line

    client.sssd.domain.update(
        ldap_sudo_full_refresh_interval=str(full_interval),
        ldap_sudo_smart_refresh_interval=str(smart_interval),
        ldap_sudo_random_offset="0",
    )
    client.sssd.start()
    time.sleep(10)
    log = client.fs.read(client.sssd.logs.domain())

    expect_skip = False
    inside_full = False
    is_skipped = False

    # Check that
    # - Either there is no smart refresh executed inside a full refresh
    # - Or the smart refresh was skipped
    for line in log.splitlines():
        if is_task_start("SUDO Full Refresh", line):
            inside_full = True

        if is_task_end("SUDO Full Refresh", line):
            inside_full = False

        if is_task_start("SUDO Smart Refresh", line):
            is_skipped = False
            if inside_full:
                expect_skip = True

        if is_task_end("SUDO Smart Refresh", line):
            assert not expect_skip or is_skipped, "Sudo refresh was not skipped!"
            is_skipped = False
            expect_skip = False

        if is_smart_skipped(line):
            is_skipped = True


@pytest.mark.importance("high")
@pytest.mark.ticket(bz=1294670, gh=3969)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.parametrize("sssd_service_user", ("root", "sssd"))
@pytest.mark.require(
    lambda client, sssd_service_user: ((sssd_service_user == "root") or client.features["non-privileged"]),
    "SSSD was built without support for running under non-root",
)
def test_sudo__local_users_negative_cache(client: Client, provider: LDAP, sssd_service_user: str):
    """
    :title: Sudo responder hits negative cache for local users
    :setup:
        1. Create local user "user-1"
        2. Add local rule to /etc/sudoers to allow all commands for "user-1"
        3. Enable sudo responder
        4. Set entry_negative_timeout to 0 to disable standard negative cache
        5. Start SSSD
    :steps:
        1. Authenticate as "user-1" over SSH
        2. Run "sudo /bin/ls /root"
        3. Start tcpdump to capture ldap packets and run "sudo /bin/ls /root" multiple times again
    :expectedresults:
        1. User is logged into the host
        2. Command is successful, user is stored in negative cache for local users
        3. No ldap packets for "user-1" user resolution are sent
    :customerscenario: True

    First sudo goes through SSSD to lookup up the user in LDAP, since it is not
    there and the user is local, it is stored in negative cache with very long
    expiration time. Subsequent sudo requests will hit the negative cache and no
    further lookup is performed.
    """
    client.local.user("user-1").add()
    client.fs.write("/etc/sudoers.d/test", "user-1 ALL=(ALL) NOPASSWD:ALL")

    client.sssd.common.sudo()
    client.sssd.nss.update(
        entry_negative_timeout="0",  # disable standard negative cache to make sure we hit the local user case
    )
    client.sssd.start(service_user=sssd_service_user)

    # Now there should be no query
    with client.ssh("user-1", "Secret123") as ssh:
        ssh.exec(["sudo", "/bin/ls", "/root"])

        with client.net.tcpdump("/tmp/sssd.pcap", ["-s0", "host", provider.host.hostname]):
            ssh.exec(["sudo", "/bin/ls", "/root"])
            ssh.exec(["sudo", "/bin/ls", "/root"])

    result = client.net.tshark(["-r", "/tmp/sssd.pcap", "-V", "-2", "-R", "ldap.filter"])
    assert "uid=user-1" not in result.stdout, "Packets sent when resolving user!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
def test_sudo__defaults_set_no_auth_and_sudorule_has_auth_undefined(client: Client, provider: GenericProvider):
    """
    :title: Defaults sudo entry set !authentication and a sudo rule with undefined authentication
    :setup:
        1. Create user "user-1"
        2. Create an entry in cn=sudoers container defaults with option '!authenticate'
        3. Create a sudorule named allow-user-1 to allow user-1 to run all commands on all hosts, keep
           authentication option unset
        4. Enable SSSD sudo responder
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
        2. Run "sudo /bin/ls root" as user-1
    :expectedresults:
        1. User is able to run sudo commands on client with password authentication
        2. Command is successful without password authentication
    :customerscenario: False
    """
    provider.user("user-1").add()
    provider.sudorule("defaults").add(option="!authenticate")
    provider.sudorule("allow-user-1").add(user="user-1", host="ALL", command="ALL")

    client.sssd.common.sudo()
    client.sssd.start()

    assert client.auth.sudo.list("user-1", expected=["(root) ALL"]), "Sudo list failed!"
    assert client.auth.sudo.run("user-1", command="/bin/ls /root"), "Sudo command failed!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
def test_sudo__defaults_set_no_auth_and_sudo_rule_has_mandatory_auth(client: Client, provider: GenericProvider):
    """
    :title: Defaults sudo entry set !authentication and a sudorule has mandatory authentication
    :setup:
        1. Create user "user-1"
        2. Create a sudorule named defaults with option '!authenticate'
        3. Create a sudorule named allow-user-1 to allow user-1 to run all commands on all hosts with authentication
           forced
        4. Enable SSSD sudo responder
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1"
        2. Run "sudo /bin/ls root" as user-1
    :expectedresults:
        1. User should be able to run sudo commands on client with mandatory password authentication
        2. Command is successful only with password authentication
    :customerscenario: False
    """
    provider.user("user-1").add()
    provider.sudorule("defaults").add(option="!authenticate")
    provider.sudorule("allow-user-1").add(user="user-1", host="ALL", command="ALL", option="authenticate")

    client.sssd.common.sudo()
    client.sssd.start()

    assert client.auth.sudo.list("user-1", expected=["(root) PASSWD: ALL"]), "Sudo list failed!"
    assert not client.auth.sudo.run("user-1", command="/bin/ls /root"), "Sudo command successful!"
    assert client.auth.sudo.run("user-1", "Secret123", command="/bin/ls /root"), "Sudo command failed!"


@pytest.mark.importance("high")
@pytest.mark.ticket(jira=["RHEL-192062"], gh=8897)
@pytest.mark.topology(KnownTopology.LDAP)
def test_sudo__ldap_sudo_search_base_not_set_emits_warning(client: Client, ldap: LDAP):
    """
    :title: Security warning is emitted when ldap_sudo_search_base is not configured
    :description: When ldap_sudo_search_base is not set, SSSD falls back to searching the entire
        directory tree for sudoRole objects. Any LDAP principal with write access to any subtree
        can then inject sudo rules granting arbitrary privileges (CVE-2026-14474). SSSD must warn
        the administrator both in its domain debug log and in syslog.
    :setup:
        1. Enable SSSD sudo responder without setting ldap_sudo_search_base
        2. Start SSSD
    :steps:
        1. Read the SSSD domain debug log
        2. Check the system journal for an sssd alert entry
    :expectedresults:
        1. Domain log contains the security warning about the missing ldap_sudo_search_base
        2. Journal contains an ALERT-level message about the missing ldap_sudo_search_base
    :customerscenario: True
    """
    client.sssd.common.sudo()
    client.sssd.start()

    # The warning is emitted by the LDAP backend once the LDAP connection is established
    # (sdap_set_config_options_with_rootdse), which can happen seconds after SSSD start.
    domain_log = client.sssd.logs.domain()
    client.tools.wait_for_condition(
        condition=f'grep -Eq "ldap_sudo_search_base. is not set" {domain_log}',
        timeout=30,
    )

    log = client.fs.read(domain_log)
    assert (
        "`ldap_sudo_search_base` is not set" in log
    ), "Domain log must contain security warning when ldap_sudo_search_base is not set!"
    assert (
        "SSSD will search the entire directory tree" in log
    ), "Domain log must contain directory tree warning when ldap_sudo_search_base is not set!"

    # Do not pass grep= to journalctl: with --since, journalctl --grep can return
    # matches from outside the time window on some systemd versions.
    journal = client.journald.journalctl(unit="sssd")
    assert (
        "`ldap_sudo_search_base` is not set" in journal.stdout
    ), "Journal must contain alert when ldap_sudo_search_base is not set!"
    assert (
        "SSSD will search the entire directory tree" in journal.stdout
    ), "Journal must contain directory tree warning when ldap_sudo_search_base is not set!"


@pytest.mark.importance("high")
@pytest.mark.ticket(jira=["RHEL-192062"], gh=8897)
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.require(
    require_sssd_version("2.13.1-4", distro_shortnames=("rhel",)),
    "Needs sssd >= 2.13.1-4 on RHEL for sudo_provider=none warning suppression "
    "(RHEL-192062 / gh-8897)",
)
def test_sudo__ldap_sudo_provider_disabled_not_emits_warning(client: Client, ldap: LDAP):
    """
    :title: Security warning is not emitted when sudo_provider is explicitly disabled
    :description: When ldap_sudo_search_base is not set but the sudo provider is disabled,
        SSSD should not emit security warnings.
    :setup:
        1. Add a user to the ldap
        2. Disable sudo provider
        3. Start SSSD
        4. Resolve the user to trigger LDAP connection
    :steps:
        1. Resolve "user-1" to trigger LDAP connection
        2. Check the domain log does not contain the security warning
        3. Check the journal for the current sssd_be does not contain the security warning
    :expectedresults:
        1. User is resolved successfully
        2. Domain log not contains the security warning about the missing ldap_sudo_search_base
        3. Journal for the current sssd_be does not contain the alert
    :customerscenario: True
    """
    ldap.user("user-1").add()
    client.sssd.domain["sudo_provider"] = "none"
    client.sssd.start()
    result = client.tools.id("user-1")
    assert result is not None, "User is not found!"

    log = client.fs.read(client.sssd.logs.domain())
    assert (
        "`ldap_sudo_search_base` is not set" not in log
    ), "Domain log must not contain security warning when sudo provider is disabled"
    assert (
        "SSSD will search the entire directory tree" not in log
    ), "Domain log must not contain directory tree warning when sudo provider is disabled"
    # Temporary: journalctl --since is unreliable after clock-skew tests (old
    # sssd_be alerts / "Backend is offline" leak in). Scope to the live PID.
    be_pids = client.host.conn.run("pidof sssd_be", raise_on_error=False).stdout.split()
    journal = "\n".join(
        client.journald.journalctl(current=False, unit="sssd", args=[f"_PID={pid}"]).stdout
        for pid in be_pids
    )
    assert (
        "`ldap_sudo_search_base` is not set" not in journal
    ), "Journal must not contain alert when sudo_provider is disabled"


@pytest.mark.importance("high")
@pytest.mark.ticket(gh=9030)
@pytest.mark.topology(KnownTopology.IPA)
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.require(
    require_sssd_version("2.13.1-3", distro_shortnames=("rhel",)),
    "Needs sssd >= 2.13.1-3 on RHEL for ldap_sudo_search_base warning suppression "
    "(RHEL-248164 / gh-9030)",
)
def test_sudo__search_base_set_by_provider_no_warning(client: Client, provider: GenericProvider):
    """
    :title: No spurious warning about ldap_sudo_search_base when it is set by the provider
    :description: When ldap_sudo_search_base is already set (either automatically by the
        IPA provider or explicitly in sssd.conf for LDAP), the security warning about the
        missing search base must not appear in the domain log or journal. Sudo rules should
        still be retrieved correctly.
    :setup:
        1. Create user "user-1"
        2. Create sudorule to allow "user-1" run "/bin/ls" on all hosts
        3. Enable SSSD sudo responder
        4. Set ldap_sudo_search_base explicitly for LDAP provider (IPA sets it automatically)
        5. Start SSSD
    :steps:
        1. List sudo rules for "user-1" to trigger sudo operations
        2. Read the SSSD domain debug log and the journal for the current sssd_be
    :expectedresults:
        1. Sudo rules are retrieved successfully
        2. Neither the domain log nor the current sssd_be journal contains the warning
    :customerscenario: True
    """
    u = provider.user("user-1").add()
    provider.sudorule("test").add(user=u, host="ALL", command="/bin/ls")

    client.sssd.common.sudo()
    if isinstance(provider, LDAP):
        client.sssd.domain["ldap_sudo_search_base"] = provider.ldap.naming_context
    client.sssd.start()

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(root) /bin/ls"]), "Sudo list failed!"

    log = client.fs.read(client.sssd.logs.domain())
    assert (
        "`ldap_sudo_search_base` is not set" not in log
    ), "Domain log must not contain search base warning when provider sets it!"

    # Temporary: journalctl --since is unreliable after clock-skew tests (old
    # sssd_be alerts / "Backend is offline" leak in). Scope to the live PID.
    be_pids = client.host.conn.run("pidof sssd_be", raise_on_error=False).stdout.split()
    journal = "\n".join(
        client.journald.journalctl(current=False, unit="sssd", args=[f"_PID={pid}"]).stdout
        for pid in be_pids
    )
    assert (
        "`ldap_sudo_search_base` is not set" not in journal
    ), "Journal must not contain search base alert when provider sets it!"


@pytest.mark.importance("critical")
@pytest.mark.ticket(bz=902436)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_sudo__rules_available_from_cache_when_offline(client: Client, provider: GenericProvider):
    """
    :title: Sudo rules are available from cache when offline
    :setup:
        1. Create user "user-1"
        2. Create user "user-2"
        3. Create sudorule to allow "user-1" run all commands as "user-2" on all hosts
        4. Enable SSSD sudo responder
        5. Set "cache_credentials" to "True", "entry_cache_timeout" to "0"
        6. Start SSSD
    :steps:
        1. Verify user-1 can run sudo as user-2
        2. Block server and bring SSSD offline
        3. Verify user-1 can still run sudo as user-2 from cache
    :expectedresults:
        1. Sudo is allowed
        2. SSSD is offline
        3. Sudo is still allowed from cache
    :customerscenario: True
    """
    u1 = provider.user("user-1").add()
    provider.user("user-2").add()
    provider.sudorule("allow_all").add(user=u1, host="ALL", command="ALL", runasuser="ALL", nopasswd=True)

    client.sssd.common.sudo()
    client.sssd.domain["cache_credentials"] = "True"
    client.sssd.domain["entry_cache_timeout"] = "0"
    client.sssd.start()

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(ALL) NOPASSWD: ALL"]), "Sudo list failed online!"
    assert client.auth.sudo.run("user-1", command="/bin/true"), "Sudo run failed online!"

    client.firewall.outbound.reject_host(provider)
    client.sssd.bring_offline()

    assert client.auth.sudo.list("user-1", "Secret123", expected=["(ALL) NOPASSWD: ALL"]), "Sudo list failed offline!"
    assert client.auth.sudo.run("user-1", command="/bin/true"), "Sudo run failed offline!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_sudo__denied_rules_enforced_when_offline(client: Client, provider: GenericProvider):
    """
    :title: Sudo denied rules are still enforced when offline
    :setup:
        1. Create user "user-1"
        2. Create user "user-2"
        3. Create sudorule that denies "user-1" all commands
        4. Enable SSSD sudo responder
        5. Set "cache_credentials" to "True", "entry_cache_timeout" to "0"
        6. Start SSSD
    :steps:
        1. Verify user-1 cannot run sudo
        2. Block server and bring SSSD offline
        3. Verify user-1 still cannot run sudo from cache
    :expectedresults:
        1. Sudo is denied
        2. SSSD is offline
        3. Sudo is still denied from cache
    :customerscenario: False
    """
    u1 = provider.user("user-1").add()
    provider.user("user-2").add()
    provider.sudorule("deny_all").add(user=u1, host="ALL", command="!ALL")

    client.sssd.common.sudo()
    client.sssd.domain["cache_credentials"] = "True"
    client.sssd.domain["entry_cache_timeout"] = "0"
    client.sssd.start()

    assert not client.auth.sudo.run("user-1", "Secret123", command="/bin/true"), "Sudo should be denied online!"

    client.firewall.outbound.reject_host(provider)
    client.sssd.bring_offline()

    assert not client.auth.sudo.run("user-1", "Secret123", command="/bin/true"), "Sudo should be denied offline!"


@pytest.mark.importance("high")
@pytest.mark.ticket(bz=902436)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_sudo__repeated_sigusr2_online_attempts_no_crash(client: Client, provider: GenericProvider):
    """
    :title: Repeated SIGUSR2 signals to bring SSSD online do not crash SSSD
    :description:
        When SSSD is offline due to incorrect bind credentials, sending repeated
        SIGUSR2 signals (bring online) should not crash SSSD or cause child
        processes to terminate with a signal.
    :setup:
        1. Create user "user-1"
        2. Create sudorule allowing "user-1" all commands
        3. Enable SSSD sudo responder
        4. Set "ldap_default_authtok" to a wrong password to force offline
        5. Start SSSD
    :steps:
        1. Send SIGUSR2 to SSSD 30 times at 0.5s intervals
        2. Check that SSSD is still running
        3. Check that no child process terminated with a signal
    :expectedresults:
        1. Signals are sent successfully
        2. SSSD is still running
        3. No "terminated with signal" in sssd.log
    :customerscenario: True
    """
    provider.user("user-1").add()
    provider.sudorule("allow_all").add(user="user-1", host="ALL", command="ALL", nopasswd=True)

    client.sssd.common.sudo()
    client.sssd.domain["ldap_default_authtok"] = "WRONG_PASSWORD"
    client.sssd.start()

    client.host.conn.run(
        "for i in $(seq 1 30); do pkill --signal SIGUSR2 sssd; sleep 0.5; done",
        raise_on_error=False,
    )

    result = client.svc.status("sssd", raise_on_error=False)
    assert result.rc == 0, "SSSD is not running after repeated SIGUSR2!"

    log = client.fs.read(client.sssd.logs.monitor)
    assert "terminated with signal" not in log, "Child process terminated with a signal!"


@pytest.mark.importance("critical")
@pytest.mark.slow(seconds=15)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_sudo__full_refresh_downloads_new_rules(client: Client, provider: GenericProvider):
    """
    :title: Full refresh downloads new sudo rules automatically
    :setup:
        1. Create user "user-1"
        2. Enable SSSD sudo responder
        3. Set "ldap_sudo_full_refresh_interval" to "5", "ldap_sudo_smart_refresh_interval" to "1"
        4. Set "ldap_sudo_random_offset" to "0" so the refresh periods are not randomized
           and the test can wait a fixed amount of time for a refresh to happen
        5. Set "cache_credentials" to "True", "entry_cache_timeout" to "0"
        6. Start SSSD
    :steps:
        1. Verify user-1 cannot run sudo (no rule exists)
        2. Add sudo rule allowing user-1 all commands
        3. Wait for full refresh interval (7 seconds)
        4. Block server and bring SSSD offline
        5. Verify user-1 can run sudo from cache
    :expectedresults:
        1. Sudo is denied (no rules)
        2. Rule is added on server
        3. Full refresh picks up the new rule
        4. SSSD is offline
        5. Sudo is allowed from cache (proves the refresh downloaded the rule)
    :customerscenario: False
    """
    u1 = provider.user("user-1").add()

    client.sssd.common.sudo()
    client.sssd.domain["ldap_sudo_full_refresh_interval"] = "5"
    client.sssd.domain["ldap_sudo_smart_refresh_interval"] = "1"
    client.sssd.domain["ldap_sudo_random_offset"] = "0"
    client.sssd.domain["cache_credentials"] = "True"
    client.sssd.domain["entry_cache_timeout"] = "0"
    client.sssd.start()

    assert not client.auth.sudo.list("user-1", "Secret123"), "Sudo list should be empty before rule is added!"

    provider.sudorule("allow_all").add(user=u1, host="ALL", command="ALL", nopasswd=True)
    time.sleep(7)

    client.firewall.outbound.reject_host(provider)
    client.sssd.bring_offline()

    assert client.auth.sudo.list(
        "user-1", "Secret123", expected=["(root) NOPASSWD: ALL"]
    ), "Sudo list failed after full refresh!"
    assert client.auth.sudo.run("user-1", command="/bin/true"), "Sudo run failed after full refresh!"


@pytest.mark.importance("high")
@pytest.mark.slow(seconds=15)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_sudo__full_refresh_picks_up_modified_rules(client: Client, provider: GenericProvider):
    """
    :title: Full refresh picks up modified sudo rules
    :setup:
        1. Create user "user-1"
        2. Create sudorule allowing user-1 to run "/bin/ls"
        3. Enable SSSD sudo responder
        4. Set "ldap_sudo_full_refresh_interval" to "5", "ldap_sudo_smart_refresh_interval" to "1"
        5. Set "ldap_sudo_random_offset" to "0" so the refresh periods are not randomized
           and the test can wait a fixed amount of time for a refresh to happen
        6. Set "cache_credentials" to "True", "entry_cache_timeout" to "0"
        7. Start SSSD
    :steps:
        1. Verify user-1 can run /bin/ls via sudo
        2. Modify rule to allow "/bin/cat" instead
        3. Wait for full refresh interval (7 seconds)
        4. Block server and bring SSSD offline
        5. Verify user-1 can run /bin/cat (not /bin/ls) from cache
    :expectedresults:
        1. Sudo allows /bin/ls
        2. Rule is modified on server
        3. Full refresh picks up the change
        4. SSSD is offline
        5. Sudo allows /bin/cat from cache (proves modification was refreshed)
    :customerscenario: False
    """
    u1 = provider.user("user-1").add()
    rule = provider.sudorule("test_rule").add(user=u1, host="ALL", command="/bin/ls", nopasswd=True)

    client.sssd.common.sudo()
    client.sssd.domain["ldap_sudo_full_refresh_interval"] = "5"
    client.sssd.domain["ldap_sudo_smart_refresh_interval"] = "1"
    client.sssd.domain["ldap_sudo_random_offset"] = "0"
    client.sssd.domain["cache_credentials"] = "True"
    client.sssd.domain["entry_cache_timeout"] = "0"
    client.sssd.start()

    assert client.auth.sudo.list(
        "user-1", "Secret123", expected=["(root) NOPASSWD: /bin/ls"]
    ), "Sudo list failed for original rule!"

    rule.modify(command="/bin/cat")
    time.sleep(7)

    client.firewall.outbound.reject_host(provider)
    client.sssd.bring_offline()

    assert client.auth.sudo.list(
        "user-1", "Secret123", expected=["(root) NOPASSWD: /bin/cat"]
    ), "Sudo list failed after rule modification!"


@pytest.mark.importance("medium")
@pytest.mark.slow(seconds=30)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_sudo__full_refresh_retries_after_startup_offline(client: Client, provider: GenericProvider):
    """
    :title: Full refresh retries and succeeds after SSSD starts offline
    :description:
        When SSSD starts with the LDAP server unreachable, the initial sudo full
        refresh fails. After the server becomes reachable again, the retry mechanism
        should eventually download the rules.
    :setup:
        1. Create user "user-1"
        2. Create sudorule allowing user-1 all commands
        3. Enable SSSD sudo responder
        4. Set "cache_credentials" to "True"
        5. Set "ldap_sudo_full_refresh_interval" to "5", "ldap_sudo_smart_refresh_interval" to "1"
        6. Set "ldap_sudo_random_offset" to "0" so the refresh periods are not randomized
           and the test can wait a fixed amount of time for a refresh to happen
        7. Block server before starting SSSD
        8. Start SSSD
    :steps:
        1. Verify user-1 cannot resolve (SSSD is offline)
        2. Unblock server
        3. Bring SSSD online via SIGUSR2
        4. Expire sudo cache and wait for refresh
        5. Verify user-1 can run sudo
    :expectedresults:
        1. User cannot be resolved (offline)
        2. Server is reachable again
        3. SSSD goes online
        4. Full refresh downloads the rules
        5. Sudo is allowed
    :customerscenario: False
    """
    u1 = provider.user("user-1").add()
    provider.sudorule("allow_all").add(user=u1, host="ALL", command="ALL", nopasswd=True)

    client.sssd.common.sudo()
    client.sssd.domain["cache_credentials"] = "True"
    client.sssd.domain["ldap_sudo_random_offset"] = "0"
    client.sssd.domain["ldap_sudo_full_refresh_interval"] = "5"
    client.sssd.domain["ldap_sudo_smart_refresh_interval"] = "1"

    client.firewall.outbound.reject_host(provider)
    client.sssd.start()

    result = client.tools.id("user-1")
    assert result is None, "User should not be found when SSSD is offline!"

    client.firewall.outbound.accept_host(provider)
    client.sssd.bring_online()
    client.sssctl.cache_expire(everything=True)
    time.sleep(10)

    assert client.auth.sudo.list(
        "user-1", "Secret123", expected=["(root) NOPASSWD: ALL"]
    ), "Sudo list failed after coming back online!"
    assert client.auth.sudo.run("user-1", command="/bin/true"), "Sudo run failed after coming back online!"
