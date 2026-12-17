"""
IPA Tests
"""

from __future__ import annotations

import time

import pytest
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.ipa import IPA
from sssd_test_framework.topology import KnownTopology


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__subids_configured(client: Client, ipa: IPA):
    """
    :title: SSSD can read subid ranges configured in IPA
    :setup:
        1. Create a user with generated subids and one without
        2. Configure and start SSSD with subids
    :steps:
        1. Lookup the uid start range and range size for all users
        2. Lookup the gid start range and range size for all users
    :expectedresults:
        1. The values from the client matches the server values  when the user has subids
        2. The values from the client matches the server values when the user has subids
    :customerscenario: False
    :requirement: subids
    """
    user = ipa.user("user1").add()
    ipa.user("user2").add()
    ipa_sub = user.subid().generate()

    client.sssd.common.subid()
    client.sssd.start()

    subuid = client.tools.getsubid("user1")
    assert subuid is not None, "Found no subuids for User1!"
    assert (
        ipa_sub.uid_start == subuid.range_start
    ), f"User1 subordinate UID range start value {subuid.range_start} does not match: {ipa_sub.uid_start}!"
    assert (
        ipa_sub.uid_size == subuid.range_size
    ), f"User1 subordinate UID range size value {subuid.range_size} does not match: {ipa_sub.uid_size}!"
    assert client.tools.getsubid("user2") is None, "User2 has unexpected subuids configured!"

    subgid = client.tools.getsubid("user1", group=True)
    assert subgid is not None, "Found no subgids for User1"
    assert (
        ipa_sub.gid_start == subgid.range_start
    ), f"User1 subordinate GID range start value {subgid.range_start} does not match: {ipa_sub.gid_start}!"
    assert (
        ipa_sub.gid_size == subgid.range_size
    ), f"User1 subordinate GID range size value {subgid.range_size} does not match: {ipa_sub.gid_size}!"
    assert client.tools.getsubid("user2", group=True) is None, "User2 has unexpected subgids configured!"


@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__check_gssapi_authentication_indicator_apply(client: Client, ipa: IPA):
    """
    :title: Check logs for authentication indicators from PAC
    :description:
        Checks the assignment of SIDs from the PAC to authentication indicators
    :setup:
        1. Create a user and a group and make the user a member of the group
        2. Configure SSSD for sudo and gssapi, require 'pkinit' authentication
           indicator for 'sudo' services and assign a non-exiting SID to 'pkinit'
        3. Create sudo rule for the user
    :steps:
        1. Login as the test user and obtain ticket
        2. Try 'sudo -l' as user
        3. Check if acquired service ticket has indicators: 1 (denied) in sssd_pam.log
        4. Update config by assigning the SID of the new group to 'otp' and restart sssd
        5. Login as the test user and obtain a new ticket
        6. Try 'sudo -l' as user
        7. Check if acquired service ticket has indicators: 1 (denied) in sssd_pam.log
        8. Update config by assigning the SID of the new group to 'pkinit' and restart sssd
        9. Login as the test user and obtain a new ticket
       10. Try 'sudo -l' as user
       11. Check if acquired service ticket has indicators: 0 (success) in sssd_pam.log
    :expectedresults:
        1. Login successful and ticket obtained
        2. "Sudo -l" should fail
        3. "indicators: 1" should be there in the sssd_pam.log
        4. Configuration is updated and SSSD is restarted
        5. Login successful and new ticket obtained
        6. "Sudo -l" should fail
        7. "indicators: 1" should be there in the sssd_pam.log
        8. Configuration is updated and SSSD is restarted
        9. Login successful and new ticket obtained
       10. "Sudo -l" should show the expected allowed command
       11. "indicators: 0" should be there in the sssd_pam.log
    :customerscenario: True
    :requirement: authentication indicators
    """
    user = ipa.user("user-1").add(password="Secret123")
    password = "Secret123"

    group = ipa.group("group1").add().add_member(user)
    res = group.get(["ipaNTSecurityIdentifier"])
    assert res is not None, "Missing ipaNTSecurityIdentifier!"
    group_sid = res["ipaNTSecurityIdentifier"][0]

    # In future some other string replacement module may be created, for now generic sed module is used.
    for path in ["/etc/pam.d/sudo", "/etc/pam.d/sudo-i"]:
        client.fs.sed(path=path, command="2s/^/auth sufficient pam_sss_gss.so debug\\n/", args=["-i"])

    ipa.sudorule("testrule").add(user=user.name, host="ALL", command="/bin/my_precious")

    client.sssd.common.sudo()

    # wrong SID, expected authentication indicator
    client.sssd.config["pam"] = {
        "pam_gssapi_services": "sudo, sudo-i",
        "pam_gssapi_indicators_map": "sudo:pkinit, sudo-i:pkinit",
        "pam_gssapi_indicators_apply": "SID:S-1-5-21-12345-23456-34567-1234:pkinit",
    }
    client.sssd.start()

    with client.ssh(user.name, password) as ssh:
        ssh.run(f"kinit {user.name}@{ipa.host.realm}", input=password)
        ssh.run("klist")
        ssh.disconnect()
    assert not client.auth.sudo.list(user.name, expected=["(root) /bin/my_precious"]), "Sudo list did not fail!"
    time.sleep(3)
    log1 = client.fs.read(client.sssd.logs.pam)
    assert "indicators: 1" in log1, "String `indicators: 1` not found in logs!"

    # expected SID, wrong authentication indicator
    client.sssd.config["pam"] = {
        "pam_gssapi_services": "sudo, sudo-i",
        "pam_gssapi_indicators_map": "sudo:pkinit, sudo-i:pkinit",
        "pam_gssapi_indicators_apply": f"SID:{group_sid}:otp",
    }
    client.sssd.clear(logs=False)
    client.sssd.start()

    with client.ssh(user.name, password) as ssh:
        ssh.run(f"kinit {user.name}@{ipa.host.realm}", input=password)
        ssh.run("klist")
        ssh.disconnect()
    assert not client.auth.sudo.list(user.name, expected=["(root) /bin/my_precious"]), "Sudo list did not fail!"
    time.sleep(3)
    log1 = client.fs.read(client.sssd.logs.pam)
    assert "indicators: 1" in log1, "String `indicators: 1` not found in logs!"

    # expected SID, expected authentication indicator
    client.sssd.config["pam"] = {
        "pam_gssapi_services": "sudo, sudo-i",
        "pam_gssapi_indicators_map": "sudo:pkinit, sudo-i:pkinit",
        "pam_gssapi_indicators_apply": f"SID:{group_sid}:pkinit",
    }
    client.sssd.clear(logs=False)
    client.sssd.restart()

    with client.ssh(user.name, password) as ssh:
        ssh.run(f"kinit {user.name}@{ipa.host.realm}", input=password)
        ssh.run("klist")
        ssh.disconnect()
    assert client.auth.sudo.list(user.name, expected=["(root) /bin/my_precious"]), "Sudo list failed!"
    time.sleep(3)
    log2 = client.fs.read(client.sssd.logs.pam)
    assert "indicators: 0" in log2, "String `indicators: 0` not found in logs!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__hbac_rule_is_applied_until_ipa_hbac_refresh_interval(client: Client, ipa: IPA):
    """
    :title: User removed from HBAC rule can login until `ipa_hbac_refresh` elapses
    :setup:
        1. Add a user1
        2. Disable the allow_all HBAC rule
        3. Create an HBAC rule granting the user sshd access
        4. Set `ipa_hbac_refresh` to 30 seconds and restart SSSD
    :steps:
        1. Authenticate as the user1
        2. Remove the user1 from the HBAC rule and authenticate again
        3. Wait for `ipa_hbac_refresh` and authenticate again
    :expectedresults:
        1. Authentication succeeds
        2. Authentication still succeeds from the cached rules
        3. Authentication fails
    :customerscenario: False
    :requirement: HBAC (ipa_provider)
    """
    ipa.user("user1").add()
    ipa.hbac("allow_all").disable()
    ssh_access_rule = ipa.hbac("ssh_access").create(users="user1", hosts=client.hostnameutils.name, services="sshd")

    client.sssd.domain["ipa_hbac_refresh"] = "30"
    client.sssd.restart()

    assert client.auth.ssh.password("user1", "Secret123"), "user1 should have access!"

    ssh_access_rule.remove_members(users=["user1"])
    assert client.auth.ssh.password("user1", "Secret123"), "user1 should still have access before refresh!"

    time.sleep(30)
    success = client.auth.ssh.password("user1", "Secret123")

    if success:
        # One more login covers a short miss
        time.sleep(5)
        success = client.auth.ssh.password("user1", "Secret123")

    assert not success, "user1 should be denied after refresh!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__hbac_supplementary_group_allows_login_with_auto_private_groups(client: Client, ipa: IPA):
    """
    :title: Validate supplementary group HBAC when auto private groups are enabled
    :description:
        The allow rule is on a supplementary group. The directory gid differs from the uid,
        so a matching gid shows that auto_private_groups is in effect.
    :setup:
        1. Create user1 with a directory gid that differs from the uid, and user2
        2. Add user1 to group1
        3. Disable the default HBAC rule and allow SSH for group1
        4. Set auto_private_groups to true and restart SSSD
    :steps:
        1. Look up user1
        2. Log in over SSH as user1 and user2
    :expectedresults:
        1. user1 gid equals uid
        2. user1 can log in and user2 cannot
    :customerscenario: False
    :requirement: HBAC (ipa_provider)
    """
    user1 = ipa.user("user1").add(uid=222222, gid=333333)
    ipa.user("user2").add()
    group1 = ipa.group("group1").add()
    group1.add_member(user1)

    ipa.hbac("allow_all").disable()
    ipa.hbac("allow_group_ssh").create(
        groups="group1",
        hosts=client.hostnameutils.name,
        services="sshd",
    )

    client.sssd.domain["auto_private_groups"] = "true"
    client.sssd.restart()

    user = client.tools.getent.passwd("user1")
    assert user is not None, "user1 was not found!"
    assert user.uid == 222222, "user1 uid is not 222222!"
    assert user.uid == user.gid, "user1 gid does not equal uid!"

    assert client.auth.ssh.password("user1", "Secret123"), "user1 SSH should succeed!"
    assert not client.auth.ssh.password("user2", "Secret123"), "user2 SSH should fail!"


@pytest.mark.importance("low")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__password_expiration_warning_does_not_overwrite_errors(client: Client, ipa: IPA):
    """
    :title: SSSD warns that a password is about to expire
    :setup:
        1. Create user with expired password
        2. Lock the user by disabling it
        3. Set 'ipa_access_order = pwd_expire_policy_warn, expire' and restart SSSD
        4. Create SSH key for the user and store it one the server
    :steps:
        1. SSH into the local host with the SSH key of the user
        2. Change 'ldap_access_order' to 'pwd_expire_policy_warn, expire'
        3. SSH into the local host with the SSH key of the user
    :expectedresults:
        1. SSH is successful and shows 'Your password has expired.' on standard error
        2. Config change is successful
        3. SSH fails because the 'expire' policy rejects the locked user
    :requirement: access control
    :customerscenario: False
    """

    user = ipa.user("user1").add(password="Secret123", require_password_reset=True)

    result = ipa.host.conn.run(f"ipa user-disable {user.name}")
    assert result.rc == 0, "'ipa user-disable' failed!"
    assert f'Disabled user account "{user.name}"' in result.stdout, "Unexpected output from 'ipa user-disable'!"

    client.sssd.domain["ipa_access_order"] = "pwd_expire_policy_warn"
    client.sssd.enable_responder("ssh")
    client.sssd.restart()

    pwd = client.tools.getent.passwd(user.name)
    assert pwd is not None, "User not found!"
    assert pwd.name is not None, "User name is missing!"
    assert pwd.home is not None, "home directory is missing!"

    key = client.tools.sshkey.generate(pwd.name, pwd.home)[0]
    user.modify(sshpubkey=key)
    # remove password from keyfile to make non-interactive login work
    client.host.conn.run(f"ssh-keygen -p -P ' ' -N '' -f {pwd.home}/.ssh/id_rsa")

    client.sssd.restart(clean=True)

    result = client.host.conn.run(
        f"sudo -u {user.name} ssh -o StrictHostKeychecking=no "
        "-o PubkeyAuthentication=yes -o GSSAPIAuthentication=no "
        "-o KbdInteractiveAuthentication=no -o PasswordAuthentication=no "
        f"-l {user.name} localhost whoami",
        raise_on_error=False,
    )
    assert result.rc == 0, "SSH with pubkey failed!"
    assert result.stdout == f"{user.name}", "Missing user name output!"
    assert "Your password has expired." in result.stderr, "Missing 'Your password has expired.' in error output!"

    client.sssd.domain["ipa_access_order"] = "pwd_expire_policy_warn, expire"
    client.sssd.restart()

    result = client.host.conn.run(
        f"sudo -u {user.name} ssh -o StrictHostKeychecking=no "
        "-o PubkeyAuthentication=yes -o GSSAPIAuthentication=no "
        "-o KbdInteractiveAuthentication=no -o PasswordAuthentication=no "
        f"-l {user.name} localhost whoami",
        raise_on_error=False,
    )
    assert result.rc != 0, "SSH was successful but should have failed!"
    assert result.stdout == "", "Output is not empty!"
    assert "Your password has expired." in result.stderr, "Missing 'Your password has expired.' in error output!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__hbac_permitted_users_can_login(client: Client, ipa: IPA):
    """
    :title: Validate HBAC rule-based SSH access control using the `sshd` service
    :setup:
      1. Add users
      2. Disable any existing HBAC rules
      3. Create an HBAC rule granting a user access and restart SSSD
    :steps:
      1. Test login for users
      2. Remove the HBAC rule, restart SSSD and test login for users
    :expectedresults:
      1. Users have access
      2. All users are denied access after rule removal
    :requirement: HBAC (ipa_provider)
    :customerscenario: False
    """
    # Expected failed logins during testing might trigger the per-source penalty protection inside of sshd
    # so we exempt local SSH connections (::1, 127.0.0.1) from per-source connection penalties
    client.sshd.config_set(
        [
            {
                "PerSourcePenaltyExemptList": "::1,127.0.0.1",
            }
        ]
    )
    client.sshd.reload()

    users = ["user1", "user2", "user3"]
    for user in users:
        ipa.user(user).add()

    ipa.hbac("allow_all").disable()

    ssh_access_rule = ipa.hbac("ssh_access_user1").create(
        description="SSH access rule for user1", users=["user1"], hosts=[client.hostnameutils.name], services=["sshd"]
    )
    client.sssd.restart()

    assert client.auth.ssh.password("user1", "Secret123"), "user1 should have access!"
    assert not client.auth.ssh.password("user2", "Secret123"), "user2 should be denied!"
    assert not client.auth.ssh.password("user3", "Secret123"), "user3 should be denied!"

    ssh_access_rule.delete()
    client.sssd.restart()
    for user in users:
        assert not client.auth.ssh.password(user, "Secret123"), f"{user} should be denied!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__hbac_users_can_auth_by_permitted_services(client: Client, ipa: IPA):
    """
    :title: Validate HBAC rule-based access control using service groups
    :setup:
      1. Add user and service group
      2. Add SSH to service group and restart SSSD
    :steps:
      1. Authenticate a user using SSH and SU
      2. Disable the default HBAC rule
      3. Create an HBAC rule granting the user access to the service group and restart SSSD
      4. Authenticate a user using SSH and SU
    :expectedresults:
      1. All users have access
      2. Default HBAC rule disabled
      3. HBAC rule is created, and SSSD is restarted
      4. SSH authentication succeeds, while SU authentication fails
    :requirement: HBAC (ipa_provider)
    :customerscenario: False
    """
    ipa.user("user1").add()
    service_group = ipa.hbacsvcgroup("service_group").add(description="Service group")

    service_group.add_member(hbacsvc=["sshd"])
    client.sssd.restart()

    assert client.auth.ssh.password("user1", "Secret123"), "user1 SSH should have access!"
    assert client.auth.su.password("user1", "Secret123"), "user1 SU should succeed!"

    ipa.hbac("allow_all").disable()

    ipa.hbac("service_group").create(
        description="service group rule",
        users="user1",
        hosts=client.hostnameutils.name,
        servicegroups="service_group",
    )
    client.sssd.restart()

    assert client.auth.ssh.password("user1", "Secret123"), "user1 SSH should succeed!"
    assert not client.auth.su.password("user1", "Secret123"), "user1 SU should fail!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.IPA)
def test_ipa__hbac_permitted_nested_group_users_can_login(client: Client, ipa: IPA):
    """
    :title: Validate HBAC rule with nested group membership
    :setup:
      1. Create test users: user1, user2, user3, user4, user5
      2. Create groups with nested structure:
         - child_group1 -> contains user1, user2
         - child_group2 -> contains user3, user4
         - parent_group -> contains child_group1 and child_group2
      3. Disable the default "allow_all" HBAC rule
      4. Create HBAC rule allowing parent_group access to client host
      5. Restart SSSD
    :steps:
      1. All users attempt to login to client
    :expectedresults:
      1. user1, user2, user3, user4 can log in (members of nested groups); user5 is denied
    :requirement: HBAC (ipa_provider)
    :customerscenario: False
    """
    users = ["user1", "user2", "user3", "user4", "user5"]
    for user in users:
        ipa.user(user).add()
    child_group1 = ipa.group("child_group1").add(description="child_group1")
    child_group2 = ipa.group("child_group2").add(description="child_group2")
    parent_group = ipa.group("parent_group").add(description="parent_group")

    child_group1.add_members([ipa.user("user1"), ipa.user("user2")])
    child_group2.add_members([ipa.user("user3"), ipa.user("user4")])
    parent_group.add_members([child_group1, child_group2])

    ipa.hbac("allow_all").disable()

    ipa.hbac("allow_parent_group").create(
        description="Allow parent group with nested children",
        groups="parent_group",
        hosts=client.hostnameutils.name,
        services="sshd",
    )
    client.sssd.restart()

    assert client.auth.ssh.password("user1", "Secret123"), "user1 should have access!"
    assert client.auth.ssh.password("user2", "Secret123"), "user2 should have access!"
    assert client.auth.ssh.password("user3", "Secret123"), "user3 should have access!"
    assert client.auth.ssh.password("user4", "Secret123"), "user4 should have access!"
    assert not client.auth.ssh.password("user5", "Secret123"), "user5 should be denied!"
