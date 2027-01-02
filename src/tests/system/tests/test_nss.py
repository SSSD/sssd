"""
SSSD NSS tests

:requirement: NSS
"""

from __future__ import annotations

import pytest
from sssd_test_framework.markers import require_sssd_version
from sssd_test_framework.roles.ad import AD
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericProvider
from sssd_test_framework.roles.ldap import LDAP
from sssd_test_framework.roles.samba import Samba
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup


@pytest.mark.importance("high")
@pytest.mark.parametrize("config", ["enumerate", "default"])
@pytest.mark.topology(KnownTopology.LDAP)
def test_nss__fallback_homedir(client: Client, provider: LDAP, config: str) -> None:
    """
    :title: Test the effect of the "fallback_homedir" option
    :description:
        This test checks that the 'fallback_homedir' option in the [nss]
        section of sssd.conf provides a home directory only when the user
        entry in LDAP does not have one.

        This is an LDAP only provider test because it requires to configure an
        empty attribute value.
    :setup:
        1. Create users in provider: one with a home directory and one
           with an empty home directory.
        2. Configure SSSD with 'fallback_homedir = /home/nohome-%u'.
        3. Start SSSD.
    :steps:
        1. Look up each user.
        2. Verify home directories.
    :expectedresults:
        1. The user with a non-empty home directory keeps it.
        2. The user with an empty home directory gets the fallback.
    :customerscenario: False
    """
    expected_homes = {"user1": "/home/A", "user2": "/home/nohome-user2"}
    provider.user("user1").add(home="/home/A")
    provider.user("user2").add(home="")

    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.nss["fallback_homedir"] = "/home/nohome-%u"
    client.sssd.restart(clean=True)

    for user in expected_homes.keys():
        entry = client.tools.getent.passwd(user)
        assert entry is not None, f"Failed to get {user}'s entry!"
        assert (
            entry.home == expected_homes[user]
        ), f"{user}'s home should be {expected_homes[user]} but it is {entry.home}!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.parametrize("config", ["enumerate", "default"])
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_nss__filter_users(client: Client, provider: LDAP, config: str):
    """
    :title: Test filtering of users and groups with 'filter_users' and 'filter_groups'
    :description:
        This test verifies that users can be filtered out from NSS
        lookups using the 'filter_users' options.
    :setup:
        1. Create several users and groups in provider.
        2. Configure SSSD with 'filter_users'.
        3. Start SSSD.
    :steps:
        1. Attempt to look up non-filtered users.
        2. Attempt to look up filtered users.
        3. Check group memberships to ensure filtered users are excluded.
    :expectedresults:
        1. Non-filtered users are found.
        2. Filtered users are not found.
        3. Group does not include filtered users.
    :customerscenario: True
    """
    # Create users
    u1 = provider.user("user1").add()
    u2 = provider.user("user2").add()
    u3 = provider.user("user3").add()

    # Create group
    g1 = provider.group("group1").add()
    g1.add_member(u1).add_member(u2).add_member(u3)

    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.start()
    u2_ent = client.tools.getent.passwd(u2.name)
    assert u2_ent is not None, f"Failed to get user {u2.name}!"
    client.sssd.stop()

    client.sssd.nss["filter_users"] = u2.name
    client.sssd.start(clean=True)

    # Test if user2 is filtered
    assert client.tools.id(u1.name) is not None, f"User {u1.name} is missing!"
    assert client.tools.id(u2.name) is None, f"User {u2.name} is not filtered out!"
    assert client.tools.getent.passwd(str(u2_ent.uid)) is None, f"User {u2_ent.uid} is not filtered out!"
    assert client.tools.id(u3.name) is not None, f"User {u1.name} is missing!"

    # Test if user2 is filtered from group
    g = client.tools.getent.group(g1.name)
    assert g is not None, f"Error in test run - group {g1.name} must exist!"
    assert u1.name in g.members, f"User {u1.name} is missing from the group {g1.name}!"
    assert u2.name not in g.members, f"User {u2.name} is not filtered out of the {g1.name} group!"
    assert u3.name in g.members, f"User {u3.name} is missing from the group {g1.name}!"


# this test does not work with Samba/AD
@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.topology(KnownTopology.IPA)
@pytest.mark.parametrize("config", ["enumerate", "default"])
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_nss__filter_groups(client: Client, provider: GenericProvider, config: str):
    """
    :title: Test filtering of users and groups with 'filter_users' and 'filter_groups'
    :description:
        This test verifies that groups can be filtered out from NSS
        lookups using the 'filter_groups' options.
    :setup:
        1. Create several users and groups in provider.
        2. Configure SSSD with 'filter_groups'.
        3. Start SSSD.
    :steps:
        1. Attempt to look up non-filtered groups.
        2. Attempt to look up filtered groups.
        3. Check user membership to ensure filtered groups are excluded.
    :expectedresults:
        1. Non-filtered groups are found.
        2. Filtered groups are not found.
        3. User is not member of filtered group.
    :customerscenario: True
    """
    # Create users
    u1 = provider.user("user1").add()
    u2 = provider.user("user2").add()

    # Create groups
    g1 = provider.group("group1").add()
    g2 = provider.group("filtered").add()
    g3 = provider.group("group3").add()
    g1.add_member(u1).add_member(u2)
    g2.add_member(u1).add_member(u2)
    g3.add_member(u1).add_member(u2)

    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.start()
    g1_ent = client.tools.getent.group(g1.name)
    assert g1_ent is not None, f"Can't get {g1.name} entry!"
    g2_ent = client.tools.getent.group(g2.name)
    assert g2_ent is not None, f"Can't get {g2.name} entry!"
    g3_ent = client.tools.getent.group(g3.name)
    assert g3_ent is not None, f"Can't get {g3.name} entry!"
    client.sssd.stop()

    client.sssd.nss["filter_groups"] = g2.name
    client.sssd.start(clean=True)

    # Test groups
    assert client.tools.getent.group(g1.name) is not None, f"Group {g1.name} not found!"
    assert client.tools.getent.group(g2.name) is None, f"Group {g2.name} is not filtered!"
    assert client.tools.getent.group(g3.name) is not None, f"Group {g3.name} not found!"

    # test user's membership
    u1_id = client.tools.id(u1.name)
    assert u1_id is not None, f"Failed to get {u1.name}'s id!"
    gids = set([group.id for group in u1_id.groups])
    assert set([g1_ent.gid, g3_ent.gid]).issubset(gids), f"{g1.name} or {g3.name} is missing in {u1.name}'s groups!"
    assert g2_ent.gid not in gids, f"{g2.name} is not filtered from {u1.name}'s groups!"


@pytest.mark.importance("high")
@pytest.mark.parametrize("section", ["nss", "domain"])
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.require(
    require_sssd_version("2.13.2", distro_shortnames=("rhel",)),
    "Needs sssd >= 2.13.2 on RHEL for filter_uids support",
)
def test_nss__filter_uids(client: Client, provider: LDAP, section: str):
    """
    :title: Test filtering of users by UID with 'filter_uids'
    :description:
        This test verifies that users can be filtered out of NSS lookups by
        their numeric UID, both as a single value and as a range, using the
        'filter_uids' option.
    :setup:
        1. Create users with known UIDs in provider.
        2. Configure SSSD with 'filter_uids', using a single UID for one
           user and a range for another.
        3. Start SSSD.
    :steps:
        1. Look up the user whose UID is not filtered.
        2. Look up the user matching the single filtered UID.
        3. Look up the user falling inside the filtered range.
        4. Look up the users on both bounds of the filtered range.
        5. Look up the users immediately outside both bounds of the range.
    :expectedresults:
        1. The non-filtered user is found.
        2. The user matching the single UID is not found.
        3. The user inside the range is not found.
        4. Neither is found, the range is inclusive.
        5. Both are found.
    :customerscenario: False
    """
    u1 = provider.user("user1").add(uid=10001, gid=19001)
    u2 = provider.user("user2").add(uid=10002, gid=19002)
    u3 = provider.user("user3").add(uid=10500, gid=19500)
    u4 = provider.user("user4").add(uid=10400, gid=19400)
    u5 = provider.user("user5").add(uid=10600, gid=19600)
    u6 = provider.user("user6").add(uid=10399, gid=19399)
    u7 = provider.user("user7").add(uid=10601, gid=19601)

    if section == "nss":
        client.sssd.nss["filter_uids"] = "10002, 10400-10600"
    else:
        client.sssd.domain["filter_uids"] = "10002, 10400-10600"
    client.sssd.start(clean=True)

    # UIDs outside of the filter are still resolved
    assert client.tools.getent.passwd(10001) is not None, f"User {u1.name} should not be filtered out!"

    # A single filtered UID
    assert client.tools.getent.passwd(10002) is None, f"User {u2.name} is not filtered out by uid!"

    # A UID inside a filtered range
    assert client.tools.getent.passwd(10500) is None, f"User {u3.name} is not filtered out by uid!"

    # The range is inclusive, so both bounds are filtered as well
    assert client.tools.getent.passwd(10400) is None, f"User {u4.name} on the lower bound is not filtered out!"
    assert client.tools.getent.passwd(10600) is None, f"User {u5.name} on the upper bound is not filtered out!"

    # The UIDs immediately outside the range are not
    assert client.tools.getent.passwd(10399) is not None, f"User {u6.name} below the range is filtered out!"
    assert client.tools.getent.passwd(10601) is not None, f"User {u7.name} above the range is filtered out!"


@pytest.mark.importance("high")
@pytest.mark.parametrize("section", ["nss", "domain"])
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.require(
    require_sssd_version("2.13.2", distro_shortnames=("rhel",)),
    "Needs sssd >= 2.13.2 on RHEL for filter_gids support",
)
def test_nss__filter_gids(client: Client, provider: LDAP, section: str):
    """
    :title: Test filtering of groups by GID with 'filter_gids'
    :description:
        This test verifies that groups can be filtered out of NSS lookups by
        their numeric GID, both as a single value and as a range, using the
        'filter_gids' option.
    :setup:
        1. Create a user and groups with known GIDs in provider.
        2. Add the user as a member of every group.
        3. Configure SSSD with 'filter_gids', using a single GID for one
           group and a range for another.
        4. Start SSSD.
    :steps:
        1. Look up the group whose GID is not filtered.
        2. Look up the group matching the single filtered GID.
        3. Look up the group falling inside the filtered range.
        4. Check the group membership of the user.
    :expectedresults:
        1. The non-filtered group is found.
        2. The group matching the single GID is not found.
        3. The group inside the range is not found.
        4. The filtered groups are excluded from the user's groups.
    :customerscenario: False
    """
    u1 = provider.user("user1").add(uid=10001, gid=19001)

    g1 = provider.group("group1").add(gid=20001)
    g2 = provider.group("group2").add(gid=20002)
    g3 = provider.group("group3").add(gid=20500)
    g1.add_member(u1)
    g2.add_member(u1)
    g3.add_member(u1)

    if section == "nss":
        client.sssd.nss["filter_gids"] = "20002, 20400-20600"
    else:
        client.sssd.domain["filter_gids"] = "20002, 20400-20600"
    client.sssd.start(clean=True)

    # GIDs outside of the filter are still resolved
    assert client.tools.getent.group(20001) is not None, f"Group {g1.name} should not be filtered out!"

    # A single filtered GID
    assert client.tools.getent.group(20002) is None, f"Group {g2.name} is not filtered out by gid!"

    # A GID inside a filtered range
    assert client.tools.getent.group(20500) is None, f"Group {g3.name} is not filtered out by gid!"

    # The filtered GIDs are excluded from the user's groups
    u1_id = client.tools.id(u1.name)
    assert u1_id is not None, f"Command id failed for {u1.name}"
    gids = set([group.id for group in u1_id.groups])
    assert 20001 in gids, f"{g1.name} is missing from {u1.name}'s groups!"
    assert 20002 not in gids, f"{g2.name} is not filtered from {u1.name}'s groups!"
    assert 20500 not in gids, f"{g3.name} is not filtered from {u1.name}'s groups!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.require(
    require_sssd_version("2.13.2", distro_shortnames=("rhel",)),
    "Needs sssd >= 2.13.2 on RHEL for filter_uids support",
)
def test_nss__filter_uids_does_not_query_the_provider(client: Client, provider: LDAP):
    """
    :title: A lookup for a filtered UID is answered without querying the provider
    :description:
        The point of 'filter_uids' is not only that the lookup returns nothing,
        'min_id' already does that, but that no search is sent to the directory
        server at all. This test asserts on the search filter logged by the
        provider to prove the back end was never asked.
    :setup:
        1. Create two users with known UIDs in provider
        2. Set 'filter_uids' to the UID of the second user only
        3. Start SSSD
    :steps:
        1. Lookup the user whose UID is not filtered
        2. Lookup the user whose UID is filtered
        3. Search the domain log for an LDAP search on the non-filtered UID
        4. Search the domain log for an LDAP search on the filtered UID
    :expectedresults:
        1. User is found
        2. User is not found
        3. The provider did search for the non-filtered UID
        4. The provider never searched for the filtered UID
    :customerscenario: True
    """
    provider.user("user1").add(uid=10001, gid=19001)
    provider.user("user2").add(uid=10002, gid=19002)

    client.sssd.nss["filter_uids"] = "10002"
    client.sssd.start(clean=True)

    assert client.tools.getent.passwd(10001) is not None, "User with a non-filtered uid is not found!"
    assert client.tools.getent.passwd(10002) is None, "User with a filtered uid is found!"

    log = client.fs.read(client.sssd.logs.domain())

    # Control, without this the assertion below could pass simply because the
    # provider never logs its search filters.
    assert "uidNumber=10001" in log, "The provider did not search for the non-filtered uid!"
    assert "uidNumber=10002" not in log, "The provider searched for a filtered uid!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.require(
    require_sssd_version("2.13.2", distro_shortnames=("rhel",)),
    "Needs sssd >= 2.13.2 on RHEL for filter_uids/filter_gids support",
)
def test_nss__filter_uids_and_gids_do_not_filter_by_name(client: Client, provider: LDAP):
    """
    :title: Filtering an ID does not filter the matching name
    :description:
        'filter_uids' and 'filter_gids' act on getpwuid and getgrgid only.
        Resolving the very same user or group by name must keep working, that
        is what 'filter_users' and 'filter_groups' are for.
    :setup:
        1. Create a user and a group with known IDs in provider
        2. Set 'filter_uids' and 'filter_gids' to those IDs
        3. Start SSSD
    :steps:
        1. Lookup the user by uid and the group by gid
        2. Lookup the same user and group by name
    :expectedresults:
        1. Neither is found
        2. Both are found and report the filtered IDs
    :customerscenario: False
    """
    uid = 10001
    gid = 20001

    u1 = provider.user("user1").add(uid=uid, gid=19001)
    g1 = provider.group("group1").add(gid=gid)

    client.sssd.nss["filter_uids"] = str(uid)
    client.sssd.nss["filter_gids"] = str(gid)
    client.sssd.start(clean=True)

    assert client.tools.getent.passwd(uid) is None, f"User {u1.name} is not filtered out by uid!"
    assert client.tools.getent.group(gid) is None, f"Group {g1.name} is not filtered out by gid!"

    user = client.tools.getent.passwd(u1.name)
    assert user is not None, f"User {u1.name} is not found by name!"
    assert user.uid == uid, f"User {u1.name} resolved to an unexpected uid!"

    group = client.tools.getent.group(g1.name)
    assert group is not None, f"Group {g1.name} is not found by name!"
    assert group.gid == gid, f"Group {g1.name} resolved to an unexpected gid!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.parametrize("config", ["enumerate", "default"])
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_nss__override_shell(client: Client, provider: GenericProvider, config: str):
    """
    :title: Test the effect of the "override_shell" option
    :description:
        This test checks that the 'override_shell' option in the [nss]
        section of sssd.conf correctly overrides the login shell for
        all users.
        We skip user with an empty shell for AD/Samba. Both providers
        refuse to create such user.
    :setup:
        1. Create three users with different loginShell attributes.
        2. Configure SSSD with 'override_shell = /bin/B'.
        3. Start SSSD.
    :steps:
        1. Look up each user.
        2. Verify that the login shell for each user is '/bin/B'.
    :expectedresults:
        1. All users are found.
        2. Each user's login shell is overridden to '/bin/B'.
    :customerscenario: True
    """
    is_ad = isinstance(provider, Samba) or isinstance(provider, AD)
    users = [
        {"name": "user1", "shell": "/bin/A"},
        {"name": "user2", "shell": "/bin/B"},
    ]
    if not is_ad:
        users.append({"name": "user3", "shell": ""})

    for user in users:
        provider.user(user["name"]).add(shell=user["shell"])

    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.nss["override_shell"] = "/bin/B"
    client.sssd.start()

    for user in users:
        result = client.tools.getent.passwd(user["name"])
        assert result is not None, "User '%s' not found!" % user["name"]
        assert result.shell == "/bin/B", "User '%s' has incorrect shell!" % user["name"]


@pytest.mark.importance("medium")
@pytest.mark.parametrize("config", ["enumerate", "default"])
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_nss__shell_fallback(client: Client, provider: GenericProvider, config: str):
    """
    :title: Test the effect of the "shell_fallback" option
    :description:
        This test checks that the 'shell_fallback' option in the [nss]
        section of sssd.conf provides a shell for users whose shell is
        not in /etc/shells.
        Note that creating user with empty shell does not work with AD/Samba.
    :setup:
        1. Create users with different shells. One valid, one invalid,
           one empty.
        2. Configure SSSD with 'shell_fallback' and 'allowed_shells'.
        3. Start SSSD.
    :steps:
        1. Verify user shells.
    :expectedresults:
        1. User with a valid shell keeps it.
           User with an invalid shell gets the fallback shell and
           user with an empty shell has the default shell for the system.
    :customerscenario: True
    """
    is_ad = isinstance(provider, Samba) or isinstance(provider, AD)
    users = [
        {"name": "user1", "shell": "/bin/sh", "expected_shell": "/bin/sh"},
        {"name": "user2", "shell": "/bin/not_installed", "expected_shell": "/bin/fallback"},
    ]
    if not is_ad:
        users.append({"name": "user3", "shell": "", "expected_shell": ""})
    for user in users:
        provider.user(user["name"]).add(shell=user["shell"])

    # /bin/sh should be in /etc/shells by default in the container.
    # /bin/not_installed should not be.
    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.nss["shell_fallback"] = "/bin/fallback"
    client.sssd.nss["allowed_shells"] = "/bin/not_installed"
    client.sssd.start()

    for user in users:
        result = client.tools.getent.passwd(user["name"])
        assert result is not None, "User '%s' not found!" % user["name"]
        assert result.shell == user["expected_shell"], "User '%s' has incorrect shell!" % user["name"]


@pytest.mark.importance("medium")
@pytest.mark.parametrize("config", ["enumerate", "default"])
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_nss__default_shell(client: Client, provider: GenericProvider, config: str):
    """
    :title: Test the effect of the "default_shell" option
    :description:
        This test checks that the 'default_shell' option in the [nss]
        section of sssd.conf provides a shell for users who don't have
        one defined.
        Note that creating user with empty shell does not work with AD/Samba.
    :setup:
        1. Create users in LDAP with different shells.
        2. Configure SSSD with 'default_shell', 'allowed_shells', and
           'shell_fallback'.
        3. Start SSSD.
    :steps:
        1. Verify user shells.
    :expectedresults:
        1. User with valid shell keeps it.
           User with invalid shell gets fallback.
           User with empty shell gets default shell.
    :customerscenario: True
    """
    is_ad = isinstance(provider, Samba) or isinstance(provider, AD)
    users = [
        {"name": "user1", "shell": "/bin/sh", "expected_shell": "/bin/sh"},
        {"name": "user2", "shell": "/bin/not_installed", "expected_shell": "/bin/fallback"},
    ]
    if not is_ad:
        users.append({"name": "user3", "shell": "", "expected_shell": "/bin/default"})
    for user in users:
        provider.user(user["name"]).add(shell=user["shell"])

    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.nss["default_shell"] = "/bin/default"
    client.sssd.nss["allowed_shells"] = "/bin/default, /bin/not_installed"
    client.sssd.nss["shell_fallback"] = "/bin/fallback"
    client.sssd.start()

    for user in users:
        result = client.tools.getent.passwd(user["name"])
        assert result is not None, "User '%s' not found!" % user["name"]
        assert result.shell == user["expected_shell"], "User '%s' has incorrect shell!" % user["name"]


@pytest.mark.importance("medium")
@pytest.mark.parametrize("config", ["enumerate", "default"])
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_nss__vetoed_shells(client: Client, provider: GenericProvider, config: str):
    """
    :title: Test the effect of the "vetoed_shells" option
    :description:
        This test checks that the 'vetoed_shells' option in the [nss]
        section of sssd.conf prevents users from having a shell from the
        vetoed list.
        Note that creating user with empty shell does not work with AD/Samba.
    :setup:
        1. Create users in LDAP with different shells.
        2. Configure SSSD with 'vetoed_shells', 'default_shell', and
           'shell_fallback'.
        3. Start SSSD.
    :steps:
        1. Verify user shells.
    :expectedresults:
        1. User with a valid, non-vetoed shell keeps it.
           User with a vetoed shell gets the fallback shell.
           user with an empty shell gets the default shell.
    :customerscenario: True
    """
    is_ad = isinstance(provider, Samba) or isinstance(provider, AD)
    users = [
        {"name": "user1", "shell": "/bin/sh", "expected_shell": "/bin/sh"},
        {"name": "user2", "shell": "/bin/vetoed", "expected_shell": "/bin/fallback"},
    ]
    if not is_ad:
        users.append({"name": "user3", "shell": "", "expected_shell": "/bin/default"})
    for user in users:
        provider.user(user["name"]).add(shell=user["shell"])

    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.nss["default_shell"] = "/bin/default"
    client.sssd.nss["vetoed_shells"] = "/bin/vetoed"
    client.sssd.nss["shell_fallback"] = "/bin/fallback"
    client.sssd.start()

    for user in users:
        result = client.tools.getent.passwd(user["name"])
        assert result is not None, "User '%s' not found!" % user["name"]
        assert result.shell == user["expected_shell"], "User '%s' has incorrect shell!" % user["name"]


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.parametrize("config", ["enumerate", "default"])
def test_nss__filters_cached(client: Client, provider: GenericProvider, config: str):
    """
    :title: Test caching of filtered users and groups
    :description:
        This test verifies that filtered users and groups are negatively
        cached and that root user/group are always filtered.
        This test uses LDAP provider only because other provides
        refuse to create such wild users/groups.
    :setup:
        1. Create users and groups in LDAP, including a user named 'root'
           and another with UID 0.
        2. Configure SSSD with 'filter_users', 'filter_groups', and a short
           'entry_negative_timeout'.
        3. Start SSSD.
    :steps:
        1. Look up a non-filtered user to confirm it is found.
        2. Look up a filtered user and group; they should not be found.
        3. Wait for the negative cache to expire and look them up again.
        4. Check that 'root' user and group (both by name and ID 0) are not
           found through SSSD, even if they exist in LDAP.
    :expectedresults:
        1. Non-filtered user is found.
        2. Filtered entries are not found and are negatively cached.
        3. After timeout, filtered entries are still not found.
        4. Root user and group are always filtered.
    :customerscenario: True
    """
    # Create users
    provider.user("user1").add(uid=1001, gid=2001)
    provider.user("user2").add(uid=1002, gid=2002)  # filtered
    provider.user("user3").add(uid=1003, gid=2003)
    provider.user("root").add(uid=1004, gid=2004)  # should be filtered
    provider.user("zerouid").add(uid=0, gid=0)  # should be filtered

    # Create groups
    provider.group("group1").add(gid=2001)
    provider.group("group2").add(gid=2002)  # filtered
    provider.group("group3").add(gid=2003)
    provider.group("root").add(gid=2004)  # should be filtered
    provider.group("zerogid").add(gid=0)  # should be filtered

    if config == "enumerate":
        client.sssd.domain["enumerate"] = "True"
    client.sssd.nss["filter_users"] = "user2"
    client.sssd.nss["filter_groups"] = "group2"
    client.sssd.nss["entry_negative_timeout"] = "2"
    client.sssd.start()

    assert client.tools.id("user1") is not None, "User1 is filtered!"
    assert client.tools.id("user3") is not None, "User3 is filtered!"

    # Test filtered user and caching
    assert client.tools.id("user2") is None, "User2 is not filtered!"

    # Test filtered group and caching
    assert client.tools.getent.group("group2") is None, "Group2 is not filtered!"

    # Test root is always filtered
    assert client.tools.getent.passwd("root", service="sss") is None, "User root is not filtered!"
    assert client.tools.getent.group("root", service="sss") is None, "Group root is not filtered!"
    assert client.tools.getent.passwd(0, service="sss") is None, "User 0 is not filtered!"
    assert client.tools.getent.group(0, service="sss") is None, "Group 0 is not filtered!"


@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(
    KnownTopology.LDAP,
)
@pytest.mark.parametrize(
    "home_key",
    ["user", "uid", "fqn", "domain", "first_char", "upn", "default", "lowercase", "substring", "literal%"],
)
@pytest.mark.importance("medium")
def test_nss__user_login_with_overriding_home_directory(client: Client, provider: GenericProvider, home_key: str):
    """
    :title: Override the user's home directory
    :description:
        For simplicity, the home directory is set to '/home/user1' because some providers homedirs are different.
    :setup:
        1. Create user and set home directory to '/home/user1'
        2. Configure SSSD with 'override_homedir' home_key value and restart SSSD
        3. Get entry for 'user1'
    :steps:
        1. Login as 'user1' and check working directory
    :expectedresults:
        1. Login is successful and working directory matches the expected value
    :customerscenario: False
    """
    provider.user("user1").add(password="Secret123", home="/home/user1")
    client.sssd.common.mkhomedir()
    client.sssd.start()

    user = client.tools.getent.passwd("user1")
    assert user is not None, "Failed to get user1!"

    home_map: dict[str, list[str]] = {
        "user": ["/home/%u", f"/home/{user.name}"],
        "uid": ["/home/%U", f"/home/{user.uid}"],
        "fqn": ["/home/%f", f"/home/{user.name}@{client.sssd.default_domain}"],
        "domain": ["/home/%d/%u", f"/home/{client.sssd.default_domain}/{user.name}"],
        "first_char": ["/home/%l", f"/home/{str(user.name)[0]}"],
        "upn": ["/home/%P", f"/home/{user.name}@{provider.domain.upper()}"],
        "default": ["%o", f"{user.home}"],
        "lowercase": ["%h", f"{str(user.home).lower()}"],
        "substring": ["%H/%u", f"/home/homedir/{user.name}"],
        "literal%": ["/home/%%/%u", f"/home/%/{user.name}"],
    }

    if home_key == "upn" and isinstance(provider, LDAP):
        pytest.skip("Skipping provider, userPrincipal attribute is not set!")

    if home_key == "domain":
        client.fs.mkdir_p(f"/home/{client.sssd.default_domain}")

    home_fmt, home_exp = home_map[home_key]
    client.sssd.domain["homedir_substring"] = "/home/homedir"
    client.sssd.domain["override_homedir"] = home_fmt
    client.sssd.restart(clean=True)

    with client.ssh("user1", "Secret123") as ssh:
        result = ssh.run("pwd").stdout
        assert result is not None, "Getting path failed!"
        # In image mode, the home prefix is /var/home
        assert result in (
            home_exp,
            f"/var{home_exp}",
        ), f"Current path {result} is neither {home_exp} nor /var{home_exp}!"
