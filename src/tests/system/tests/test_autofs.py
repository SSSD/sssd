"""
Automount Test Cases

:requirement: autofs
"""

from __future__ import annotations

import time

import pytest
from pytest_mh import mh_fixture
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.generic import GenericProvider
from sssd_test_framework.roles.ldap import LDAP
from sssd_test_framework.roles.nfs import NFS
from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup


@pytest.mark.importance("critical")
@pytest.mark.ticket(gh=6739)
@pytest.mark.parametrize("cache_first", [False, True])
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
@pytest.mark.parametrize("sssd_service_user", ("root", "sssd"))
@pytest.mark.require(
    lambda client, sssd_service_user: ((sssd_service_user == "root") or client.features["non-privileged"]),
    "SSSD was built without support for running under non-root",
)
def test_autofs__cache_first_set_to_true(
    client: Client, nfs: NFS, provider: GenericProvider, cache_first: bool, sssd_service_user: str
):
    """
    :title: Autofs works correctly with any cache_first value
    :setup:
        1. Create NFS export
        2. Create auto.master map
        3. Create auto.export map
        4. Add /var/export (auto.export) key to auto.master
        5. Add "NFS export" key as "export" to auto.export
        6. Enable autofs responder
        7. Set [autofs]/cache_first = $cache_first
        8. Start SSSD
        9. Reload autofs daemon
    :steps:
        1. Access /var/export/export
        2. Dump automount maps "automount -m"
    :expectedresults:
        1. Directory can be accessed and it is correctly mounted to the NFS share
        2. /var/export contains auto.export map and "export" key
    :customerscenario: False
    """
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key = auto_export.key("export").add(info=nfs_export)

    # Start SSSD
    client.sssd.common.autofs()
    client.sssd.autofs["cache_first"] = str(cache_first)
    client.sssd.start(service_user=sssd_service_user)

    # Reload automounter in order fetch updated maps
    client.automount.reload()

    # Check that we can mount the exported directory
    assert client.automount.mount("/var/export/export", nfs_export), "Unable to mount /var/export/export!"

    # Check that the maps are correctly fetched
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Automount maps do not match!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__propagate_offline_status_for_a_single_domain(client: Client, provider: GenericProvider):
    """
    :title: Autofs propagates offline status if a domain is offline
    :setup:
        1. Block traffic to the provider
        2. Enable autofs responder
        3. Start SSSD
        4. Reload autofs daemon
    :steps:
        1. Read autofs responder logs
    :expectedresults:
        1. cache_req returns "SSSD is offline" when data provider is offline for auto.master search
    :customerscenario: False
    """
    # Render the provider offline
    client.firewall.outbound.reject_host(provider)

    # Start SSSD
    client.sssd.common.autofs()
    client.sssd.start()

    # Reload automounter in order fetch updated maps
    client.automount.reload()

    # Check that offline status was returned from cache req
    log = client.fs.read(client.sssd.logs.autofs).splitlines()
    offline_status_propagated = False
    for index, line in enumerate(log):
        if "sbus_reply_check" in line and "SSSD is offline" in line:
            offline_status_propagated = True
            break

    assert offline_status_propagated, "Offline status not propagated!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__propagate_offline_status_for_multiple_domains(client: Client):
    """
    :title: Autofs propagates offline status if a domain is offline in multi domain environment
    :setup:
        1. Create two fake LDAP domains that will be offline (the provider is online but does not have autofs maps)
        2. Enable autofs responder
        3. Start SSSD
        4. Reload autofs daemon
    :steps:
        1. Read autofs responder logs
    :expectedresults:
        1. cache_req returns "SSSD is offline" when data provider is offline for auto.master search
    :customerscenario: False
    """
    # Create fake domains, these will be offline
    client.sssd.dom("fake1").update(
        enabled="true",
        id_provider="ldap",
        ldap_uri="ldap://fake1.test",
    )

    client.sssd.dom("fake2").update(
        enabled="true",
        id_provider="ldap",
        ldap_uri="ldap://fake2.test",
    )

    # Start SSSD
    client.sssd.common.autofs()
    client.sssd.start()

    # Reload automounter in order fetch updated maps
    client.automount.reload()

    # Check that offline status was returned from cache req
    log = client.fs.read(client.sssd.logs.autofs).splitlines()
    offline_status_propagated = False
    for index, line in enumerate(log):
        if "cache_req_process_result" in line and "Finished: Error" in line and "SSSD is offline" in line:
            if "Object [auto.master] was not found in cache" in log[index - 1]:
                offline_status_propagated = True
                break

    assert offline_status_propagated, "Offline status not propagated!"


@pytest.mark.importance("critical")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__works_with_some_offline_domains(client: Client, nfs: NFS, provider: GenericProvider):
    """
    :title: Autofs works if some domain is offline in multi domain environment
    :setup:
        1. Create NFS export
        2. Create auto.master map
        3. Create auto.export map
        4. Add /var/export (auto.export) key to auto.master
        5. Add "NFS export" key as "export" to auto.export
        6. Create two fake LDAP domains that will be offline (the provider is online)
        7. Enable autofs responder
        8. Start SSSD
        9. Reload autofs daemon
    :steps:
        1. Access /var/export/export
        2. Dump automount maps "automount -m"
    :expectedresults:
        1. Directory can be accessed and it is correctly mounted to the NFS share
        2. /var/export contains auto.export map and "export" key
    :customerscenario: False
    """

    # Create autofs maps
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key = auto_export.key("export").add(info=nfs_export)

    # Create fake domains, these will be offline
    client.sssd.dom("fake1").update(
        enabled="true",
        id_provider="ldap",
        ldap_uri="ldap://fake1.test",
    )

    client.sssd.dom("fake2").update(
        enabled="true",
        id_provider="ldap",
        ldap_uri="ldap://fake2.test",
    )

    # Start SSSD
    client.sssd.sssd["domain_resolution_order"] = f"fake1, fake2, {client.sssd.default_domain}"
    client.sssd.common.autofs()
    client.sssd.start()

    # Reload automounter in order fetch updated maps
    client.automount.reload()

    # Check that we can mount the exported directory
    assert client.automount.mount("/var/export/export", nfs_export), "Unable to mount /var/export/export!"

    # Check that the maps are correctly fetched
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Automount maps do not match!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__maps_are_served_from_cache_when_provider_is_offline(
    client: Client, nfs: NFS, provider: GenericProvider
):
    """
    :title: Automount maps are served from cache when provider is offline
    :description:
        Verifies that the autofs responder keeps serving cached automount maps after the
        provider becomes unreachable and SSSD is brought offline.
    :setup:
        1. Create NFS export
        2. Create auto.master map
        3. Create auto.export map
        4. Add /var/export (auto.export) key to auto.master
        5. Add "NFS export" key as "export" to auto.export
        6. Enable autofs responder
        7. Start SSSD
        8. Reload autofs daemon
    :steps:
        1. Access /var/export/export (populates cache)
        2. Block traffic to the provider and bring SSSD offline
        3. Reload autofs daemon
        4. Access /var/export/export again
        5. Dump automount maps "automount -m"
    :expectedresults:
        1. Directory is mounted to the NFS share
        2. SSSD is offline
        3. Autofs daemon reloads successfully
        4. Directory is still accessible from cache
        5. /var/export contains auto.export map and "export" key
    :customerscenario: False
    """
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key = auto_export.key("export").add(info=nfs_export)

    client.sssd.common.autofs()
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount("/var/export/export", nfs_export), "Unable to mount /var/export/export while online!"

    client.firewall.outbound.reject_host(provider)
    # Blocking traffic does not terminate existing connections, so explicitly bring SSSD
    # offline to make sure the provider is really treated as unreachable.
    client.sssd.bring_offline()
    client.automount.reload()

    assert client.automount.mount(
        "/var/export/export", nfs_export
    ), "Unable to mount /var/export/export while offline!"
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Automount maps do not match while offline!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__explicit_ldap_autofs_search_base_configures_lookup_scope(
    client: Client, nfs: NFS, provider: GenericProvider
):
    """
    :title: Automount maps are found when ldap_autofs_search_base is explicitly set
    :description:
        Verifies that automount maps are still discovered and mounted when the lookup subtree
        is restricted with the ldap_autofs_search_base option.
    :setup:
        1. Create NFS export
        2. Create auto.master map
        3. Create auto.export map
        4. Add /var/export (auto.export) key to auto.master
        5. Add "NFS export" key as "export" to auto.export
        6. Enable autofs responder
        7. Set ldap_autofs_search_base to the provider naming context
        8. Start SSSD
        9. Reload autofs daemon
    :steps:
        1. Access /var/export/export
        2. Dump automount maps "automount -m"
    :expectedresults:
        1. Directory can be accessed and it is correctly mounted to the NFS share
        2. /var/export contains auto.export map and "export" key
    :customerscenario: False
    """
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key = auto_export.key("export").add(info=nfs_export)

    client.sssd.common.autofs()
    client.sssd.domain["ldap_autofs_search_base"] = provider.naming_context
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount("/var/export/export", nfs_export), "Unable to mount /var/export/export!"
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Automount maps do not match!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__autofs_provider_none_serves_maps_from_warm_cache(client: Client, nfs: NFS, provider: GenericProvider):
    """
    :title: Automount maps are served from warm cache when autofs_provider is set to none
    :description:
        A warm cache is one already populated by earlier online lookups. Verifies that with
        autofs_provider = none (no live lookups) the maps are still served from that cache.
    :setup:
        1. Create NFS export
        2. Create auto.master map
        3. Create auto.export map
        4. Add /var/export (auto.export) key to auto.master
        5. Add "NFS export" key as "export" to auto.export
        6. Enable autofs responder
        7. Start SSSD
        8. Reload autofs daemon
    :steps:
        1. Access /var/export/export (populates cache)
        2. Configure autofs_provider = none and restart SSSD
        3. Reload autofs daemon
        4. Access /var/export/export
        5. Dump automount maps "automount -m"
    :expectedresults:
        1. Directory is mounted to the NFS share
        2. SSSD restarts with autofs_provider = none
        3. Autofs daemon reloads successfully
        4. Directory is still accessible from warm cache
        5. /var/export contains auto.export map and "export" key
    :customerscenario: False
    """
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key = auto_export.key("export").add(info=nfs_export)

    client.sssd.common.autofs()
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount(
        "/var/export/export", nfs_export
    ), "Unable to mount /var/export/export with provider!"

    client.sssd.domain["autofs_provider"] = "none"
    client.sssd.restart()
    client.automount.reload()

    assert client.automount.mount(
        "/var/export/export", nfs_export
    ), "Unable to mount /var/export/export with provider=none!"
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Automount maps do not match with provider=none!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__maps_are_loaded_when_autofs_provider_is_not_set(client: Client, nfs: NFS, provider: GenericProvider):
    """
    :title: Automount maps are loaded when autofs_provider is not explicitly set in sssd.conf
    :description:
        Verifies the default autofs_provider behavior when the key is absent from sssd.conf.
        SSSD should fall back to the id_provider and still serve automount maps.
    :setup:
        1. Create NFS export
        2. Create auto.master map
        3. Create auto.export map
        4. Add /var/export (auto.export) key to auto.master
        5. Add "NFS export" key as "export" to auto.export
        6. Enable autofs responder without setting autofs_provider
        7. Start SSSD
        8. Reload autofs daemon
    :steps:
        1. Access /var/export/export
        2. Dump automount maps "automount -m"
    :expectedresults:
        1. Directory can be accessed and it is correctly mounted to the NFS share
        2. /var/export contains auto.export map and "export" key
    :customerscenario: False
    """
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key = auto_export.key("export").add(info=nfs_export)

    client.sssd.common.autofs()
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount(
        "/var/export/export", nfs_export
    ), "Mount failed when autofs_provider is not explicitly set!"
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Automount maps not loaded with default autofs_provider!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__new_map_entries_added_to_provider_are_visible_after_reload(
    client: Client, nfs: NFS, provider: GenericProvider
):
    """
    :title: New automount map entries added to provider are visible after autofs reload
    :description:
        Verifies that a map key added on the provider while SSSD is running is picked up after
        an autofs reload, alongside the existing entries.
    :setup:
        1. Create two NFS exports
        2. Create auto.master map
        3. Create auto.export map
        4. Add /var/export (auto.export) key to auto.master
        5. Add only the first NFS export key to auto.export
        6. Enable autofs responder
        7. Start SSSD
        8. Reload autofs daemon
    :steps:
        1. Access /var/export/export1
        2. Add the second NFS export key to auto.export
        3. Reload autofs daemon
        4. Access /var/export/export2
        5. Dump automount maps "automount -m"
    :expectedresults:
        1. First export is mounted successfully
        2. Second key is added to the provider
        3. Autofs daemon reloads successfully
        4. Second export is mounted successfully
        5. /var/export contains both export1 and export2 keys
    :customerscenario: False
    """
    nfs_export1 = nfs.export("export1").add()
    nfs_export2 = nfs.export("export2").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key1 = auto_export.key("export1").add(info=nfs_export1)

    client.sssd.common.autofs()
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount("/var/export/export1", nfs_export1), "Unable to mount /var/export/export1!"

    key2 = auto_export.key("export2").add(info=nfs_export2)
    client.automount.reload()

    assert client.automount.mount("/var/export/export2", nfs_export2), "Unable to mount /var/export/export2!"

    maps = client.automount.dumpmaps()
    assert str(key1) in maps["/var/export"]["keys"], "export1 key missing from automount maps!"
    assert str(key2) in maps["/var/export"]["keys"], "export2 key missing from automount maps!"


@pytest.mark.importance("medium")
@pytest.mark.ticket(bz=1113639)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__maps_are_fetched_after_sssd_comes_back_online(client: Client, nfs: NFS, provider: GenericProvider):
    """
    :title: Automount maps are fetched after SSSD comes back online from offline
    :description:
        Verifies that SSSD fetches the automount maps from the provider once it reconnects,
        even when it originally started with an empty cache while the provider was unreachable.
    :setup:
        1. Create NFS export, autofs maps and keys
        2. Block traffic to the provider
        3. Start SSSD with a clean cache and autofs (SSSD comes up offline)
    :steps:
        1. Restore traffic to the provider and wait until SSSD is back online
        2. Reload autofs and dump the maps
        3. Access /var/export/export
    :expectedresults:
        1. SSSD is back online
        2. The auto.export map and "export" key are fetched from the provider
        3. Directory is mounted to the NFS share
    :customerscenario: True
    """
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    key = auto_export.key("export").add(info=nfs_export)

    client.firewall.outbound.reject_host(provider)
    client.sssd.common.autofs()
    client.sssd.start(clean=True)

    client.firewall.outbound.accept_host(provider)
    client.sssd.bring_online()

    assert client.sssd.default_domain is not None, "No default domain?"
    online = False
    for _ in range(10):
        if "Offline" not in client.sssctl.domain_status(client.sssd.default_domain, online=True).stdout:
            online = True
            break
        time.sleep(2)
    assert online, "SSSD did not come back online after restoring connectivity!"

    client.automount.reload()

    # Dump the maps to confirm they were fetched and to populate the indirect mount before access.
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Automount maps were not fetched after coming back online!"
    assert client.automount.mount(
        "/var/export/export", nfs_export
    ), "Unable to mount /var/export/export after coming back online!"


@pytest.mark.importance("high")
@pytest.mark.ticket(bz=1873715)
@pytest.mark.topology(KnownTopology.LDAP)
def test_autofs__duplicate_keys_are_case_sensitive(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: Automount keys that differ only in case are treated as distinct keys
    :description:
        Duplicate automount keys whose names differ only in capitalization (MIT vs mit) are
        treated as different keys, each resolving to its own NFS export.
    :setup:
        1. Create two NFS exports, autofs maps and keys (keys MIT and mit)
        2. Configure SSSD autofs with the automountMap/automount schema (cn as the key)
        3. Start SSSD and autofs
    :steps:
        1. Dump automount maps
        2. Access /var/export/MIT
        3. Access /var/export/mit
    :expectedresults:
        1. Both MIT and mit are present as separate keys
        2. /var/export/MIT is mounted to export1
        3. /var/export/mit is mounted to export2
    :customerscenario: True
    """
    nfs_export1 = nfs.export("export1").add()
    nfs_export2 = nfs.export("export2").add()

    base = ldap.ldap.naming_context

    # cn is matched case-insensitively in LDAP, so cn=MIT and cn=mit cannot both be RDNs; a unique
    # description attribute is used as the RDN instead while cn stays the key that SSSD serves.
    ldap.ldap.add(f"ou=auto.master,{base}", {"objectClass": ["top", "automountMap"], "ou": "auto.master"})
    ldap.ldap.add(f"ou=auto.home,{base}", {"objectClass": ["top", "automountMap"], "ou": "auto.home"})
    ldap.ldap.add(
        f"description=master-home,ou=auto.master,{base}",
        {
            "objectClass": ["top", "automount"],
            "description": "master-home",
            "cn": "/var/export",
            "automountInformation": "auto.home",
        },
    )
    ldap.ldap.add(
        f"description=key-MIT,ou=auto.home,{base}",
        {
            "objectClass": ["top", "automount"],
            "description": "key-MIT",
            "cn": "MIT",
            "automountInformation": nfs_export1.get(),
        },
    )
    ldap.ldap.add(
        f"description=key-mit2,ou=auto.home,{base}",
        {
            "objectClass": ["top", "automount"],
            "description": "key-mit2",
            "cn": "mit",
            "automountInformation": nfs_export2.get(),
        },
    )

    client.sssd.common.autofs()
    client.sssd.domain["ldap_autofs_map_object_class"] = "automountMap"
    client.sssd.domain["ldap_autofs_map_name"] = "ou"
    client.sssd.domain["ldap_autofs_entry_object_class"] = "automount"
    client.sssd.domain["ldap_autofs_entry_key"] = "cn"
    client.sssd.domain["ldap_autofs_entry_value"] = "automountInformation"
    client.sssd.start()
    client.automount.reload()

    # Dumping the maps also populates the indirect mount point so the keys can be accessed.
    keys = [k.split(" | ")[0] for k in client.automount.dumpmaps()["/var/export"]["keys"]]
    assert "MIT" in keys, f"MIT key is not served: {keys}"
    assert "mit" in keys, f"mit key is not served: {keys}"

    assert client.automount.mount("/var/export/MIT", nfs_export1), "Unable to mount /var/export/MIT!"
    assert client.automount.mount("/var/export/mit", nfs_export2), "Unable to mount /var/export/mit!"


@pytest.mark.importance("medium")
@pytest.mark.ticket(bz=1206221)
@pytest.mark.topology(KnownTopology.LDAP)
def test_autofs__all_keys_read_despite_ldap_sizelimit(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: All automount keys are accessible even when the LDAP look-through limit is exceeded
    :description:
        Each automount key must remain individually accessible even when the map has more keys
        than the Directory Server look-through limit. SSSD looks keys up on demand instead of
        enumerating the whole map, so every key must still mount.
    :setup:
        1. Create 20 NFS exports, autofs maps and keys
        2. Set nsslapd-lookthroughlimit and nsslapd-pagedlookthroughlimit to 10
        3. Start SSSD and autofs
    :steps:
        1. Access each of the 20 keys /var/export/export1 .. /var/export/export20
    :expectedresults:
        1. Every key is mounted successfully, none is lost to the look-through limit
    :customerscenario: True
    """
    auto_master = ldap.automount.map("auto.master").add()
    auto_home = ldap.automount.map("auto.home").add()
    auto_master.key("/var/export").add(info=auto_home)

    exports = []
    for i in range(1, 21):
        export = nfs.export(f"export{i}").add()
        exports.append(export)
        auto_home.key(f"export{i}").add(info=export)

    # The framework's LDAP backup only covers the naming context and cn=config itself, not this
    # cn=ldbm database child entry, so its original values are saved and restored manually.
    configdn = "cn=config,cn=ldbm database,cn=plugins,cn=config"
    limit_attrs = ["nsslapd-lookthroughlimit", "nsslapd-pagedlookthroughlimit"]
    original_limits = ldap.ldap.conn.search_s(configdn, 0, attrlist=limit_attrs)[0][1]  # 0 = SCOPE_BASE
    original_limits = {attr: [value.decode() for value in values] for attr, values in original_limits.items()}

    ldap.ldap.modify(configdn, replace={"nsslapd-lookthroughlimit": "10", "nsslapd-pagedlookthroughlimit": "10"})
    try:
        client.sssd.common.autofs()
        client.sssd.start()
        client.automount.reload()

        for i, export in enumerate(exports, start=1):
            assert client.automount.mount(
                f"/var/export/export{i}", export
            ), f"Key export{i} is not accessible with the look-through limit set!"
    finally:
        ldap.ldap.modify(configdn, replace=original_limits)


@pytest.mark.importance("high")
@pytest.mark.ticket(bz=2013218)
@pytest.mark.topology(KnownTopologyGroup.AnyProvider)
@pytest.mark.preferred_topology(KnownTopology.LDAP)
def test_autofs__unknown_mount_point_error_is_immediate(client: Client, nfs: NFS, provider: GenericProvider):
    """
    :title: Lookup of an unknown automount key fails immediately instead of being delayed
    :description:
        A lookup of a non-existent mount point must return an error quickly, it must not be
        delayed by the negative-cache timeout (~50s).
    :setup:
        1. Create NFS export, autofs maps and keys
        2. Start SSSD and autofs
    :steps:
        1. Access the valid /var/export/export mount point
        2. Access the unknown /var/export/non_existing_key mount point and measure the time
    :expectedresults:
        1. Directory is mounted to the NFS share
        2. The lookup fails in less than 5 seconds
    :customerscenario: True
    """
    nfs_export = nfs.export("export").add()
    auto_master = provider.automount.map("auto.master").add()
    auto_export = provider.automount.map("auto.export").add()
    auto_master.key("/var/export").add(info=auto_export)
    auto_export.key("export").add(info=nfs_export)

    client.sssd.common.autofs()
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount("/var/export/export", nfs_export), "Unable to mount valid mount point!"

    # Measure on the client in nanoseconds to avoid ssh round-trip overhead and 1s rounding.
    result = client.host.conn.run(
        "start=$(date +%s%N); stat /var/export/non_existing_key; rc=$?; "
        'end=$(date +%s%N); echo "elapsed_ms=$(((end - start) / 1000000))"; exit "$rc"',
        raise_on_error=False,
    )
    assert result.rc != 0, "Lookup of an unknown mount point unexpectedly succeeded!"

    elapsed_ms = int(next(line for line in result.stdout_lines if line.startswith("elapsed_ms=")).split("=")[1])
    assert elapsed_ms < 5000, f"Unknown mount point lookup was delayed ({elapsed_ms} ms), it should be immediate!"


@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.parametrize(
    "search_base",
    [
        pytest.param("rootdse", marks=pytest.mark.importance("medium")),
        pytest.param("inherited", marks=pytest.mark.importance("high")),
        pytest.param("explicit", marks=pytest.mark.importance("high")),
    ],
)
def test_autofs__ldap_search_base_selection(client: Client, ldap: LDAP, nfs: NFS, search_base: str):
    """
    :title: Autofs discovers, inherits, or overrides the LDAP search base
    :description:
        Exercise rootDSE discovery when no base is configured, inheritance from
        ldap_search_base, and an explicit ldap_autofs_search_base overriding it.
    :setup:
        1. Create NIS automount maps and an NFS export in a dedicated LDAP subtree
        2. Configure the selected search-base scenario and enable autofs
        3. Start SSSD with an empty cache
    :steps:
        1. Load automount maps and mount the export
        2. Read the domain log
    :expectedresults:
        1. The configured map and export are available; excluded maps are absent
        2. SSSD logs the selected search base or rootDSE discovery
    :customerscenario: False
    :requirement: autofs
    """
    subtree = ldap.ou("mount").add()
    other = ldap.ou("other-mounts").add()
    export = nfs.export("export").add()
    master = ldap.automount.map("auto.master", basedn=subtree).add()
    exports = ldap.automount.map("auto.export", basedn=subtree).add()
    master.key("/var/export").add(info=exports)
    key = exports.key("export").add(info=export)

    client.sssd.common.autofs()
    client.sssd.domain.pop("ldap_autofs_search_base", None)
    if search_base == "rootdse":
        client.sssd.domain.pop("ldap_search_base", None)
        expected_base = ldap.naming_context
    elif search_base == "inherited":
        client.sssd.domain["ldap_search_base"] = subtree.dn
        expected_base = subtree.dn
    else:
        other_master = ldap.automount.map("auto.master", basedn=other).add()
        excluded = ldap.automount.map("auto.excluded", basedn=other).add()
        other_master.key("/var/excluded").add(info=excluded)
        excluded.key("export").add(info=export)
        client.sssd.domain["ldap_search_base"] = other.dn
        client.sssd.domain["ldap_autofs_search_base"] = subtree.dn
        expected_base = subtree.dn

    client.sssd.start(clean=True)
    client.automount.reload()
    assert client.automount.dumpmaps() == {
        "/var/export": {"map": "auto.export", "keys": [str(key)]},
    }, "Autofs did not restrict lookup to the selected LDAP search base!"
    assert client.automount.mount("/var/export/export", export), "Unable to mount the discovered export!"

    log = client.fs.read(client.sssd.logs.domain())
    if search_base == "rootdse":
        assert "Got rootdse" in log, "SSSD did not discover the rootDSE!"
        assert f"Setting option [ldap_autofs_search_base] to [{expected_base}]" in log
    elif search_base == "inherited":
        assert f"Option ldap_autofs_search_base set to {expected_base}" in log
    else:
        assert f"Search base added: [AUTOFS][{expected_base}][SUBTREE]" in log


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP)
def test_autofs__provider_none_disables_map_loading(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: autofs_provider=none cannot load maps into an empty cache
    :setup:
        1. Create NIS automount maps and an NFS export
        2. Configure autofs_provider=none and an explicit autofs search base
        3. Start SSSD with an empty cache
    :steps:
        1. Load automount maps
        2. Access the configured export
    :expectedresults:
        1. The provider's map is absent
        2. The export cannot be accessed
    :customerscenario: False
    :requirement: autofs
    """
    export = nfs.export("export").add()
    master = ldap.automount.map("auto.master").add()
    exports = ldap.automount.map("auto.export").add()
    master.key("/var/autofs-disabled").add(info=exports)
    exports.key("export").add(info=export)

    client.sssd.common.autofs()
    client.sssd.domain["autofs_provider"] = "none"
    client.sssd.domain["ldap_autofs_search_base"] = f"ou=autofs,{ldap.naming_context}"
    client.sssd.start(clean=True)
    client.automount.reload()

    assert "/var/autofs-disabled" not in client.automount.dumpmaps(), "Maps were loaded with provider=none!"
    result = client.host.conn.exec(["timeout", "10", "ls", "-d", "/var/autofs-disabled/export"], raise_on_error=False)
    assert result.rc not in (0, 124), "The disabled export was accessible or its lookup timed out!"


@pytest.mark.importance("medium")
@pytest.mark.ticket(bz=822404)
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.parametrize("map_type", ["direct", "indirect", "home"])
def test_autofs__nis_schema_attributes_and_mounts(client: Client, ldap: LDAP, nfs: NFS, map_type: str):
    """
    :title: Configured NIS schema attributes support direct, indirect, and home maps
    :setup:
        1. Create a NIS map of the selected type and an NFS export
        2. Explicitly configure the NIS map and entry attribute names
        3. Start SSSD and autofs
    :steps:
        1. Access the configured mount point
        2. Read the domain log
    :expectedresults:
        1. The correct NFS export is mounted
        2. All five configured NIS schema options are logged
    :customerscenario: False
    :requirement: autofs
    """
    export = nfs.export("export").add()
    master = ldap.automount.map("auto.master").add()
    exports = ldap.automount.map(f"auto.{map_type}").add()
    if map_type == "direct":
        client.fs.mkdir("/var/autofs-direct")
        master.key("/-").add(info=exports)
        path = "/var/autofs-direct/export"
        exports.key(path).add(info=export)
    elif map_type == "home":
        master.key("/var/autofs-home").add(info=exports)
        # Home maps commonly substitute the requested user name in a wildcard entry.
        exports.key("*").add(info=f"-fstype=nfs,rw {export.hostname}:{nfs.exports_dir}/&")
        path = "/var/autofs-home/export"
    else:
        master.key("/var/export").add(info=exports)
        exports.key("export").add(info=export)
        path = "/var/export/export"

    options = {
        "ldap_autofs_map_object_class": "nisMap",
        "ldap_autofs_map_name": "nisMapName",
        "ldap_autofs_entry_object_class": "nisObject",
        "ldap_autofs_entry_key": "cn",
        "ldap_autofs_entry_value": "nisMapEntry",
    }
    client.sssd.common.autofs()
    client.sssd.domain.update(options)
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount(path, export), f"Unable to mount the {map_type} map export!"
    log = client.fs.read(client.sssd.logs.domain())
    for option, value in options.items():
        assert f"Option {option} has value {value}" in log, f"NIS option {option} was not applied!"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.usefixtures("autofs_local_master")
def test_autofs__entry_cache_autofs_timeout_controls_cache_ttl(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: Autofs reuses cached LDAP entries until entry_cache_autofs_timeout expires
    :setup:
        1. Create an indirect NIS map and two NFS exports
        2. Use a local master map and set entry_cache_autofs_timeout=30
        3. Start SSSD and autofs
    :steps:
        1. Load and mount the original key
        2. Update its LDAP location and read the map before cache expiry
        3. Wait for expiry, read the map, and mount the key again
    :expectedresults:
        1. The original export is mounted and LDAP is searched
        2. The old location is returned without another LDAP search
        3. LDAP is searched again and the updated export is mounted
    :customerscenario: False
    :requirement: autofs
    """
    old = nfs.export("old").add()
    new = nfs.export("new").add()
    exports = ldap.automount.map("auto.export").add()
    key = exports.key("export").add(info=old)
    old_key = str(key)
    # Reading auto.master invalidates SSSD's autofs maps. A local master avoids
    # that forced refresh, so this test measures the configured cache TTL.
    client.fs.write("/etc/auto.master", "/var/export sss:auto.export\n")
    client.sssd.common.autofs()
    client.sssd.domain["entry_cache_autofs_timeout"] = "30"
    client.sssd.start()
    started = time.monotonic()
    client.automount.reload()
    assert client.automount.mount("/var/export/export", old), "Initial export did not mount!"
    assert _autofs_dump_keys(client) == [old_key]
    log_path = client.sssd.logs.domain()
    log = client.fs.read(log_path)
    search = "Searching for automount map entries with base"
    assert search in log, "Initial map lookup did not search LDAP!"

    key.modify(info=new)
    assert _autofs_dump_keys(client) == [old_key], "Map expired before its TTL!"
    assert time.monotonic() - started < 30, "Setup exceeded the cache TTL; the pre-expiry check is invalid!"
    assert search not in client.fs.read(log_path)[len(log) :], "An unexpired map was fetched from LDAP again!"

    time.sleep(31)
    log_offset = len(client.fs.read(log_path))
    assert _autofs_dump_keys(client) == [str(key)], "Expired map was not refreshed!"
    assert search in client.fs.read(log_path)[log_offset:], "Expired map lookup did not search LDAP!"
    assert client.automount.mount("/var/export/export", new), "Updated export did not mount after expiry!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.usefixtures("autofs_local_master")
def test_autofs__updated_key_location_visible_after_cache_expiry(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: A direct map uses the updated LDAP location after cache expiry
    :setup:
        1. Create a direct NIS map pointing to the first of two NFS exports
        2. Use a local master map and set entry_cache_autofs_timeout=10
        3. Start SSSD and autofs
    :steps:
        1. Mount the original export
        2. Update the key's location in LDAP
        3. Wait for cache expiry and restart only autofs
        4. Mount the same key again
    :expectedresults:
        1. The first export is mounted
        2. LDAP contains the new location
        3. Autofs restarts while SSSD continues running
        4. The second export is mounted at the original path
    :customerscenario: False
    :requirement: autofs
    """
    old = nfs.export("old").add()
    new = nfs.export("new").add()
    direct = ldap.automount.map("auto.direct").add()
    key = direct.key("/var/autofs-direct/export").add(info=old)
    client.fs.mkdir("/var/autofs-direct")
    client.fs.write("/etc/auto.master", "/- sss:auto.direct\n")
    client.sssd.common.autofs()
    client.sssd.domain["entry_cache_autofs_timeout"] = "10"
    client.sssd.start()
    client.automount.reload()

    assert client.automount.mount(key.name, old), "Original direct-map export did not mount!"
    key.modify(info=new)
    time.sleep(11)
    client.svc.restart("autofs")
    assert client.automount.mount(key.name, new), "Updated direct-map export did not mount!"


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.usefixtures("autofs_local_master")
def test_autofs__deleted_map_key_inaccessible_after_cache_expiry(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: A deleted direct-map key stops exposing its NFS content after cache expiry
    :setup:
        1. Create a direct NIS map and an NFS export containing a marker file
        2. Use a local master map and set entry_cache_autofs_timeout=10
        3. Start SSSD and autofs
    :steps:
        1. Read the exported marker and unmount the NFS share
        2. Delete the map key from LDAP
        3. Wait for cache expiry and restart autofs
        4. Try to read the marker again
    :expectedresults:
        1. The initial marker is accessible
        2. The LDAP key is removed
        3. Autofs reloads the expired direct map
        4. NFS content is inaccessible and no NFS mount remains at the old path
    :customerscenario: False
    :requirement: autofs
    """
    export = nfs.export("export").add()
    nfs.fs.write(f"{export.fullpath}/marker", "exported data\n")
    direct = ldap.automount.map("auto.direct").add()
    key = direct.key("/var/autofs-direct/export").add(info=export)
    client.fs.mkdir("/var/autofs-direct")
    client.fs.write("/etc/auto.master", "/- sss:auto.direct\n")
    client.sssd.common.autofs()
    client.sssd.domain["entry_cache_autofs_timeout"] = "10"
    client.sssd.start()
    client.automount.reload()

    assert client.fs.read(f"{key.name}/marker").strip() == "exported data"
    client.host.conn.exec(["umount", key.name])
    key.delete()
    time.sleep(11)
    client.svc.restart("autofs")

    # An empty underlying directory may survive a direct mount's removal.
    # Check exported content rather than treating that directory as an NFS mount.
    result = client.host.conn.exec(["timeout", "10", "cat", f"{key.name}/marker"], raise_on_error=False)
    assert result.rc not in (0, 124), "Deleted key still exposes NFS content or its lookup hangs!"
    result = client.host.conn.exec(
        ["findmnt", "-rn", "-t", "nfs,nfs4", "--mountpoint", key.name], raise_on_error=False
    )
    assert result.rc == 1, "The deleted key still has an NFS mount!"


@pytest.mark.importance("high")
@pytest.mark.ticket(bz=870045)
@pytest.mark.topology(KnownTopology.LDAP)
def test_autofs__master_map_reread_on_autofs_restart(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: Restarting autofs refreshes auto.master even before the cache TTL expires
    :setup:
        1. Create a NIS master map, an indirect map, and an NFS export
        2. Set entry_cache_autofs_timeout=600 and start SSSD and autofs
    :steps:
        1. Mount the initial export
        2. Add a second indirect map and its master-map reference to LDAP
        3. Restart only autofs and mount the new export before cache expiry
        4. Check the master-map refresh log and dumped maps
    :expectedresults:
        1. The initial export is mounted
        2. The additional map exists on LDAP
        3. The new mount works without restarting SSSD or expiring its cache
        4. auto.master was refreshed and both mount points are present
    :customerscenario: True
    :requirement: autofs
    """
    export = nfs.export("export").add()
    master = ldap.automount.map("auto.master").add()
    first = ldap.automount.map("auto.first").add()
    master.key("/var/first").add(info=first)
    key1 = first.key("export").add(info=export)
    client.sssd.common.autofs()
    client.sssd.domain["entry_cache_autofs_timeout"] = "600"
    client.sssd.start()
    started = time.monotonic()
    client.automount.reload()
    assert client.automount.mount("/var/first/export", export), "Initial map did not mount!"

    second = ldap.automount.map("auto.second").add()
    master.key("/var/second").add(info=second)
    key2 = second.key("export").add(info=export)
    log_path = client.sssd.logs.domain()
    offset = len(client.fs.read(log_path))
    client.svc.restart("autofs")
    assert client.automount.mount("/var/second/export", export), "Restart did not discover the new master entry!"
    assert time.monotonic() - started < 600, "The master-map TTL expired before the restart check!"
    assert "Requested refresh for: auto.master" in client.fs.read(log_path)[offset:]
    assert client.automount.dumpmaps() == {
        "/var/first": {"map": "auto.first", "keys": [str(key1)]},
        "/var/second": {"map": "auto.second", "keys": [str(key2)]},
    }, "Restart did not load both master-map entries!"


@pytest.mark.importance("high")
@pytest.mark.ticket(bz=[876531, 894428])
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.usefixtures("autofs_local_master")
@pytest.mark.parametrize("scope", ["all", "map", "domain"])
def test_autofs__sss_cache_invalidates_autofs_map_entries(client: Client, ldap: LDAP, nfs: NFS, scope: str):
    """
    :title: sss_cache invalidates all or selected autofs maps before their normal expiry
    :setup:
        1. Create two NIS maps pointing to an original NFS export
        2. Use a local master map and set entry_cache_autofs_timeout=600
        3. Populate both maps in SSSD's persistent cache
    :steps:
        1. Change both LDAP map locations
        2. Read the populated maps and their entries from SSSD's persistent cache
        3. Run sss_cache -A, -a auto.export, or -a auto.export --domain DOMAIN
        4. Read the cache expiration timestamps without looking up the maps
        5. Restart SSSD with its persistent cache intact and mount the invalidated key
    :expectedresults:
        1. LDAP has the new locations
        2. Both maps and their entries are cached and unexpired
        3. sss_cache succeeds without map lookup or invalidation errors
        4. Selected maps and entries are expired; the non-selected map is unchanged
        5. The invalidated key mounts the new NFS export
    :customerscenario: True
    :requirement: autofs
    """
    old = nfs.export("old").add()
    new = nfs.export("new").add()
    exports = ldap.automount.map("auto.export").add()
    other = ldap.automount.map("auto.other").add()
    key = exports.key("export").add(info=old)
    other_key = other.key("other").add(info=old)
    old_key, old_other = str(key), str(other_key)
    client.fs.write("/etc/auto.master", "/var/export sss:auto.export\n/var/other sss:auto.other\n")
    client.sssd.common.autofs()
    client.sssd.domain["entry_cache_autofs_timeout"] = "600"
    client.sssd.start()
    started = time.monotonic()
    keys = _autofs_dump_keys(client)
    assert set(keys) == {old_key, old_other}, "Initial maps did not contain both original keys!"
    key.modify(info=new)
    other_key.modify(info=new)

    assert client.sssd.default_domain is not None
    cache = f"/var/lib/sss/db/cache_{client.sssd.default_domain}.ldb"
    now = int(client.host.conn.exec(["date", "+%s"]).stdout.strip())
    before = {}
    for name in ("auto.export", "auto.other"):
        dn = f"name={name},cn=autofsmaps,cn=custom,cn={client.sssd.default_domain},cn=sysdb"
        before[name] = client.ldb.search(cache, basedn=dn)
        assert len(before[name]) == 2, f"Expected one cached map and one cached entry for {name}!"
        for attrs in before[name].values():
            assert int(attrs["dataExpireTimestamp"][0]) > now, f"{name} was already expired!"
    args = ["sss_cache", "--debug", "10"]
    if scope == "all":
        args.append("-A")
    else:
        args.extend(["-a", "auto.export"])
        if scope == "domain":
            assert client.sssd.default_domain is not None
            args.extend(["--domain", client.sssd.default_domain])
    result = client.host.conn.exec(args)
    assert result.rc == 0, f"sss_cache exited with {result.rc}: {result.stderr}"
    # NSS memory-cache lock retries can log "Failed" before falling back to
    # SIGHUP. Check autofs errors here and verify actual invalidation below.
    for error in ("No cache object matched", "No such autofs map", "Couldn't invalidate", "Could not invalidate"):
        assert error.lower() not in result.stderr.lower(), f"sss_cache reported an error: {result.stderr}"

    assert time.monotonic() - started < 600, "Cache expired naturally before invalidation was verified!"
    # Check sss_cache's effect before restarting SSSD or looking up any map:
    # those operations may independently refresh the cache and mask a failure.
    for name, records in before.items():
        dn = f"name={name},cn=autofsmaps,cn=custom,cn={client.sssd.default_domain},cn=sysdb"
        after = client.ldb.search(cache, basedn=dn)
        assert after.keys() == records.keys(), f"sss_cache removed cached records for {name}!"
        if scope == "all" or name == "auto.export":
            for attrs in after.values():
                assert attrs["dataExpireTimestamp"] == ["1"], f"sss_cache did not expire {name}!"
            assert after[dn]["enumerationExpireTimestamp"] == ["1"], f"Enumeration of {name} was not expired!"
        else:
            assert after == records, "sss_cache changed the non-selected map!"

    client.sssd.restart(clean=False)
    client.automount.reload()
    assert client.automount.mount("/var/export/export", new), "Invalidated key did not mount the updated export!"


@pytest.mark.importance("high")
@pytest.mark.ticket(bz=811987)
@pytest.mark.topology(KnownTopology.LDAP)
@pytest.mark.parametrize("scenario", ["legacy-mount", "path-max-dump"])
def test_autofs__path_max_length_keys(client: Client, ldap: LDAP, nfs: NFS, scenario: str):
    """
    :title: Long direct-map keys are returned intact and the legacy long key mounts
    :setup:
        1. Read PATH_MAX and NAME_MAX from the client's /var filesystem
        2. Construct a 242-byte legacy mount key or a PATH_MAX minus one byte enumeration key
        3. Create the NIS direct map and an NFS export
        4. Start SSSD
    :steps:
        1. Dump the map and verify the full key is returned intact
        2. For the legacy mount scenario, start autofs and access the long direct-map key
    :expectedresults:
        1. SSSD returns the complete key and its NFS location
        2. For the legacy mount scenario, the NFS export is mounted at the complete 242-byte path
    :customerscenario: True
    :requirement: autofs
    """
    path_max = int(client.host.conn.exec(["getconf", "PATH_MAX", "/var"]).stdout.strip())
    name_max = int(client.host.conn.exec(["getconf", "NAME_MAX", "/var"]).stdout.strip())
    # The legacy BZ811987 case used a 242-byte path. Autofs lookup(sss)
    # limits mount keys to KEY_MAX_LEN (NAME_MAX), independently of SSSD's
    # PATH_MAX key limit. Exercise the latter through map enumeration.
    target_length = 242 if scenario == "legacy-mount" else path_max - 1
    path = "/var/autofs-long"
    while len(path) < target_length:
        remaining = target_length - len(path)
        # Leave room for a slash and at least one byte in the final component.
        length = min(name_max, 16 if scenario == "legacy-mount" else name_max, remaining - 1)
        if remaining - length - 1 == 1:
            length -= 1
        assert length > 0, "Unable to construct the long path within NAME_MAX!"
        path += "/" + "x" * length
    assert len(path.encode()) == target_length
    if scenario == "legacy-mount":
        client.fs.mkdir("/var/autofs-long")
        client.host.conn.exec(["mkdir", "-p", path])
    export = nfs.export("export").add()
    master = ldap.automount.map("auto.master").add()
    direct = ldap.automount.map("auto.direct").add()
    master.key("/-").add(info=direct)
    key = direct.key(path).add(info=export)

    client.sssd.common.autofs()
    client.sssd.start()
    assert str(key) in _autofs_dump_keys(client), f"The {target_length}-byte key was missing or truncated!"
    if scenario == "legacy-mount":
        client.automount.reload()
        assert client.automount.mount(path, export), f"Unable to mount the {target_length}-byte direct-map key!"


@pytest.mark.importance("medium")
@pytest.mark.ticket(bz=967636)
@pytest.mark.topology(KnownTopology.LDAP)
def test_autofs__dumpmaps_returns_complete_map_with_many_entries(client: Client, ldap: LDAP, nfs: NFS):
    """
    :title: Ten consecutive map dumps return all 250 NIS automount entries
    :setup:
        1. Create a NIS master map and an indirect map with 250 distinct keys
        2. Point all keys to an NFS export
        3. Start SSSD and autofs
    :steps:
        1. Dump automount maps ten times
        2. Mount the first and last entries
    :expectedresults:
        1. Every dump contains exactly the same complete set of 250 keys and locations
        2. Both exports mount correctly
    :customerscenario: True
    :requirement: autofs
    """
    export = nfs.export("export").add()
    master = ldap.automount.map("auto.master").add()
    exports = ldap.automount.map("auto.export").add()
    master.key("/var/export").add(info=exports)
    expected = {str(exports.key(f"key{i}").add(info=export)) for i in range(250)}
    client.sssd.common.autofs()
    client.sssd.start()
    client.automount.reload()

    for attempt in range(10):
        maps = client.automount.dumpmaps()
        assert "/var/export" in maps, f"Dump {attempt + 1} is missing the automount map!"
        assert maps["/var/export"]["map"] == "auto.export"
        keys = maps["/var/export"]["keys"]
        assert len(keys) == 250, f"Dump {attempt + 1} returned {len(keys)} entries instead of 250!"
        assert set(keys) == expected, f"Dump {attempt + 1} contains missing or unexpected entries!"
    assert client.automount.mount("/var/export/key0", export), "First key did not mount!"
    assert client.automount.mount("/var/export/key249", export), "Last key did not mount!"


def _autofs_dump_keys(client: Client) -> list[str]:
    """Read key lines without the framework's instance-type-only map parser.

    Explicit sss maps in a local master file are printed as ``type: sss``;
    AutomountUtils.dumpmaps() only recognizes ``instance type(s): sss``.
    These tests use distinct key names to distinguish the cached maps.
    """
    result = client.host.conn.run("automount -m")
    return [line.strip() for line in result.stdout.splitlines() if " | " in line]


@mh_fixture()
def autofs_local_master(client: Client):
    """Use a file master map so cache tests do not implicitly invalidate auto.master.

    The indirect and direct maps still use SSSD. Only the master map bypasses
    NSS; selecting an absolute file name prevents an sss-first nsswitch entry
    from invalidating the cache under test. Files are restored by client.fs.
    """
    client.fs.sed(r"/^[[:space:]]*master_map_name[[:space:]]*=/d", "/etc/autofs.conf", args=["-i"])
    client.fs.sed(
        r"/^\[[[:space:]]*autofs[[:space:]]*\]/a master_map_name = /etc/auto.master",
        "/etc/autofs.conf",
        args=["-i"],
    )
