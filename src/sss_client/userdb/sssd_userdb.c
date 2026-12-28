/*
    SSSD

    sssd_userdb - systemd userdb (varlink) provider for SSSD (proof of concept)

    This standalone, socket-activated helper answers the systemd
    "io.systemd.UserDatabase" varlink interface
    (https://systemd.io/USER_GROUP_API/) using data served by SSSD.

    Design notes:

      * It is NOT an SSSD responder: it has no monitor/confdb integration and
        cannot be enabled through sssd.conf. Its only on-switch is enabling the
        systemd socket unit io.sssd.userdb.socket (shipped disabled by default).

      * Data is fetched by calling SSSD's NSS module (libnss_sss) functions
        _nss_sss_* DIRECTLY rather than through glibc NSS. This avoids a
        recursion loop (glibc NSS -> nss-systemd -> userdb multiplexer -> this
        provider -> glibc NSS -> ...) which systemd does not guard against for
        third-party providers, and ensures only SSSD data is served.

      * The _nss_sss_* calls are synchronous/blocking. Concurrency is handled by
        per-connection socket activation (Accept=yes): systemd spawns one
        short-lived instance per connection, so a slow backend blocks only that
        instance. SCALING NOTE: the userdb multiplexer fans every lookup out to
        all providers in parallel (including misses for records SSSD does not
        own), so this socket can be hit frequently. If exec-per-connection
        becomes too costly, switch to a single long-lived Accept=no listener
        that fork()s per connection (COW fork, no re-exec / lib re-init): the
        child close_range()s inherited fds, builds a fresh sd_varlink on the
        connection fd, performs the _nss_sss_* lookup, writes the reply and
        _exit()s, while the parent never calls NSS (so libnss_sss's cached
        socket fd is never inherited) and reaps children via
        sd_event_add_child(). A fully asynchronous responder is the step beyond
        that.

    PoC scope: only the fields available from the standard NSS interface are
    populated. Enumeration, the privileged record section and SSSD-specific
    extras (SSH keys, certificates, account expiry, e-mail) are out of scope.

    Copyright (C) 2026 Red Hat

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include <errno.h>
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>
#include <systemd/sd-json.h>
#include <systemd/sd-varlink.h>

/* The varlink "service" field each request must carry; equals the basename of
 * the socket in /run/systemd/userdb/. */
#define USERDB_SERVICE "io.sssd"

#define UDB_METHOD_GET_USER_RECORD  "io.systemd.UserDatabase.GetUserRecord"
#define UDB_METHOD_GET_GROUP_RECORD "io.systemd.UserDatabase.GetGroupRecord"
#define UDB_METHOD_GET_MEMBERSHIPS  "io.systemd.UserDatabase.GetMemberships"

#define UDB_ERROR_NO_RECORD_FOUND          "io.systemd.UserDatabase.NoRecordFound"
#define UDB_ERROR_BAD_SERVICE              "io.systemd.UserDatabase.BadService"
#define UDB_ERROR_SERVICE_NOT_AVAILABLE    "io.systemd.UserDatabase.ServiceNotAvailable"
#define UDB_ERROR_ENUMERATION_NOT_SUPPORTED "io.systemd.UserDatabase.EnumerationNotSupported"

/* UIDs below this boundary are reported with disposition "system". */
#define SSSD_USERDB_SYSTEM_UID_MAX 1000

/* NSS _r buffer growth bounds. */
#define NSS_BUFLEN_START (1024)
#define NSS_BUFLEN_MAX   (1024 * 1024)

#ifndef UID_INVALID
#define UID_INVALID ((uid_t) -1)
#endif
#ifndef GID_INVALID
#define GID_INVALID ((gid_t) -1)
#endif

/* libnss_sss (SSSD NSS module) entry points. The same client sources are built
 * in-tree as a static convenience library (libsss_nss_static.la) and linked
 * into this binary, so these functions are resolved statically. They are
 * declared here because the NSS module ships no public header for direct use. */
extern enum nss_status _nss_sss_getpwnam_r(const char *name,
                                           struct passwd *result,
                                           char *buffer, size_t buflen,
                                           int *errnop);
extern enum nss_status _nss_sss_getpwuid_r(uid_t uid, struct passwd *result,
                                           char *buffer, size_t buflen,
                                           int *errnop);
extern enum nss_status _nss_sss_getgrnam_r(const char *name,
                                           struct group *result,
                                           char *buffer, size_t buflen,
                                           int *errnop);
extern enum nss_status _nss_sss_getgrgid_r(gid_t gid, struct group *result,
                                           char *buffer, size_t buflen,
                                           int *errnop);
extern enum nss_status _nss_sss_initgroups_dyn(const char *user, gid_t group,
                                               long int *start, long int *size,
                                               gid_t **groups, long int limit,
                                               int *errnop);

/* Result of a wrapped NSS lookup. */
enum nss_lookup_result {
    NSS_LOOKUP_SUCCESS = 0,
    NSS_LOOKUP_NOTFOUND,
    NSS_LOOKUP_UNAVAIL,
};

struct lookup_parameters {
    const char *service;
    const char *user_name;
    const char *group_name;
    uid_t uid;
    gid_t gid;
};

static bool str_isempty(const char *s)
{
    return s == NULL || s[0] == '\0';
}

/* Map an NSS lookup outcome to the appropriate varlink reply/error. Only call
 * for the NOTFOUND / UNAVAIL cases. */
static int reply_nss_failure(sd_varlink *link, enum nss_lookup_result res)
{
    if (res == NSS_LOOKUP_UNAVAIL) {
        return sd_varlink_error(link, UDB_ERROR_SERVICE_NOT_AVAILABLE, NULL);
    }
    return sd_varlink_error(link, UDB_ERROR_NO_RECORD_FOUND, NULL);
}

/* Generic ERANGE-retry loop around a getXXbyYY_r style callback. */
#define NSS_LOOKUP_R(nss_call)                                              \
    ({                                                                     \
        enum nss_lookup_result _ret = NSS_LOOKUP_UNAVAIL;                   \
        size_t _buflen = NSS_BUFLEN_START;                                 \
        char *_buf = NULL;                                                 \
        for (;;) {                                                         \
            char *_nbuf = realloc(_buf, _buflen);                          \
            if (_nbuf == NULL) { _ret = NSS_LOOKUP_UNAVAIL; break; }        \
            _buf = _nbuf;                                                  \
            int _err = 0;                                                  \
            enum nss_status _st = (nss_call);                              \
            if (_st == NSS_STATUS_SUCCESS) { _ret = NSS_LOOKUP_SUCCESS; break; } \
            if (_st == NSS_STATUS_NOTFOUND) { _ret = NSS_LOOKUP_NOTFOUND; break; } \
            if (_st == NSS_STATUS_TRYAGAIN && _err == ERANGE               \
                    && _buflen < NSS_BUFLEN_MAX) {                         \
                _buflen *= 2;                                              \
                continue;                                                 \
            }                                                             \
            _ret = NSS_LOOKUP_UNAVAIL;                                     \
            break;                                                        \
        }                                                                 \
        *_bufp = _buf;                                                    \
        _ret;                                                             \
    })

static enum nss_lookup_result nss_getpwnam(const char *name,
                                           struct passwd *pwd, char **_bufp)
{
    return NSS_LOOKUP_R(_nss_sss_getpwnam_r(name, pwd, _buf, _buflen, &_err));
}

static enum nss_lookup_result nss_getpwuid(uid_t uid,
                                           struct passwd *pwd, char **_bufp)
{
    return NSS_LOOKUP_R(_nss_sss_getpwuid_r(uid, pwd, _buf, _buflen, &_err));
}

static enum nss_lookup_result nss_getgrnam(const char *name,
                                           struct group *grp, char **_bufp)
{
    return NSS_LOOKUP_R(_nss_sss_getgrnam_r(name, grp, _buf, _buflen, &_err));
}

static enum nss_lookup_result nss_getgrgid(gid_t gid,
                                           struct group *grp, char **_bufp)
{
    return NSS_LOOKUP_R(_nss_sss_getgrgid_r(gid, grp, _buf, _buflen, &_err));
}

static const char *disposition_for_uid(uid_t uid)
{
    return uid < SSSD_USERDB_SYSTEM_UID_MAX ? "system" : "regular";
}

static int build_user_record(sd_json_variant **ret, const struct passwd *pwd)
{
    return sd_json_build(ret,
        SD_JSON_BUILD_OBJECT(
            SD_JSON_BUILD_PAIR("record", SD_JSON_BUILD_OBJECT(
                SD_JSON_BUILD_PAIR("userName", SD_JSON_BUILD_STRING(pwd->pw_name)),
                SD_JSON_BUILD_PAIR("uid", SD_JSON_BUILD_UNSIGNED(pwd->pw_uid)),
                SD_JSON_BUILD_PAIR("gid", SD_JSON_BUILD_UNSIGNED(pwd->pw_gid)),
                SD_JSON_BUILD_PAIR_CONDITION(!str_isempty(pwd->pw_gecos),
                        "realName", SD_JSON_BUILD_STRING(pwd->pw_gecos)),
                SD_JSON_BUILD_PAIR_CONDITION(!str_isempty(pwd->pw_dir),
                        "homeDirectory", SD_JSON_BUILD_STRING(pwd->pw_dir)),
                SD_JSON_BUILD_PAIR_CONDITION(!str_isempty(pwd->pw_shell),
                        "shell", SD_JSON_BUILD_STRING(pwd->pw_shell)),
                SD_JSON_BUILD_PAIR("disposition",
                        SD_JSON_BUILD_STRING(disposition_for_uid(pwd->pw_uid))),
                SD_JSON_BUILD_PAIR("service", SD_JSON_BUILD_STRING(USERDB_SERVICE)))),
            SD_JSON_BUILD_PAIR("incomplete", SD_JSON_BUILD_BOOLEAN(false))));
}

static int build_group_record(sd_json_variant **ret, const struct group *grp)
{
    return sd_json_build(ret,
        SD_JSON_BUILD_OBJECT(
            SD_JSON_BUILD_PAIR("record", SD_JSON_BUILD_OBJECT(
                SD_JSON_BUILD_PAIR("groupName", SD_JSON_BUILD_STRING(grp->gr_name)),
                SD_JSON_BUILD_PAIR("gid", SD_JSON_BUILD_UNSIGNED(grp->gr_gid)),
                SD_JSON_BUILD_PAIR("members", SD_JSON_BUILD_STRV(grp->gr_mem)),
                SD_JSON_BUILD_PAIR("service", SD_JSON_BUILD_STRING(USERDB_SERVICE)))),
            SD_JSON_BUILD_PAIR("incomplete", SD_JSON_BUILD_BOOLEAN(false))));
}

static bool service_ok(const struct lookup_parameters *p)
{
    return p->service != NULL && strcmp(p->service, USERDB_SERVICE) == 0;
}

/* ---- GetUserRecord ---- */

static const sd_json_dispatch_field user_record_dispatch[] = {
    { "service",  SD_JSON_VARIANT_STRING,   sd_json_dispatch_const_string, offsetof(struct lookup_parameters, service),   0 },
    { "userName", SD_JSON_VARIANT_STRING,   sd_json_dispatch_const_string, offsetof(struct lookup_parameters, user_name), 0 },
    { "uid",      SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,      offsetof(struct lookup_parameters, uid),       0 },
    {}
};

static int method_get_user_record(sd_varlink *link, sd_json_variant *parameters,
                                  sd_varlink_method_flags_t flags, void *userdata)
{
    struct lookup_parameters p = { .uid = UID_INVALID, .gid = GID_INVALID };
    struct passwd pwd = {};
    char *buf = NULL;
    sd_json_variant *record = NULL;
    enum nss_lookup_result res;
    int r;

    r = sd_json_dispatch(parameters, user_record_dispatch,
                         SD_JSON_ALLOW_EXTENSIONS, &p);
    if (r < 0) {
        return r;
    }

    if (!service_ok(&p)) {
        return sd_varlink_error(link, UDB_ERROR_BAD_SERVICE, NULL);
    }

    if (p.user_name != NULL) {
        res = nss_getpwnam(p.user_name, &pwd, &buf);
    } else if (p.uid != UID_INVALID) {
        res = nss_getpwuid(p.uid, &pwd, &buf);
    } else {
        /* Neither key given: this is an enumeration request. */
        return sd_varlink_error(link, UDB_ERROR_ENUMERATION_NOT_SUPPORTED, NULL);
    }

    if (res != NSS_LOOKUP_SUCCESS) {
        r = reply_nss_failure(link, res);
        goto done;
    }

    r = build_user_record(&record, &pwd);
    if (r < 0) {
        r = sd_varlink_error(link, UDB_ERROR_SERVICE_NOT_AVAILABLE, NULL);
        goto done;
    }

    r = sd_varlink_reply(link, record);

done:
    sd_json_variant_unref(record);
    free(buf);
    return r;
}

/* ---- GetGroupRecord ---- */

static const sd_json_dispatch_field group_record_dispatch[] = {
    { "service",   SD_JSON_VARIANT_STRING,   sd_json_dispatch_const_string, offsetof(struct lookup_parameters, service),    0 },
    { "groupName", SD_JSON_VARIANT_STRING,   sd_json_dispatch_const_string, offsetof(struct lookup_parameters, group_name), 0 },
    { "gid",       SD_JSON_VARIANT_UNSIGNED, sd_json_dispatch_uid_gid,      offsetof(struct lookup_parameters, gid),        0 },
    {}
};

static int method_get_group_record(sd_varlink *link, sd_json_variant *parameters,
                                   sd_varlink_method_flags_t flags, void *userdata)
{
    struct lookup_parameters p = { .uid = UID_INVALID, .gid = GID_INVALID };
    struct group grp = {};
    char *buf = NULL;
    sd_json_variant *record = NULL;
    enum nss_lookup_result res;
    int r;

    r = sd_json_dispatch(parameters, group_record_dispatch,
                         SD_JSON_ALLOW_EXTENSIONS, &p);
    if (r < 0) {
        return r;
    }

    if (!service_ok(&p)) {
        return sd_varlink_error(link, UDB_ERROR_BAD_SERVICE, NULL);
    }

    if (p.group_name != NULL) {
        res = nss_getgrnam(p.group_name, &grp, &buf);
    } else if (p.gid != GID_INVALID) {
        res = nss_getgrgid(p.gid, &grp, &buf);
    } else {
        return sd_varlink_error(link, UDB_ERROR_ENUMERATION_NOT_SUPPORTED, NULL);
    }

    if (res != NSS_LOOKUP_SUCCESS) {
        r = reply_nss_failure(link, res);
        goto done;
    }

    r = build_group_record(&record, &grp);
    if (r < 0) {
        r = sd_varlink_error(link, UDB_ERROR_SERVICE_NOT_AVAILABLE, NULL);
        goto done;
    }

    r = sd_varlink_reply(link, record);

done:
    sd_json_variant_unref(record);
    free(buf);
    return r;
}

/* ---- GetMemberships ---- */

struct membership {
    char *user_name;
    char *group_name;
};

static void memberships_free(struct membership *m, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(m[i].user_name);
        free(m[i].group_name);
    }
    free(m);
}

static int memberships_add(struct membership **m, size_t *n, size_t *cap,
                           const char *user, const char *group)
{
    if (*n == *cap) {
        size_t ncap = *cap == 0 ? 8 : *cap * 2;
        struct membership *nm = realloc(*m, ncap * sizeof(**m));
        if (nm == NULL) {
            return -ENOMEM;
        }
        *m = nm;
        *cap = ncap;
    }

    (*m)[*n].user_name = strdup(user);
    (*m)[*n].group_name = strdup(group);
    if ((*m)[*n].user_name == NULL || (*m)[*n].group_name == NULL) {
        free((*m)[*n].user_name);
        free((*m)[*n].group_name);
        return -ENOMEM;
    }
    (*n)++;
    return 0;
}

/* Collect the groups the given user belongs to (primary + supplementary). */
static enum nss_lookup_result collect_user_memberships(const char *user,
                                                       struct membership **m,
                                                       size_t *n, size_t *cap)
{
    struct passwd pwd = {};
    char *pbuf = NULL;
    enum nss_lookup_result res;
    gid_t *gids = NULL;
    long start = 0, size = 16;

    res = nss_getpwnam(user, &pwd, &pbuf);
    if (res != NSS_LOOKUP_SUCCESS) {
        free(pbuf);
        return res;
    }

    /* Primary group. A dangling gid (NOTFOUND) is skipped, but a backend
     * outage (UNAVAIL) must fail the whole request so the caller does not
     * report a truncated membership list as success. */
    {
        struct group grp = {};
        char *gbuf = NULL;
        res = nss_getgrgid(pwd.pw_gid, &grp, &gbuf);
        if (res == NSS_LOOKUP_UNAVAIL) {
            free(gbuf);
            free(pbuf);
            return NSS_LOOKUP_UNAVAIL;
        }
        if (res == NSS_LOOKUP_SUCCESS
                && memberships_add(m, n, cap, pwd.pw_name, grp.gr_name) < 0) {
            free(gbuf);
            free(pbuf);
            return NSS_LOOKUP_UNAVAIL;
        }
        free(gbuf);
    }

    /* Supplementary groups via initgroups_dyn (does not include primary). */
    gids = malloc(size * sizeof(gid_t));
    if (gids == NULL) {
        free(pbuf);
        return NSS_LOOKUP_UNAVAIL;
    }

    {
        int err = 0;
        enum nss_status st = _nss_sss_initgroups_dyn(pwd.pw_name, pwd.pw_gid,
                                                     &start, &size, &gids,
                                                     -1, &err);
        if (st != NSS_STATUS_SUCCESS && st != NSS_STATUS_NOTFOUND) {
            free(gids);
            free(pbuf);
            return NSS_LOOKUP_UNAVAIL;
        }
    }

    for (long i = 0; i < start; i++) {
        struct group grp = {};
        char *gbuf = NULL;
        res = nss_getgrgid(gids[i], &grp, &gbuf);
        if (res == NSS_LOOKUP_UNAVAIL) {
            free(gbuf);
            free(gids);
            free(pbuf);
            return NSS_LOOKUP_UNAVAIL;
        }
        if (res == NSS_LOOKUP_SUCCESS
                && memberships_add(m, n, cap, pwd.pw_name, grp.gr_name) < 0) {
            free(gbuf);
            free(gids);
            free(pbuf);
            return NSS_LOOKUP_UNAVAIL;
        }
        free(gbuf);
    }

    free(gids);
    free(pbuf);
    return NSS_LOOKUP_SUCCESS;
}

/* Collect the members of the given group.
 *
 * KNOWN LIMITATION: this returns only the explicit (supplementary) members from
 * struct group.gr_mem. Users whose *primary* GID is this group are NOT included,
 * because finding them requires a passwd-side enumeration matching pw_gid, which
 * is out of scope for this PoC and disabled by default in SSSD (enumerate=false).
 * The userdb spec asks GetMemberships(groupName) to include primary-GID members,
 * but this is the same gap present in systemd's own NSS bridge
 * (nss_group_record_by_name() in src/shared/userdb.c, which copies only
 * gr->members) and matches traditional 'getent group' / /etc/group semantics.
 * The primary-group edge is still discoverable via GetMemberships(userName),
 * which does report the user's primary group. */
static enum nss_lookup_result collect_group_memberships(const char *group,
                                                        struct membership **m,
                                                        size_t *n, size_t *cap)
{
    struct group grp = {};
    char *gbuf = NULL;
    enum nss_lookup_result res;

    res = nss_getgrnam(group, &grp, &gbuf);
    if (res != NSS_LOOKUP_SUCCESS) {
        free(gbuf);
        return res;
    }

    if (grp.gr_mem != NULL) {
        for (char **p = grp.gr_mem; *p != NULL; p++) {
            if (memberships_add(m, n, cap, *p, grp.gr_name) < 0) {
                free(gbuf);
                return NSS_LOOKUP_UNAVAIL;
            }
        }
    }

    free(gbuf);
    return NSS_LOOKUP_SUCCESS;
}

static const sd_json_dispatch_field memberships_dispatch[] = {
    { "service",   SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(struct lookup_parameters, service),    0 },
    { "userName",  SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(struct lookup_parameters, user_name),  0 },
    { "groupName", SD_JSON_VARIANT_STRING, sd_json_dispatch_const_string, offsetof(struct lookup_parameters, group_name), 0 },
    {}
};

static int emit_memberships(sd_varlink *link, struct membership *m, size_t n)
{
    int r;

    /* Stream all but the last pair with notify(), then reply() the last one. */
    for (size_t i = 0; i < n; i++) {
        sd_json_variant *v = NULL;

        r = sd_json_build(&v, SD_JSON_BUILD_OBJECT(
                SD_JSON_BUILD_PAIR("userName", SD_JSON_BUILD_STRING(m[i].user_name)),
                SD_JSON_BUILD_PAIR("groupName", SD_JSON_BUILD_STRING(m[i].group_name))));
        if (r < 0) {
            return r;
        }

        if (i + 1 < n) {
            r = sd_varlink_notify(link, v);
        } else {
            r = sd_varlink_reply(link, v);
        }
        sd_json_variant_unref(v);
        if (r < 0) {
            return r;
        }
    }

    return 0;
}

static int method_get_memberships(sd_varlink *link, sd_json_variant *parameters,
                                  sd_varlink_method_flags_t flags, void *userdata)
{
    struct lookup_parameters p = { .uid = UID_INVALID, .gid = GID_INVALID };
    struct membership *m = NULL;
    size_t n = 0, cap = 0;
    enum nss_lookup_result res;
    int r;

    r = sd_json_dispatch(parameters, memberships_dispatch,
                         SD_JSON_ALLOW_EXTENSIONS, &p);
    if (r < 0) {
        return r;
    }

    if (!service_ok(&p)) {
        return sd_varlink_error(link, UDB_ERROR_BAD_SERVICE, NULL);
    }

    if (p.user_name == NULL && p.group_name == NULL) {
        /* Full enumeration of all memberships is not supported. */
        return sd_varlink_error(link, UDB_ERROR_ENUMERATION_NOT_SUPPORTED, NULL);
    }

    if (p.user_name != NULL) {
        res = collect_user_memberships(p.user_name, &m, &n, &cap);
    } else {
        res = collect_group_memberships(p.group_name, &m, &n, &cap);
    }

    if (res != NSS_LOOKUP_SUCCESS) {
        r = reply_nss_failure(link, res);
        goto done;
    }

    /* If both userName and groupName were given, filter to that intersection. */
    if (p.user_name != NULL && p.group_name != NULL) {
        size_t w = 0;
        for (size_t i = 0; i < n; i++) {
            if (strcmp(m[i].group_name, p.group_name) == 0) {
                m[w++] = m[i];
            } else {
                free(m[i].user_name);
                free(m[i].group_name);
            }
        }
        n = w;
    }

    if (n == 0) {
        r = sd_varlink_error(link, UDB_ERROR_NO_RECORD_FOUND, NULL);
        goto done;
    }

    r = emit_memberships(link, m, n);

done:
    memberships_free(m, n);
    return r;
}

int main(int argc, char *argv[])
{
    sd_event *event = NULL;
    sd_varlink_server *server = NULL;
    int fd, n_fds, r;

    /* Socket-activated (Accept=yes): systemd hands us exactly one connected
     * socket as the first passed fd. */
    n_fds = sd_listen_fds(0);
    if (n_fds < 0) {
        fprintf(stderr, "sd_listen_fds() failed: %s\n", strerror(-n_fds));
        return EXIT_FAILURE;
    }
    if (n_fds != 1) {
        fprintf(stderr, "expected exactly one socket from systemd, got %d\n",
                n_fds);
        return EXIT_FAILURE;
    }
    fd = SD_LISTEN_FDS_START;

    r = sd_event_default(&event);
    if (r < 0) {
        fprintf(stderr, "sd_event_default() failed: %s\n", strerror(-r));
        goto fail;
    }

    r = sd_varlink_server_new(&server, SD_VARLINK_SERVER_ACCOUNT_UID);
    if (r < 0) {
        fprintf(stderr, "sd_varlink_server_new() failed: %s\n", strerror(-r));
        goto fail;
    }

    r = sd_varlink_server_bind_method_many(server,
            UDB_METHOD_GET_USER_RECORD,  method_get_user_record,
            UDB_METHOD_GET_GROUP_RECORD, method_get_group_record,
            UDB_METHOD_GET_MEMBERSHIPS,  method_get_memberships);
    if (r < 0) {
        fprintf(stderr, "failed to bind methods: %s\n", strerror(-r));
        goto fail;
    }

    r = sd_varlink_server_attach_event(server, event, SD_EVENT_PRIORITY_NORMAL);
    if (r < 0) {
        fprintf(stderr, "sd_varlink_server_attach_event() failed: %s\n",
                strerror(-r));
        goto fail;
    }

    /* Exit the event loop once the (single) connection is gone. */
    r = sd_varlink_server_set_exit_on_idle(server, true);
    if (r < 0) {
        fprintf(stderr, "sd_varlink_server_set_exit_on_idle() failed: %s\n",
                strerror(-r));
        goto fail;
    }

    r = sd_varlink_server_add_connection(server, fd, NULL);
    if (r < 0) {
        fprintf(stderr, "sd_varlink_server_add_connection() failed: %s\n",
                strerror(-r));
        goto fail;
    }

    r = sd_event_loop(event);
    if (r < 0) {
        fprintf(stderr, "event loop failed: %s\n", strerror(-r));
        goto fail;
    }

    sd_varlink_server_unref(server);
    sd_event_unref(event);
    return EXIT_SUCCESS;

fail:
    sd_varlink_server_unref(server);
    sd_event_unref(event);
    return EXIT_FAILURE;
}
