/*
    Authors:
        Pavel Březina <pbrezina@redhat.com>

    Copyright (C) 2016 Red Hat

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

#include <talloc.h>
#include <ldb.h>

#include "db/sysdb.h"
#include "util/util.h"
#include "providers/data_provider.h"
#include "responder/common/cache_req/cache_req_plugin.h"

static errno_t
cache_req_initgroups_by_name_prepare_domain_data(struct cache_req *cr,
                                                 struct cache_req_data *data,
                                                 struct sss_domain_info *domain)
{
    TALLOC_CTX *tmp_ctx;
    char *name;
    errno_t ret;

    if (cr->data->name.name == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Bug: parsed name is NULL?\n");
        return ERR_INTERNAL;
    }

    tmp_ctx = talloc_new(NULL);
    if (tmp_ctx == NULL) {
        return ENOMEM;
    }

    name = sss_get_cased_name(tmp_ctx, cr->data->name.name,
                              domain->case_sensitive);
    if (name == NULL) {
        ret = ENOMEM;
        goto done;
    }

    sss_reverse_replace_space_inplace(name, cr->rctx->override_space);

    name = sss_create_internal_fqname(tmp_ctx, name, domain->name);
    if (name == NULL) {
        ret = ENOMEM;
        goto done;
    }

    talloc_zfree(data->name.lookup);
    data->name.lookup = talloc_steal(data, name);

    ret = EOK;

done:
    talloc_free(tmp_ctx);
    return ret;
}

static const char *
cache_req_initgroups_by_name_create_debug_name(TALLOC_CTX *mem_ctx,
                                               struct cache_req_data *data,
                                               struct sss_domain_info *domain)
{
    return talloc_strdup(mem_ctx, data->name.lookup);
}

static errno_t
cache_req_initgroups_by_name_ncache_check(struct sss_nc_ctx *ncache,
                                          struct sss_domain_info *domain,
                                          struct cache_req_data *data)
{
    return sss_ncache_check_user(ncache, domain, data->name.lookup);
}

static errno_t
cache_req_initgroups_by_name_ncache_add(struct sss_nc_ctx *ncache,
                                        struct sss_domain_info *domain,
                                        struct cache_req_data *data)
{
    return sss_ncache_set_user(ncache, false, domain, data->name.lookup);
}

static errno_t
cache_req_initgroups_by_name_lookup(TALLOC_CTX *mem_ctx,
                                    struct cache_req *cr,
                                    struct cache_req_data *data,
                                    struct sss_domain_info *domain,
                                    struct ldb_result **_result)
{
    errno_t ret;

    ret = sysdb_initgroups_with_views(mem_ctx, domain, data->name.lookup,
                                      _result);
    if (ret != EOK) {
        return ret;
    }

    /* Groups of other domains the user is a foreign member of. This is only
     * additional information, never a reason to fail the lookup. */
    ret = sss_initgroups_add_foreign_groups(cr->rctx, domain, *_result);
    if (ret != EOK) {
        CACHE_REQ_DEBUG(SSSDBG_MINOR_FAILURE, cr,
                        "Unable to add foreign groups [%d]: %s\n",
                        ret, sss_strerror(ret));
    }

    return EOK;
}

static errno_t
cache_req_initgroups_by_name_dpreq_params(TALLOC_CTX *mem_ctx,
                                          struct cache_req *cr,
                                          struct ldb_result *result,
                                          const char **_string,
                                          uint32_t *_id,
                                          const char **_flag)
{
    struct ldb_result *user;
    const char *name;
    errno_t ret;

    *_id = 0;
    *_string = cr->data->name.lookup;
    *_flag = NULL;

    if (!DOM_HAS_VIEWS(cr->domain)) {
        return EOK;
    }

    /* We must search with views. */
    if (result == NULL || result->count == 0) {
        *_flag = EXTRA_INPUT_MAYBE_WITH_VIEW;
        return EOK;
    }

    /* If domain has views we will try to use original values instead of the
     * overridden ones. This is a must for the LOCAL view since we can't look
     * it up otherwise. But it is also a shortcut for non-local views where
     * we will not fail over to the overridden value. */

    ret = sysdb_getpwnam_with_views(NULL, cr->domain,
                                    cr->data->name.lookup, &user);
    if (ret != EOK || user == NULL || user->count != 1) {
        /* Case where the user is not found has been already handled. If
         * this is not OK, it is an error. */
        CACHE_REQ_DEBUG(SSSDBG_CRIT_FAILURE, cr,
                        "Unable to match initgroups user [%d]: %s\n",
                        ret, sss_strerror(ret));
        return ret;
    }

    name = ldb_msg_find_attr_as_string(user->msgs[0], SYSDB_NAME, NULL);
    if (name == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Bug: name cannot be NULL\n");
        talloc_free(user);
        return ERR_INTERNAL;
    }

    /* Now we have the original name. We don't have to search with
     * views unless some error occurred. */
    *_string = talloc_steal(mem_ctx, name);

    talloc_free(user);

    return EOK;
}

struct cache_req_initgr_dp_state {
    struct cache_req *cr;
    struct sss_domain_info *domain;
    const char *user_lookup;
    errno_t user_ret;

    const char *sid;
    struct sss_domain_info *foreign;
};

static void cache_req_initgr_dp_user_done(struct tevent_req *subreq);
static void cache_req_initgr_dp_foreign_step(struct tevent_req *req);
static void cache_req_initgr_dp_foreign_done(struct tevent_req *subreq);

/* Asks the backend of the user's domain for the user and its groups. When
 * that is done, and the user turns out to have a SID, the other domains are
 * asked for the groups the user is a foreign member of, so that they are
 * refreshed together with the user's own groups. */
static struct tevent_req *
cache_req_initgroups_by_name_dp_send(TALLOC_CTX *mem_ctx,
                                     struct cache_req *cr,
                                     struct cache_req_data *data,
                                     struct sss_domain_info *domain,
                                     struct ldb_result *result)
{
    struct cache_req_initgr_dp_state *state;
    struct tevent_req *subreq;
    struct tevent_req *req;
    const char *string;
    const char *flag;
    uint32_t id;
    errno_t ret;

    ret = cache_req_initgroups_by_name_dpreq_params(mem_ctx, cr, result,
                                                    &string, &id, &flag);
    if (ret != EOK) {
        return NULL;
    }

    req = tevent_req_create(mem_ctx, &state, struct cache_req_initgr_dp_state);
    if (req == NULL) {
        return NULL;
    }

    state->cr = cr;
    state->domain = domain;
    state->user_lookup = data->name.lookup;

    subreq = sss_dp_get_account_send(state, cr->rctx, domain, true,
                                     SSS_DP_INITGROUPS, string, id, flag);
    if (subreq == NULL) {
        talloc_free(req);
        return NULL;
    }
    tevent_req_set_callback(subreq, cache_req_initgr_dp_user_done, req);

    return req;
}

static void cache_req_initgr_dp_finish(struct tevent_req *req)
{
    /* The result of the user's own request is reported by the recv function,
     * failing to refresh other domains never fails the request. */
    tevent_req_done(req);
}

static bool
cache_req_initgroups_by_name_dp_recv(struct tevent_req *subreq,
                                     struct cache_req *cr)
{
    struct cache_req_initgr_dp_state *state = tevent_req_data(subreq,
                                           struct cache_req_initgr_dp_state);

    return cache_req_common_process_dp_reply(cr, state->user_ret);
}

static void cache_req_initgr_dp_user_done(struct tevent_req *subreq)
{
    struct tevent_req *req = tevent_req_callback_data(subreq,
                                                      struct tevent_req);
    struct cache_req_initgr_dp_state *state = tevent_req_data(req,
                                           struct cache_req_initgr_dp_state);
    struct ldb_result *user;
    const char *sid;
    errno_t ret;

    state->user_ret = sss_dp_get_account_recv(state, subreq);
    talloc_zfree(subreq);

    if (state->user_ret != EOK) {
        cache_req_initgr_dp_finish(req);
        return;
    }

    ret = sysdb_getpwnam_with_views(state, state->domain,
                                    state->user_lookup, &user);
    if (ret != EOK || user == NULL || user->count != 1) {
        cache_req_initgr_dp_finish(req);
        return;
    }

    sid = ldb_msg_find_attr_as_string(user->msgs[0], SYSDB_SID_STR, NULL);
    if (sid == NULL) {
        cache_req_initgr_dp_finish(req);
        return;
    }

    state->sid = talloc_strdup(state, sid);
    talloc_free(user);
    if (state->sid == NULL) {
        cache_req_initgr_dp_finish(req);
        return;
    }

    state->foreign = NULL;
    cache_req_initgr_dp_foreign_step(req);
}

static void cache_req_initgr_dp_foreign_step(struct tevent_req *req)
{
    struct cache_req_initgr_dp_state *state = tevent_req_data(req,
                                           struct cache_req_initgr_dp_state);
    struct tevent_req *subreq;

    while ((state->foreign = sss_foreign_groups_next_domain(state->cr->rctx,
                                                state->domain,
                                                state->foreign)) != NULL) {
        subreq = sss_dp_get_account_send(state, state->cr->rctx,
                                         state->foreign, true,
                                         SSS_DP_GROUPS_BY_EXT_MEMBER,
                                         state->sid, 0, NULL);
        if (subreq != NULL) {
            tevent_req_set_callback(subreq,
                                    cache_req_initgr_dp_foreign_done, req);
            return;
        }
    }

    cache_req_initgr_dp_finish(req);
}

static void cache_req_initgr_dp_foreign_done(struct tevent_req *subreq)
{
    struct tevent_req *req = tevent_req_callback_data(subreq,
                                                      struct tevent_req);
    struct cache_req_initgr_dp_state *state = tevent_req_data(req,
                                           struct cache_req_initgr_dp_state);
    errno_t ret;

    ret = sss_dp_get_account_recv(state, subreq);
    talloc_zfree(subreq);
    if (ret != EOK && ret != ENOENT) {
        /* Not fatal, the groups of the other domain are just not refreshed */
        CACHE_REQ_DEBUG(SSSDBG_MINOR_FAILURE, state->cr,
                        "Unable to get foreign groups from [%s] [%d]: %s\n",
                        state->foreign->name, ret, sss_strerror(ret));
    }

    cache_req_initgr_dp_foreign_step(req);
}

const struct cache_req_plugin cache_req_initgroups_by_name = {
    .name = "Initgroups by name",
    .attr_expiration = SYSDB_INITGR_EXPIRE,
    .parse_name = true,
    .ignore_default_domain = false,
    .bypass_cache = false,
    .only_one_result = false,
    .search_all_domains = false,
    .require_enumeration = false,
    .allow_missing_fqn = false,
    .allow_switch_to_upn = true,
    .upn_equivalent = CACHE_REQ_INITGROUPS_BY_UPN,
    .get_next_domain_flags = SSS_GND_DESCEND,

    .is_well_known_fn = NULL,
    .prepare_domain_data_fn = cache_req_initgroups_by_name_prepare_domain_data,
    .create_debug_name_fn = cache_req_initgroups_by_name_create_debug_name,
    .global_ncache_add_fn = NULL,
    .ncache_check_fn = cache_req_initgroups_by_name_ncache_check,
    .ncache_add_fn = cache_req_initgroups_by_name_ncache_add,
    .ncache_filter_fn = NULL,
    .lookup_fn = cache_req_initgroups_by_name_lookup,
    .dp_send_fn = cache_req_initgroups_by_name_dp_send,
    .dp_recv_fn = cache_req_initgroups_by_name_dp_recv,
    .dp_get_domain_check_fn = NULL,
    .dp_get_domain_send_fn = NULL,
    .dp_get_domain_recv_fn = NULL,
};

struct tevent_req *
cache_req_initgr_by_name_send(TALLOC_CTX *mem_ctx,
                              struct tevent_context *ev,
                              struct resp_ctx *rctx,
                              struct sss_nc_ctx *ncache,
                              int cache_refresh_percent,
                              enum cache_req_dom_type req_dom_type,
                              const char *domain,
                              const char *name)
{
    struct cache_req_data *data;

    data = cache_req_data_name(mem_ctx, CACHE_REQ_INITGROUPS, name);
    if (data == NULL) {
        return NULL;
    }

    return cache_req_steal_data_and_send(mem_ctx, ev, rctx, ncache,
                                         cache_refresh_percent,
                                         req_dom_type, domain,
                                         data);
}
