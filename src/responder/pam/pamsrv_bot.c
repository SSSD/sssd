/*
    Authors:
        Pavel Březina <pbrezina@redhat.com>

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

#include "config.h"

#include <dhash.h>
#include <inttypes.h>
#include <limits.h>
#include <talloc.h>
#include <tevent.h>
#include <string.h>

#include "util/util.h"
#include "util/sss_bot_parser.h"
#include "util/sss_ipa_claims.h"
#include "util/sss_ptr_hash.h"
#include "responder/common/responder_packet.h"
#include "responder/pam/pamsrv.h"
#include "responder/pam/pamsrv_bot.h"

#define PAM_BOT_METADATA_TIMEOUT 300

struct pam_bot_entry {
    char *name;
    struct sss_ipa_claims *claims;
    struct tevent_timer *timer;
};

static void pam_bot_entry_delete(hash_entry_t *item,
                                  hash_destroy_enum deltype,
                                  void *pvt)
{
    /* Also cancel the old entry's timer when replacing it. */
    talloc_free(item->value.ptr);
}

errno_t pam_bot_init(TALLOC_CTX *mem_ctx,
                     struct tevent_context *ev,
                     struct pam_bot_ctx **_ctx)
{
    struct pam_bot_ctx *ctx;

    ctx = talloc_zero(mem_ctx, struct pam_bot_ctx);
    if (ctx == NULL) {
        return ENOMEM;
    }

    ctx->ev = ev;
    ctx->table = sss_ptr_hash_create(ctx, pam_bot_entry_delete, NULL);
    if (ctx->table == NULL) {
        talloc_free(ctx);
        return ENOMEM;
    }

    *_ctx = ctx;
    return EOK;
}

static errno_t pam_bot_parse(TALLOC_CTX *mem_ctx,
                             const uint8_t *body,
                             size_t body_len,
                             struct pam_bot_entry **_entry)
{
    struct sss_bot_parser_data bot;
    struct pam_bot_entry *entry;
    const uint8_t *name_end;
    uint32_t version;
    uint32_t claims_len;
    size_t pos = 0;
    errno_t ret;

    if (body == NULL || body_len < sizeof(uint32_t) * 2 + 1
            || body_len > SSS_BOT_REGISTER_MAX_PACKET_SIZE) {
        return EINVAL;
    }

    SAFEALIGN_COPY_UINT32(&version, body + pos, &pos);
    if (version != SSS_BOT_REGISTER_VERSION) {
        return EINVAL;
    }
    name_end = memchr(body + pos, '\0', body_len - pos);
    if (name_end == NULL) {
        return EINVAL;
    }

    ret = sss_bot_parse_const((const char *)body + pos, &bot);
    if (ret != EOK) {
        return ret;
    }

    /* The plugin sends bot->name, without a realm or domain. */
    if (bot.name_len != bot.input_len) {
        return EINVAL;
    }

    entry = talloc_zero(mem_ctx, struct pam_bot_entry);
    if (entry == NULL) {
        return ENOMEM;
    }

    entry->name = talloc_strdup(entry, (const char *)body + pos);
    if (entry->name == NULL) {
        ret = ENOMEM;
        goto done;
    }

    pos = (size_t)(name_end - body) + 1;
    if (body_len - pos < sizeof(uint32_t)) {
        ret = EINVAL;
        goto done;
    }
    SAFEALIGN_COPY_UINT32(&claims_len, body + pos, &pos);
    if (claims_len == 0 || claims_len > SSS_BOT_CLAIMS_MAX_SIZE
            || claims_len != body_len - pos) {
        ret = EINVAL;
        goto done;
    }
    ret = sss_ipa_claims_decode(entry, body + pos, claims_len, &entry->claims);
    if (ret != EOK) {
        goto done;
    }

    *_entry = entry;
    return EOK;

done:
    talloc_free(entry);
    return ret;
}

static void pam_bot_expire(struct tevent_context *ev,
                           struct tevent_timer *te,
                           struct timeval tv,
                           void *pvt)
{
    struct pam_bot_entry *entry;

    entry = talloc_get_type(pvt, struct pam_bot_entry);
    DEBUG(SSSDBG_TRACE_INTERNAL,
          "Removing expired bot metadata for [%s]\n", entry->name);

    /* sss_ptr_hash removes the mapping when the entry is freed. */
    talloc_free(entry);
}

/* Takes ownership of entry, freeing it on failure. */
static errno_t pam_bot_store(struct pam_bot_ctx *ctx,
                             struct pam_bot_entry *entry)
{
    struct timeval expires;
    errno_t ret;

    if (ctx == NULL) {
        ret = EIO;
        goto done;
    }

    /* Prepare the entry completely before replacing existing metadata. */
    expires = tevent_timeval_current_ofs(PAM_BOT_METADATA_TIMEOUT, 0);
    entry->timer = tevent_add_timer(ctx->ev, entry, expires,
                                    pam_bot_expire, entry);
    if (entry->timer == NULL) {
        ret = ENOMEM;
        goto done;
    }

    ret = sss_ptr_hash_add_or_override(ctx->table, entry->name, entry,
                                       struct pam_bot_entry);
    if (ret != EOK) {
        goto done;
    }

    talloc_steal(ctx->table, entry);
    DEBUG(SSSDBG_TRACE_FUNC, "Registered bot metadata for [%s]\n", entry->name);
    return EOK;

done:
    talloc_free(entry);
    return ret;
}

errno_t pam_bot_register(struct pam_bot_ctx *ctx,
                         const uint8_t *body, size_t body_len)
{
    struct pam_bot_entry *entry;
    errno_t ret;

    if (ctx == NULL) {
        return EIO;
    }
    ret = pam_bot_parse(ctx, body, body_len, &entry);
    if (ret != EOK) {
        return ret;
    }
    return pam_bot_store(ctx, entry);
}

int pam_bot_cmd_register(struct cli_ctx *cctx)
{
    struct cli_protocol *protocol;
    struct pam_ctx *pctx;
    uint8_t *body;
    size_t body_len;
    errno_t ret;

    protocol = talloc_get_type(cctx->protocol_ctx, struct cli_protocol);
    pctx = talloc_get_type(cctx->rctx->pvt_ctx, struct pam_ctx);

    /* Unprivileged clients must not inject purportedly verified claims. */
    if (!cctx->priv) {
        ret = EPERM;
        goto done;
    }

    sss_packet_get_body(protocol->creq->in, &body, &body_len);
    ret = pam_bot_register(pctx->bot_ctx, body, body_len);

done:
    if (ret != EOK) {
        DEBUG(SSSDBG_OP_FAILURE, "Unable to register bot metadata [%d]: %s\n",
              ret, sss_strerror(ret));
        ret = sss_cmd_send_error(cctx, ret);
    } else {
        ret = sss_cmd_send_empty(cctx);
    }

    if (ret != EOK) {
        return ret;
    }

    sss_cmd_done(cctx, NULL);
    return EOK;
}

static errno_t pam_bot_add_env(struct pam_data *pd,
                               TALLOC_CTX *tmp_ctx,
                               const char *name,
                               const char *value)
{
    char *env;
    size_t len;
    errno_t ret;

    if (value == NULL) {
        return EOK;
    }

    env = talloc_asprintf(tmp_ctx, "%s=%s", name, value);
    if (env == NULL) {
        return ENOMEM;
    }

    len = strlen(env) + 1;
    if (len > INT_MAX) {
        talloc_free(env);
        return EOVERFLOW;
    }

    ret = pam_add_response(pd, SSS_PAM_ENV_ITEM, len, (uint8_t *)env);
    talloc_free(env);
    if (ret != EOK) {
        DEBUG(SSSDBG_OP_FAILURE,
              "Failed to add bot environment variable [%s] [%d]: %s\n",
              name, ret, sss_strerror(ret));
    }

    return ret;
}

/* Export bot account information through PAM for sss-confined-shell. */
errno_t pam_bot_export_env(struct pam_auth_req *preq,
                           struct pam_bot_ctx *ctx)
{
    TALLOC_CTX *tmp_ctx;
    struct pam_bot_entry *entry;
    const char *original_name;
    const char *shell;
    char version[21];
    errno_t ret;

    if (preq->bot == NULL) {
        return EOK;
    }

    if (ctx == NULL) {
        return EIO;
    }
    entry = sss_ptr_hash_lookup(ctx->table, preq->bot->name,
                                struct pam_bot_entry);
    if (entry == NULL) {
        /* Never open an unattributed workload session after cache expiry or
         * when the acceptor plugin did not supply verified IPA claims. */
        return ENOENT;
    }

    tmp_ctx = talloc_new(preq);
    if (tmp_ctx == NULL) {
        return ENOMEM;
    }

    original_name = sss_get_name_from_msg(preq->domain, preq->user_obj);
    shell = sss_resp_get_shell_override(preq->user_obj,
                                        preq->cctx->rctx, preq->domain);

    ret = pam_bot_add_env(preq->pd, tmp_ctx,
                          "SSS_BOT_NAME", preq->bot->input);
    if (ret != EOK) {
        goto done;
    }

    ret = pam_bot_add_env(preq->pd, tmp_ctx,
                          "SSS_BOT_ORIGINAL_USER", original_name);
    if (ret != EOK) {
        goto done;
    }

    ret = pam_bot_add_env(preq->pd, tmp_ctx,
                          "SSS_BOT_ORIGINAL_SHELL", shell);
    if (ret != EOK) {
        goto done;
    }

    snprintf(version, sizeof(version), "%" PRIu64, entry->claims->version);
    ret = pam_bot_add_env(preq->pd, tmp_ctx, "SSS_BOT_CLAIM_VERSION", version);
    if (ret != EOK) {
        goto done;
    }

    ret = pam_bot_add_env(preq->pd, tmp_ctx, "SSS_BOT_OBO_PRINCIPAL",
                          entry->claims->obo_principal);
    if (ret != EOK) {
        goto done;
    }

    ret = pam_bot_add_env(preq->pd, tmp_ctx, "SSS_BOT_OBO_USERNAME",
                          entry->claims->obo_username);
    if (ret != EOK) {
        goto done;
    }

    ret = pam_bot_add_env(preq->pd, tmp_ctx, "SSS_BOT_SERVICE_PRINCIPAL",
                          entry->claims->service_principal);
    if (ret != EOK) {
        goto done;
    }

    ret = pam_bot_add_env(preq->pd, tmp_ctx,
                          "SSS_BOT_SERVICE_REQUEST_ID",
                          entry->claims->service_request_id);
    if (ret != EOK) {
        goto done;
    }

    ret = EOK;

done:
    talloc_free(tmp_ctx);
    return ret;
}
