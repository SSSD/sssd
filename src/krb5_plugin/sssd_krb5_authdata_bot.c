/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "config.h"

#include <errno.h>
#include <krb5/krb5.h>
#include <security/pam_appl.h>
#include <stdlib.h>
#include <string.h>

#include "sss_client/krb5_authdata_int.h"
#include "sss_client/sss_bot_protocol.h"
#include "sss_client/sss_cli.h"
#include "shared/safealign.h"
#include "util/sss_bot.h"

struct sssd_authdata_bot_context {
    krb5_data pac;
    krb5_boolean duplicate;
};

static krb5_error_code
sssd_authdata_bot_init(krb5_context kcontext, void **plugin_context)
{
    *plugin_context = NULL;
    return 0;
}

static void
sssd_authdata_bot_flags(krb5_context kcontext, void *plugin_context,
                       krb5_authdatatype ad_type, krb5_flags *flags)
{
    /* Read ticket authorization data, never client-supplied authenticator data. */
    *flags = AD_USAGE_TGS_REQ;
}

static krb5_error_code
sssd_authdata_bot_request_init(krb5_context kcontext,
                              krb5_authdata_context context,
                              void *plugin_context, void **request_context)
{
    *request_context = calloc(1, sizeof(struct sssd_authdata_bot_context));
    return *request_context == NULL ? ENOMEM : 0;
}

static void
sssd_authdata_bot_request_fini(krb5_context kcontext,
                              krb5_authdata_context context,
                              void *plugin_context, void *request_context)
{
    struct sssd_authdata_bot_context *ctx = request_context;

    if (ctx != NULL) {
        krb5_free_data_contents(kcontext, &ctx->pac);
        free(ctx);
    }
}

static krb5_error_code
sssd_authdata_bot_import_authdata(krb5_context kcontext,
                                 krb5_authdata_context context,
                                 void *plugin_context, void *request_context,
                                 krb5_authdata **authdata,
                                 krb5_boolean kdc_issued,
                                 krb5_const_principal kdc_issuer)
{
    struct sssd_authdata_bot_context *ctx = request_context;

    krb5_free_data_contents(kcontext, &ctx->pac);
    memset(&ctx->pac, 0, sizeof(ctx->pac));
    ctx->duplicate = FALSE;
    if (authdata == NULL || authdata[0] == NULL) {
        return 0;
    }
    /* Defer validation until verify(), where the client identity is known. */
    ctx->duplicate = authdata[1] != NULL;
    if (authdata[0]->length == 0) {
        return 0;
    }
    ctx->pac.data = malloc(authdata[0]->length);
    if (ctx->pac.data == NULL) {
        return ENOMEM;
    }
    memcpy(ctx->pac.data, authdata[0]->contents, authdata[0]->length);
    ctx->pac.length = authdata[0]->length;
    return 0;
}

static krb5_error_code
sssd_authdata_bot_verify(krb5_context kcontext, krb5_authdata_context context,
                        void *plugin_context, void *request_context,
                        const krb5_auth_context *auth_context,
                        const krb5_keyblock *key, const krb5_ap_req *req)
{
    struct sssd_authdata_bot_context *ctx = request_context;
    struct sss_cli_req_data req_data;
    struct sss_bot *bot = NULL;
    krb5_pac pac = NULL;
    krb5_data claims = {0};
    char *principal = NULL;
    uint8_t *body = NULL;
    size_t pos = 0;
    size_t name_len;
    krb5_error_code ret;
    int pam_status;
    int errnop = 0;

    ret = krb5_unparse_name(kcontext, req->ticket->enc_part2->client,
                            &principal);
    if (ret != 0) {
        return ret;
    }
    ret = sss_bot_cli_parse(principal, &bot);
    if (ret == EINVAL) {
        ret = 0;
        goto done;
    } else if (ret != 0) {
        goto done;
    }

    if (ctx == NULL || ctx->pac.data == NULL || ctx->duplicate || key == NULL) {
        ret = EINVAL;
        goto done;
    }
    ret = krb5_pac_parse(kcontext, ctx->pac.data, ctx->pac.length, &pac);
    if (ret != 0) {
        goto done;
    }
    ret = krb5_pac_verify(kcontext, pac,
                          req->ticket->enc_part2->times.authtime,
                          req->ticket->enc_part2->client, key, NULL);
    if (ret != 0) {
        goto done;
    }
    ret = krb5_pac_get_buffer(kcontext, pac, KRB5_PAC_CLIENT_CLAIMS, &claims);
    if (ret != 0) {
        goto done;
    }
    if (claims.length == 0 || claims.length > SSS_BOT_CLAIMS_MAX_SIZE) {
        ret = EINVAL;
        goto done;
    }

    name_len = strlen(bot->name) + 1;
    req_data.len = sizeof(uint32_t) * 2 + name_len + claims.length;
    body = malloc(req_data.len);
    if (body == NULL) {
        ret = ENOMEM;
        goto done;
    }
    SAFEALIGN_SET_UINT32(body + pos, SSS_BOT_REGISTER_VERSION, &pos);
    SAFEALIGN_SET_STRING(body + pos, bot->name, name_len, &pos);
    SAFEALIGN_SET_UINT32(body + pos, claims.length, &pos);
    SAFEALIGN_SET_STRING(body + pos, claims.data, claims.length, &pos);
    req_data.data = body;
    pam_status = sss_pam_make_request(SSS_PAM_BOT_REGISTER, &req_data,
                                     NULL, NULL, &errnop);
    if (pam_status != PAM_SUCCESS || errnop != 0) {
        ret = errnop != 0 ? errnop : EIO;
        goto done;
    }
    ret = 0;

done:
    if (ret != 0) {
        krb5_set_error_message(kcontext, ret,
                               "Unable to register verified IPA workload claims");
    }
    krb5_free_data_contents(kcontext, &claims);
    krb5_pac_free(kcontext, pac);
    krb5_free_unparsed_name(kcontext, principal);
    sss_bot_cli_free(bot);
    free(body);
    return ret;
}

/* Claims are transient and are never restored as trusted, verified context. */
static krb5_error_code
sssd_authdata_bot_size(krb5_context kcontext, krb5_authdata_context context,
                      void *plugin_context, void *request_context, size_t *sizep)
{
    *sizep += sizeof(krb5_int32);
    return 0;
}

static krb5_error_code
sssd_authdata_bot_externalize(krb5_context kcontext,
                             krb5_authdata_context context,
                             void *plugin_context, void *request_context,
                             krb5_octet **buffer, size_t *lenremain)
{
    return krb5_ser_pack_int32(0, buffer, lenremain);
}

static krb5_error_code
sssd_authdata_bot_internalize(krb5_context kcontext,
                             krb5_authdata_context context,
                             void *plugin_context, void *request_context,
                             krb5_octet **buffer, size_t *lenremain)
{
    struct sssd_authdata_bot_context *ctx = request_context;
    krb5_int32 count;
    krb5_error_code ret;

    krb5_free_data_contents(kcontext, &ctx->pac);
    memset(&ctx->pac, 0, sizeof(ctx->pac));
    ctx->duplicate = FALSE;
    ret = krb5_ser_unpack_int32(&count, buffer, lenremain);
    return ret != 0 ? ret : count == 0 ? 0 : EINVAL;
}

static krb5_authdatatype sssd_authdata_bot_ad_types[] = {
    KRB5_AUTHDATA_WIN2K_PAC, 0
};

krb5plugin_authdata_client_ftable_v0 authdata_client_0 = {
    .name = "sssd_authdata_bot",
    .ad_type_list = sssd_authdata_bot_ad_types,
    .init = sssd_authdata_bot_init,
    .flags = sssd_authdata_bot_flags,
    .request_init = sssd_authdata_bot_request_init,
    .request_fini = sssd_authdata_bot_request_fini,
    .import_authdata = sssd_authdata_bot_import_authdata,
    .verify = sssd_authdata_bot_verify,
    .size = sssd_authdata_bot_size,
    .externalize = sssd_authdata_bot_externalize,
    .internalize = sssd_authdata_bot_internalize,
};
