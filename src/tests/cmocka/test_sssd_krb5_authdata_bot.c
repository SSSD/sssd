/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "config.h"
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>
#include <krb5.h>
#include <security/pam_appl.h>

#include "sss_client/krb5_authdata_int.h"
#include "sss_client/sss_cli.h"
#include "shared/safealign.h"
#include "tests/cmocka/sss_ipa_claims_test_data.h"

extern krb5plugin_authdata_client_ftable_v0 authdata_client_0;

#define BOT_NAME "BOT-1000-0123456789abcdef"
#define BOT_PRINCIPAL BOT_NAME "@EXAMPLE.COM"

static unsigned int registrations;
static int registration_error;

int sss_pam_make_request(enum sss_cli_command cmd,
                         struct sss_cli_req_data *rd,
                         uint8_t **repbuf, size_t *replen, int *errnop)
{
    const uint8_t *body = rd->data;
    struct sss_ipa_claims *claims = NULL;
    TALLOC_CTX *ctx = talloc_new(NULL);
    uint32_t version;
    uint32_t len;
    size_t pos = 0;

    registrations++;
    assert_int_equal(cmd, SSS_PAM_BOT_REGISTER);
    SAFEALIGN_COPY_UINT32(&version, body + pos, &pos);
    assert_int_equal(version, SSS_BOT_REGISTER_VERSION);
    assert_string_equal((const char *)body + pos, BOT_NAME);
    pos += strlen(BOT_NAME) + 1;
    SAFEALIGN_COPY_UINT32(&len, body + pos, &pos);
    assert_int_equal(rd->len - pos, len);
    assert_int_equal(sss_ipa_claims_decode(ctx, body + pos, len, &claims), EOK);
    assert_string_equal(claims->service_request_id, "request-123");
    talloc_free(ctx);
    *errnop = registration_error;
    return registration_error == 0 ? PAM_SUCCESS : PAM_SERVICE_ERR;
}

static krb5_error_code verify(krb5_context ctx, krb5_authdata **ad,
                              krb5_principal client, krb5_keyblock *key,
                              krb5_timestamp authtime)
{
    krb5plugin_authdata_client_ftable_v0 *vt = &authdata_client_0;
    krb5_enc_tkt_part enc = {0};
    krb5_ticket ticket = {0};
    krb5_ap_req req = {0};
    void *request_context = NULL;
    krb5_error_code ret;

    enc.client = client;
    enc.times.authtime = authtime;
    ticket.enc_part2 = &enc;
    req.ticket = &ticket;
    assert_int_equal(vt->request_init(ctx, NULL, NULL, &request_context), 0);
    ret = vt->import_authdata(ctx, NULL, NULL, request_context, ad,
                              FALSE, NULL);
    if (ret == 0) {
        ret = vt->verify(ctx, NULL, NULL, request_context, NULL, key, &req);
    }
    vt->request_fini(ctx, NULL, NULL, request_context);
    return ret;
}

static void test_verified_pac(void **state)
{
    krb5_context ctx;
    krb5_principal client;
    krb5_keyblock key = {0};
    krb5_keyblock wrong_key = {0};
    krb5_pac pac;
    krb5_data signed_pac = {0};
    krb5_data claims;
    krb5_authdata ad = { .ad_type = KRB5_AUTHDATA_WIN2K_PAC };
    krb5_authdata *authdata[] = { &ad, NULL, NULL };
    TALLOC_CTX *mem_ctx = talloc_new(NULL);
    struct test_ipa_claims fixture;
    DATA_BLOB blob;
    krb5_flags flags;

    registrations = 0;
    registration_error = 0;
    authdata_client_0.flags(NULL, NULL, KRB5_AUTHDATA_WIN2K_PAC, &flags);
    assert_true(flags & AD_USAGE_TGS_REQ);
    assert_false(flags & AD_USAGE_AP_REQ);
    assert_int_equal(krb5_init_context(&ctx), 0);
    assert_int_equal(krb5_parse_name(ctx, BOT_PRINCIPAL, &client), 0);
    assert_int_equal(krb5_c_make_random_key(
        ctx, ENCTYPE_AES256_CTS_HMAC_SHA1_96, &key), 0);
    assert_int_equal(krb5_c_make_random_key(
        ctx, ENCTYPE_AES256_CTS_HMAC_SHA1_96, &wrong_key), 0);
    test_ipa_claims_init(&fixture);
    blob = test_ipa_claims_encode(mem_ctx, &fixture);
    claims = (krb5_data) { .data = (char *)blob.data, .length = blob.length };
    assert_int_equal(krb5_pac_init(ctx, &pac), 0);
    assert_int_equal(krb5_pac_add_buffer(
        ctx, pac, KRB5_PAC_CLIENT_CLAIMS, &claims), 0);
    assert_int_equal(krb5_pac_sign(ctx, pac, 1234, client, &key, &key,
                                  &signed_pac), 0);
    ad.contents = (krb5_octet *)signed_pac.data;
    ad.length = signed_pac.length;

    assert_int_equal(verify(ctx, authdata, client, &key, 1234), 0);
    assert_int_equal(registrations, 1);
    assert_int_not_equal(verify(ctx, authdata, client, &wrong_key, 1234), 0);
    assert_int_not_equal(verify(ctx, authdata, client, &key, 1235), 0);
    assert_int_equal(registrations, 1);

    authdata[1] = &ad;
    assert_int_not_equal(verify(ctx, authdata, client, &key, 1234), 0);
    assert_int_equal(registrations, 1);
    authdata[1] = NULL;
    registration_error = EPERM;
    assert_int_equal(verify(ctx, authdata, client, &key, 1234), EPERM);
    assert_int_equal(registrations, 2);

    krb5_free_data_contents(ctx, &signed_pac);
    krb5_pac_free(ctx, pac);

    /* A correctly signed PAC without workload claims is not sufficient. */
    assert_int_equal(krb5_pac_init(ctx, &pac), 0);
    assert_int_equal(krb5_pac_sign(ctx, pac, 1234, client, &key, &key,
                                  &signed_pac), 0);
    ad.contents = (krb5_octet *)signed_pac.data;
    ad.length = signed_pac.length;
    assert_int_not_equal(verify(ctx, authdata, client, &key, 1234), 0);
    assert_int_equal(registrations, 2);
    krb5_free_data_contents(ctx, &signed_pac);
    krb5_pac_free(ctx, pac);

    claims.length = SSS_BOT_CLAIMS_MAX_SIZE + 1;
    claims.data = talloc_zero_array(mem_ctx, char, claims.length);
    assert_non_null(claims.data);
    assert_int_equal(krb5_pac_init(ctx, &pac), 0);
    assert_int_equal(krb5_pac_add_buffer(
        ctx, pac, KRB5_PAC_CLIENT_CLAIMS, &claims), 0);
    assert_int_equal(krb5_pac_sign(ctx, pac, 1234, client, &key, &key,
                                  &signed_pac), 0);
    ad.contents = (krb5_octet *)signed_pac.data;
    ad.length = signed_pac.length;
    assert_int_not_equal(verify(ctx, authdata, client, &key, 1234), 0);
    assert_int_equal(registrations, 2);
    krb5_free_data_contents(ctx, &signed_pac);
    krb5_pac_free(ctx, pac);

    krb5_free_keyblock_contents(ctx, &key);
    krb5_free_keyblock_contents(ctx, &wrong_key);
    krb5_free_principal(ctx, client);
    krb5_free_context(ctx);
    talloc_free(mem_ctx);
}

static void test_missing_and_ordinary(void **state)
{
    krb5_context ctx;
    krb5_principal bot;
    krb5_principal user;
    krb5_authdata ad = {
        .ad_type = KRB5_AUTHDATA_WIN2K_PAC,
        .contents = (krb5_octet *)"bad", .length = 3,
    };
    krb5_authdata *authdata[] = { &ad, NULL };

    registrations = 0;
    assert_int_equal(krb5_init_context(&ctx), 0);
    assert_int_equal(krb5_parse_name(ctx, BOT_PRINCIPAL, &bot), 0);
    assert_int_equal(krb5_parse_name(ctx, "alice@EXAMPLE.COM", &user), 0);
    assert_int_not_equal(verify(ctx, NULL, bot, NULL, 1234), 0);
    assert_int_not_equal(verify(ctx, authdata, bot, NULL, 1234), 0);
    assert_int_equal(verify(ctx, NULL, user, NULL, 1234), 0);
    assert_int_equal(verify(ctx, authdata, user, NULL, 1234), 0);
    assert_int_equal(registrations, 0);
    krb5_free_principal(ctx, bot);
    krb5_free_principal(ctx, user);
    krb5_free_context(ctx);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_verified_pac),
        cmocka_unit_test(test_missing_and_ordinary),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
