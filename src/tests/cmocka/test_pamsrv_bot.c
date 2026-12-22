/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "tests/cmocka/common_mock.h"
#include <sys/socket.h>
#include "responder/common/responder_packet.h"
#include "responder/pam/pamsrv.h"
#include "responder/pam/pamsrv_bot.h"
#include "util/sss_bot.h"
#include "tests/cmocka/sss_ipa_claims_test_data.h"

#define BOT_NAME "BOT-1000-0123456789abcdef"

static bool expire_immediately;
static int reply_error;

const char *__wrap_sss_resp_get_shell_override(struct ldb_message *msg,
                                              struct resp_ctx *rctx,
                                              struct sss_domain_info *domain)
{
    return "/bin/bash";
}

int __wrap_sss_cmd_send_error(struct cli_ctx *cctx, int error)
{
    reply_error = error;
    return EOK;
}

int __wrap_sss_cmd_send_empty(struct cli_ctx *cctx)
{
    reply_error = EOK;
    return EOK;
}

void __wrap_sss_cmd_done(struct cli_ctx *cctx, void *freectx)
{
}

struct timeval __real_tevent_timeval_current_ofs(uint32_t secs, uint32_t usecs);

struct timeval __wrap_tevent_timeval_current_ofs(uint32_t secs, uint32_t usecs)
{
    return __real_tevent_timeval_current_ofs(expire_immediately ? 0 : secs,
                                            usecs);
}

static DATA_BLOB registration(TALLOC_CTX *ctx, struct test_ipa_claims *f,
                               const char *name)
{
    DATA_BLOB claims = test_ipa_claims_encode(ctx, f);
    DATA_BLOB body;
    size_t pos = 0;
    size_t name_len = strlen(name) + 1;

    body.length = sizeof(uint32_t) * 2 + name_len + claims.length;
    body.data = talloc_array(ctx, uint8_t, body.length);
    assert_non_null(body.data);
    SAFEALIGN_SET_UINT32(body.data + pos, SSS_BOT_REGISTER_VERSION, &pos);
    SAFEALIGN_SET_STRING(body.data + pos, name, name_len, &pos);
    SAFEALIGN_SET_UINT32(body.data + pos, claims.length, &pos);
    SAFEALIGN_SET_STRING(body.data + pos, claims.data, claims.length, &pos);
    return body;
}

static void test_registration(void **state)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct tevent_context *ev = tevent_context_init(ctx);
    struct pam_bot_ctx *cache;
    struct test_ipa_claims f;
    DATA_BLOB body;
    size_t blocks;
    uint32_t version;

    assert_int_equal(pam_bot_init(ctx, ev, &cache), EOK);
    test_ipa_claims_init(&f);
    body = registration(ctx, &f, BOT_NAME);
    assert_int_equal(pam_bot_register(cache, body.data, body.length), EOK);
    assert_int_equal(hash_count(cache->table), 1);
    blocks = talloc_total_blocks(cache);
    /* Replacement cancels the previous timer and releases its context. */
    for (size_t i = 0; i < 3; i++) {
        assert_int_equal(pam_bot_register(cache, body.data, body.length), EOK);
        assert_int_equal(hash_count(cache->table), 1);
        assert_int_equal(talloc_total_blocks(cache), blocks);
    }
    for (size_t i = 0; i < body.length; i++) {
        assert_int_not_equal(pam_bot_register(cache, body.data, i), EOK);
        assert_int_equal(hash_count(cache->table), 1);
        assert_int_equal(talloc_total_blocks(cache), blocks);
    }
    version = 2;
    memcpy(body.data, &version, sizeof(version));
    assert_int_equal(pam_bot_register(cache, body.data, body.length), EINVAL);
    assert_int_equal(hash_count(cache->table), 1);

    body = registration(ctx, &f, BOT_NAME "@EXAMPLE.COM");
    assert_int_equal(pam_bot_register(cache, body.data, body.length), EINVAL);
    f.version[0] = 2;
    body = registration(ctx, &f, BOT_NAME);
    assert_int_equal(pam_bot_register(cache, body.data, body.length), EINVAL);
    assert_int_equal(hash_count(cache->table), 1);
    talloc_free(ctx);
}

static void test_expiration(void **state)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct tevent_context *ev = tevent_context_init(ctx);
    struct pam_bot_ctx *cache;
    struct test_ipa_claims f;
    DATA_BLOB body;

    assert_int_equal(pam_bot_init(ctx, ev, &cache), EOK);
    test_ipa_claims_init(&f);
    body = registration(ctx, &f, BOT_NAME);
    expire_immediately = true;
    assert_int_equal(pam_bot_register(cache, body.data, body.length), EOK);
    expire_immediately = false;
    assert_int_equal(hash_count(cache->table), 1);
    assert_int_equal(tevent_loop_once(ev), 0);
    assert_int_equal(hash_count(cache->table), 0);
    talloc_free(ctx);
}

static void test_privileged_registration(void **state)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct tevent_context *ev = tevent_context_init(ctx);
    struct cli_ctx *cctx = talloc_zero(ctx, struct cli_ctx);
    struct resp_ctx *rctx = talloc_zero(ctx, struct resp_ctx);
    struct pam_ctx *pctx = talloc_zero(ctx, struct pam_ctx);
    struct cli_protocol *protocol = talloc_zero(ctx, struct cli_protocol);
    struct test_ipa_claims f;
    DATA_BLOB body;

    cctx->rctx = rctx;
    cctx->protocol_ctx = protocol;
    rctx->pvt_ctx = pctx;
    protocol->creq = talloc_zero(ctx, struct cli_request);
    assert_int_equal(pam_bot_init(ctx, ev, &pctx->bot_ctx), EOK);
    test_ipa_claims_init(&f);
    body = registration(ctx, &f, BOT_NAME);
    assert_int_equal(sss_packet_new(ctx, 0, SSS_PAM_BOT_REGISTER,
                                    &protocol->creq->in), EOK);
    assert_int_equal(sss_packet_set_body(protocol->creq->in, body.data,
                                         body.length), EOK);
    cctx->priv = 0;
    assert_int_equal(pam_bot_cmd_register(cctx), EOK);
    assert_int_equal(reply_error, EPERM);
    assert_int_equal(hash_count(pctx->bot_ctx->table), 0);
    cctx->priv = 1;
    assert_int_equal(pam_bot_cmd_register(cctx), EOK);
    assert_int_equal(reply_error, EOK);
    assert_int_equal(hash_count(pctx->bot_ctx->table), 1);
    talloc_free(ctx);
}

static void test_large_registration_packet(void **state)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct tevent_context *ev = tevent_context_init(ctx);
    struct pam_bot_ctx *cache;
    struct test_ipa_claims f;
    DATA_BLOB body;
    struct sss_packet *out;
    struct sss_packet *in;
    uint8_t *received;
    size_t len;
    int sockets[2];
    int ret;
    char *request_id = talloc_array(ctx, char, 2049);

    memset(request_id, 'a', 2048);
    request_id[2048] = '\0';
    test_ipa_claims_init(&f);
    f.values[1][0][0] = request_id;
    body = registration(ctx, &f, BOT_NAME);
    assert_true(body.length > SSS_PACKET_MAX_RECV_SIZE);
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    assert_int_equal(sss_packet_new(ctx, 0, SSS_PAM_BOT_REGISTER, &out), EOK);
    assert_int_equal(sss_packet_set_body(out, body.data, body.length), EOK);
    assert_int_equal(sss_packet_new(ctx, 0, 0, &in), EOK);
    assert_int_equal(sss_packet_send(out, sockets[0]), EOK);
    do {
        ret = sss_packet_recv(in, sockets[1]);
    } while (ret == EAGAIN);
    assert_int_equal(ret, EOK);
    sss_packet_get_body(in, &received, &len);
    assert_int_equal(len, body.length);
    assert_memory_equal(received, body.data, len);
    assert_int_equal(pam_bot_init(ctx, ev, &cache), EOK);
    assert_int_equal(pam_bot_register(cache, received, len), EOK);
    close(sockets[0]);
    close(sockets[1]);
    talloc_free(ctx);
}

static struct pam_auth_req *session(TALLOC_CTX *ctx)
{
    struct pam_auth_req *preq = talloc_zero(ctx, struct pam_auth_req);

    preq->pd = talloc_zero(preq, struct pam_data);
    preq->domain = talloc_zero(preq, struct sss_domain_info);
    preq->user_obj = ldb_msg_new(preq);
    assert_int_equal(ldb_msg_add_string(preq->user_obj, SYSDB_NAME,
                                        "alice@example.com"), EOK);
    preq->cctx = talloc_zero(preq, struct cli_ctx);
    preq->cctx->rctx = talloc_zero(preq, struct resp_ctx);
    assert_int_equal(sss_bot_parse(preq, BOT_NAME, &preq->bot), EOK);
    return preq;
}

static void test_environment(void **state)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct tevent_context *ev = tevent_context_init(ctx);
    struct pam_bot_ctx *cache;
    struct pam_auth_req *preq;
    struct response_data *response;
    struct test_ipa_claims f;
    DATA_BLOB body;
    const char *expected[] = {
        "SSS_BOT_NAME=" BOT_NAME,
        "SSS_BOT_ORIGINAL_USER=alice@example.com",
        "SSS_BOT_ORIGINAL_SHELL=/bin/bash",
        "SSS_BOT_CLAIM_VERSION=1",
        "SSS_BOT_OBO_PRINCIPAL=alice@EXAMPLE.COM",
        "SSS_BOT_OBO_USERNAME=alice",
        "SSS_BOT_SERVICE_PRINCIPAL=mcp/issuer@EXAMPLE.COM",
        "SSS_BOT_SERVICE_REQUEST_ID=request-123",
    };
    size_t count;
    bool found;

    assert_int_equal(pam_bot_init(ctx, ev, &cache), EOK);
    test_ipa_claims_init(&f);
    f.entries[1][1].id = SSS_IPA_CLAIM_SERVICE_DATA "SSS_BOT_SERVICE_PRINCIPAL";
    body = registration(ctx, &f, BOT_NAME);
    assert_int_equal(pam_bot_register(cache, body.data, body.length), EOK);
    /* Reusable tickets can open more than one session before cache expiry. */
    for (size_t attempt = 0; attempt < 2; attempt++) {
        preq = session(ctx);
        assert_int_equal(pam_bot_export_env(preq, cache), EOK);
        count = 0;
        for (response = preq->pd->resp_list; response; response = response->next) {
            assert_int_equal(response->type, SSS_PAM_ENV_ITEM);
            found = false;
            for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
                if (strcmp((const char *)response->data, expected[i]) == 0) {
                    assert_int_equal(response->len, strlen(expected[i]) + 1);
                    found = true;
                    break;
                }
            }
            assert_true(found); /* No optional or legacy metadata exports. */
            count++;
        }
        assert_int_equal(count, sizeof(expected) / sizeof(expected[0]));
        talloc_free(preq);
    }
    talloc_free(ctx);
}

static void test_missing_context(void **state)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct tevent_context *ev = tevent_context_init(ctx);
    struct pam_bot_ctx *cache;
    struct pam_auth_req *preq = session(ctx);
    struct test_ipa_claims f;
    DATA_BLOB body;

    assert_int_equal(pam_bot_init(ctx, ev, &cache), EOK);
    assert_int_equal(pam_bot_export_env(preq, NULL), EIO);
    assert_int_equal(pam_bot_export_env(preq, cache), ENOENT);
    assert_null(preq->pd->resp_list);
    test_ipa_claims_init(&f);
    body = registration(ctx, &f, BOT_NAME);
    expire_immediately = true;
    assert_int_equal(pam_bot_register(cache, body.data, body.length), EOK);
    expire_immediately = false;
    assert_int_equal(tevent_loop_once(ev), EOK);
    assert_int_equal(pam_bot_export_env(preq, cache), ENOENT);
    assert_null(preq->pd->resp_list);
    talloc_free(preq->bot);
    preq->bot = NULL;
    assert_int_equal(pam_bot_export_env(preq, NULL), EOK);
    assert_null(preq->pd->resp_list);
    talloc_free(ctx);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_registration),
        cmocka_unit_test(test_expiration),
        cmocka_unit_test(test_privileged_registration),
        cmocka_unit_test(test_large_registration_packet),
        cmocka_unit_test(test_environment),
        cmocka_unit_test(test_missing_context),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
