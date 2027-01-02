/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "config.h"
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "tests/cmocka/sss_ipa_claims_test_data.h"

static void assert_invalid(struct test_ipa_claims *fixture)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct sss_ipa_claims *claims = NULL;
    DATA_BLOB blob = test_ipa_claims_encode(ctx, fixture);

    assert_int_equal(sss_ipa_claims_decode(ctx, blob.data, blob.length,
                                          &claims), EINVAL);
    assert_null(claims);
    talloc_free(ctx);
}

static void test_roundtrip(void **state)
{
    struct test_ipa_claims fixture;
    struct sss_ipa_claims *claims = NULL;
    TALLOC_CTX *ctx = talloc_new(NULL);
    DATA_BLOB blob;

    test_ipa_claims_init(&fixture);
    fixture.values[1][0][0] = "požadavek 😀";
    fixture.entries[1][1].id = SSS_IPA_CLAIM_SERVICE_DATA "a/=/%\n😀";
    fixture.values[1][1][0] = "";
    blob = test_ipa_claims_encode(ctx, &fixture);
    assert_int_equal(sss_ipa_claims_decode(ctx, blob.data, blob.length,
                                          &claims), EOK);
    assert_int_equal(claims->version, 1);
    assert_string_equal(claims->obo_principal, "alice@EXAMPLE.COM");
    assert_string_equal(claims->obo_username, "alice");
    assert_string_equal(claims->service_principal, "mcp/issuer@EXAMPLE.COM");
    assert_string_equal(claims->service_request_id, "požadavek 😀");
    /* Only the result and the four mandatory strings are retained. */
    assert_int_equal(talloc_total_blocks(claims), 5);
    talloc_free(claims);

    fixture.arrays[1].claims_count = 1; /* No optional metadata. */
    blob = test_ipa_claims_encode(ctx, &fixture);
    assert_int_equal(sss_ipa_claims_decode(ctx, blob.data, blob.length,
                                          &claims), EOK);
    talloc_free(ctx);
}

static void test_required_fields(void **state)
{
    struct test_ipa_claims f;
    struct CLAIM_ENTRY *entry;

    for (size_t i = 0; i < 5; i++) {
        test_ipa_claims_init(&f);
        entry = i < 4 ? &f.entries[0][i] : &f.entries[1][0];
        entry->id = "ipa://unknown";
        assert_invalid(&f);

        test_ipa_claims_init(&f);
        entry = i < 4 ? &f.entries[0][i] : &f.entries[1][0];
        if (i == 0) {
            entry->type = CLAIM_TYPE_STRING;
            entry->values.claim_string = (struct CLAIM_STRING) {
                .value_count = 1, .values = f.values[0][0],
            };
        } else {
            entry->type = CLAIM_TYPE_UINT64;
            entry->values.claim_uint64 = (struct CLAIM_UINT64) {
                .value_count = 1, .values = f.version,
            };
        }
        assert_invalid(&f);

        test_ipa_claims_init(&f);
        entry = i < 4 ? &f.entries[0][i] : &f.entries[1][0];
        if (i == 0) {
            entry->values.claim_uint64.value_count = 2;
        } else {
            entry->values.claim_string.value_count = 2;
        }
        assert_invalid(&f);

        if (i != 0) {
            test_ipa_claims_init(&f);
            if (i < 4) {
                f.values[0][i][0] = "";
            } else {
                f.values[1][0][0] = "";
            }
            assert_invalid(&f);
        }
    }
    test_ipa_claims_init(&f);
    f.version[0] = 2;
    assert_invalid(&f);
    test_ipa_claims_init(&f);
    f.arrays[0].claims_source_type = CLAIMS_SOURCE_TYPE_CERTIFICATE;
    assert_invalid(&f);
    test_ipa_claims_init(&f);
    f.arrays[1].claims_source_type = CLAIMS_SOURCE_TYPE_AD;
    assert_invalid(&f);
}

static void test_duplicates_and_metadata(void **state)
{
    struct test_ipa_claims f;

    test_ipa_claims_init(&f);
    f.entries[1][1] = f.entries[1][0];
    assert_invalid(&f);
    test_ipa_claims_init(&f);
    f.entries[1][2] = f.entries[1][1];
    f.arrays[1].claims_count = 3;
    assert_invalid(&f);
    test_ipa_claims_init(&f);
    f.entries[1][1].id = SSS_IPA_CLAIM_SERVICE_DATA;
    assert_invalid(&f);
    test_ipa_claims_init(&f);
    f.entries[0][4] = f.entries[1][1];
    f.arrays[0].claims_count = 5;
    f.arrays[1].claims_count = 1;
    assert_invalid(&f);
    test_ipa_claims_init(&f);
    f.set.reserved_type = 1;
    assert_invalid(&f);
    test_ipa_claims_init(&f);
    f.metadata.reserved_type = 1;
    assert_invalid(&f);
}

static void test_encoding_limits(void **state)
{
    struct test_ipa_claims f;
    struct sss_ipa_claims *claims = NULL;
    TALLOC_CTX *ctx = talloc_new(NULL);
    DATA_BLOB blob;
    uint8_t *trailing;

    test_ipa_claims_init(&f);
    blob = test_ipa_claims_encode(ctx, &f);
    for (size_t i = 0; i < blob.length; i++) {
        assert_int_not_equal(sss_ipa_claims_decode(ctx, blob.data, i,
                                                  &claims), EOK);
        assert_null(claims);
    }
    trailing = talloc_zero_array(ctx, uint8_t, blob.length + 1);
    memcpy(trailing, blob.data, blob.length);
    assert_int_equal(sss_ipa_claims_decode(ctx, trailing, blob.length + 1,
                                          &claims), EINVAL);
    assert_int_equal(sss_ipa_claims_decode(ctx, blob.data,
                                          SSS_IPA_CLAIMS_MAX_SIZE + 1,
                                          &claims), EINVAL);
    assert_int_equal(sss_ipa_claims_decode(ctx, NULL, 1, &claims), EINVAL);
    assert_int_equal(sss_ipa_claims_decode(ctx, blob.data, blob.length, NULL),
                     EINVAL);
    talloc_free(ctx);
}

static void test_claim_count_limit(void **state)
{
    struct test_ipa_claims f;
    struct sss_ipa_claims *claims = NULL;
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct CLAIM_ENTRY *entries;
    DATA_BLOB blob;

    test_ipa_claims_init(&f);
    entries = talloc_zero_array(ctx, struct CLAIM_ENTRY,
                                SSS_IPA_CLAIMS_MAX_COUNT);
    assert_non_null(entries);
    entries[0] = f.entries[1][0];
    for (size_t i = 1; i < SSS_IPA_CLAIMS_MAX_COUNT; i++) {
        entries[i] = f.entries[1][1];
        entries[i].id = talloc_asprintf(
            ctx, SSS_IPA_CLAIM_SERVICE_DATA "%zu", i);
        assert_non_null(entries[i].id);
    }
    f.arrays[1].claim_entries = entries;
    f.arrays[1].claims_count = SSS_IPA_CLAIMS_MAX_COUNT - 4;
    blob = test_ipa_claims_encode(ctx, &f);
    assert_int_equal(sss_ipa_claims_decode(ctx, blob.data, blob.length,
                                          &claims), EOK);
    talloc_free(claims);
    f.arrays[1].claims_count++;
    assert_invalid(&f);
    talloc_free(ctx);
}

static void test_compression(void **state)
{
    struct test_ipa_claims f;

    test_ipa_claims_init(&f);
    f.metadata.compression_format = CLAIMS_COMPRESSION_FORMAT_XPRESS_HUFF;
    assert_invalid(&f);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_roundtrip),
        cmocka_unit_test(test_required_fields),
        cmocka_unit_test(test_duplicates_and_metadata),
        cmocka_unit_test(test_encoding_limits),
        cmocka_unit_test(test_claim_count_limit),
        cmocka_unit_test(test_compression),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
