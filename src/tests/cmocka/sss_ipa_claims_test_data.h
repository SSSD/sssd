/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Encode the same uncompressed CLAIMS_SET_METADATA_NDR profile as IPA.
 */
#ifndef SSS_IPA_CLAIMS_TEST_DATA_H_
#define SSS_IPA_CLAIMS_TEST_DATA_H_

#include <ndr.h>
#include <gen_ndr/claims.h>
#include "util/sss_ipa_claims.h"

extern enum ndr_err_code ndr_push_CLAIMS_SET_METADATA_NDR(
    struct ndr_push *ndr, ndr_flags_type flags,
    const struct CLAIMS_SET_METADATA_NDR *claims);

struct test_ipa_claims {
    uint64_t version[2];
    const char *values[2][5][2];
    struct CLAIM_ENTRY entries[2][5];
    struct CLAIMS_ARRAY arrays[2];
    struct CLAIMS_SET set;
    struct CLAIMS_SET_NDR set_ndr;
    struct CLAIMS_SET_METADATA metadata;
    struct CLAIMS_SET_METADATA_NDR wrapper;
};

static void test_ipa_claims_init(struct test_ipa_claims *f)
{
    const char *ad_ids[] = {
        SSS_IPA_CLAIM_VERSION, SSS_IPA_CLAIM_OBO_PRINCIPAL,
        SSS_IPA_CLAIM_OBO_USERNAME, SSS_IPA_CLAIM_SERVICE_PRINCIPAL,
    };
    const char *ad_values[] = {
        "1", "alice@EXAMPLE.COM", "alice", "mcp/issuer@EXAMPLE.COM",
    };

    memset(f, 0, sizeof(*f));
    f->version[0] = SSS_IPA_CLAIMS_VERSION;
    for (size_t i = 0; i < 4; i++) {
        f->values[0][i][0] = ad_values[i];
        f->values[0][i][1] = ad_values[i];
        f->entries[0][i] = (struct CLAIM_ENTRY) {
            .id = ad_ids[i], .type = CLAIM_TYPE_STRING,
            .values.claim_string = {
                .value_count = 1, .values = f->values[0][i],
            },
        };
    }
    f->entries[0][0].type = CLAIM_TYPE_UINT64;
    f->entries[0][0].values.claim_uint64 = (struct CLAIM_UINT64) {
        .value_count = 1, .values = f->version,
    };
    f->values[1][0][0] = "request-123";
    f->values[1][0][1] = "request-456";
    f->values[1][1][0] = "optional-agent";
    f->entries[1][0] = (struct CLAIM_ENTRY) {
        .id = SSS_IPA_CLAIM_SERVICE_REQUEST_ID, .type = CLAIM_TYPE_STRING,
        .values.claim_string = { .value_count = 1, .values = f->values[1][0] },
    };
    f->entries[1][1] = (struct CLAIM_ENTRY) {
        .id = SSS_IPA_CLAIM_SERVICE_DATA "agent", .type = CLAIM_TYPE_STRING,
        .values.claim_string = { .value_count = 1, .values = f->values[1][1] },
    };
    f->arrays[0] = (struct CLAIMS_ARRAY) {
        .claims_source_type = CLAIMS_SOURCE_TYPE_AD,
        .claims_count = 4, .claim_entries = f->entries[0],
    };
    f->arrays[1] = (struct CLAIMS_ARRAY) {
        .claims_source_type = CLAIMS_SOURCE_TYPE_CERTIFICATE,
        .claims_count = 2, .claim_entries = f->entries[1],
    };
    f->set.claims_array_count = 2;
    f->set.claims_arrays = f->arrays;
    f->set_ndr.claims.claims = &f->set;
    f->metadata.claims_set = &f->set_ndr;
    f->metadata.compression_format = CLAIMS_COMPRESSION_FORMAT_NONE;
    f->wrapper.claims.metadata = &f->metadata;
}

static DATA_BLOB test_ipa_claims_encode(TALLOC_CTX *ctx,
                                       struct test_ipa_claims *f)
{
    DATA_BLOB blob = {0};
    enum ndr_err_code err;

    err = ndr_push_struct_blob(
        &blob, ctx, &f->wrapper,
        (ndr_push_flags_fn_t)ndr_push_CLAIMS_SET_METADATA_NDR);
    assert_int_equal(err, NDR_ERR_SUCCESS);
    return blob;
}

#endif /* SSS_IPA_CLAIMS_TEST_DATA_H_ */
