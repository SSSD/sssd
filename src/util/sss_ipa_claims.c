/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "config.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "util/sss_ipa_claims.h"

#ifdef HAVE_IPA_PAC_CLAIMS
#include <ndr.h>
#include <gen_ndr/claims.h>

/* Samba exports this routine but does not install gen_ndr/ndr_claims.h. */
extern enum ndr_err_code ndr_pull_CLAIMS_SET_METADATA_NDR(
    struct ndr_pull *ndr, ndr_flags_type flags,
    struct CLAIMS_SET_METADATA_NDR *claims);

static int compare_ids(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static errno_t claims_extract(TALLOC_CTX *mem_ctx,
                             const struct CLAIMS_SET *set,
                             struct sss_ipa_claims **_claims)
{
    static const struct {
        const char *id;
        enum CLAIM_TYPE type;
        enum CLAIMS_SOURCE_TYPE source;
    } required[] = {
        {SSS_IPA_CLAIM_VERSION, CLAIM_TYPE_UINT64, CLAIMS_SOURCE_TYPE_AD},
        {SSS_IPA_CLAIM_OBO_PRINCIPAL, CLAIM_TYPE_STRING, CLAIMS_SOURCE_TYPE_AD},
        {SSS_IPA_CLAIM_OBO_USERNAME, CLAIM_TYPE_STRING, CLAIMS_SOURCE_TYPE_AD},
        {SSS_IPA_CLAIM_SERVICE_PRINCIPAL, CLAIM_TYPE_STRING,
         CLAIMS_SOURCE_TYPE_AD},
        {SSS_IPA_CLAIM_SERVICE_REQUEST_ID, CLAIM_TYPE_STRING,
         CLAIMS_SOURCE_TYPE_CERTIFICATE},
    };
    const size_t required_count = sizeof(required) / sizeof(required[0]);
    const struct CLAIM_ENTRY *fields[5] = {0};
    struct sss_ipa_claims *claims = NULL;
    const char **ids;
    size_t count = 0;
    size_t index = 0;
    errno_t ret = EINVAL;

    if (set == NULL || set->claims_array_count == 0
            || set->claims_array_count > 2 || set->claims_arrays == NULL
            || set->reserved_type != 0 || set->reserved_field_size != 0) {
        return EINVAL;
    }
    for (uint32_t i = 0; i < set->claims_array_count; i++) {
        const struct CLAIMS_ARRAY *array = &set->claims_arrays[i];
        if (array->claims_count > SSS_IPA_CLAIMS_MAX_COUNT - count
                || (array->claims_count != 0 && array->claim_entries == NULL)) {
            return EINVAL;
        }
        count += array->claims_count;
    }
    if (count < required_count) {
        return EINVAL;
    }
    ids = talloc_array(mem_ctx, const char *, count);
    if (ids == NULL) {
        return ENOMEM;
    }

    for (uint32_t i = 0; i < set->claims_array_count; i++) {
        const struct CLAIMS_ARRAY *array = &set->claims_arrays[i];
        for (uint32_t j = 0; j < array->claims_count; j++) {
            const struct CLAIM_ENTRY *entry = &array->claim_entries[j];

            if (entry->id == NULL || entry->id[0] == '\0') {
                goto done;
            }
            ids[index++] = entry->id;
            if (strncmp(entry->id, SSS_IPA_CLAIM_SERVICE_DATA,
                        sizeof(SSS_IPA_CLAIM_SERVICE_DATA) - 1) == 0) {
                if (entry->id[sizeof(SSS_IPA_CLAIM_SERVICE_DATA) - 1] == '\0'
                        || array->claims_source_type !=
                            CLAIMS_SOURCE_TYPE_CERTIFICATE
                        || entry->type != CLAIM_TYPE_STRING
                        || entry->values.claim_string.value_count != 1
                        || entry->values.claim_string.values == NULL
                        || entry->values.claim_string.values[0] == NULL) {
                    goto done;
                }
            }
            for (size_t k = 0; k < required_count; k++) {
                if (strcmp(entry->id, required[k].id) != 0) {
                    continue;
                }
                if (fields[k] != NULL || entry->type != required[k].type
                        || array->claims_source_type != required[k].source) {
                    goto done;
                }
                if (entry->type == CLAIM_TYPE_UINT64) {
                    if (entry->values.claim_uint64.value_count != 1
                            || entry->values.claim_uint64.values == NULL
                            || entry->values.claim_uint64.values[0] !=
                                SSS_IPA_CLAIMS_VERSION) {
                        goto done;
                    }
                } else if (entry->values.claim_string.value_count != 1
                        || entry->values.claim_string.values == NULL
                        || entry->values.claim_string.values[0] == NULL
                        || entry->values.claim_string.values[0][0] == '\0') {
                    goto done;
                }
                fields[k] = entry;
            }
        }
    }
    for (size_t k = 0; k < required_count; k++) {
        if (fields[k] == NULL) {
            goto done;
        }
    }
    qsort(ids, count, sizeof(*ids), compare_ids);
    for (size_t i = 1; i < count; i++) {
        if (strcmp(ids[i - 1], ids[i]) == 0) {
            goto done;
        }
    }

    claims = talloc_zero(mem_ctx, struct sss_ipa_claims);
    if (claims == NULL) {
        ret = ENOMEM;
        goto done;
    }
    claims->version = SSS_IPA_CLAIMS_VERSION;
    claims->obo_principal =
        talloc_strdup(claims, fields[1]->values.claim_string.values[0]);
    claims->obo_username =
        talloc_strdup(claims, fields[2]->values.claim_string.values[0]);
    claims->service_principal =
        talloc_strdup(claims, fields[3]->values.claim_string.values[0]);
    claims->service_request_id =
        talloc_strdup(claims, fields[4]->values.claim_string.values[0]);
    if (claims->obo_principal == NULL || claims->obo_username == NULL
            || claims->service_principal == NULL
            || claims->service_request_id == NULL) {
        ret = ENOMEM;
        goto done;
    }
    *_claims = claims;
    claims = NULL;
    ret = EOK;

done:
    talloc_free(claims);
    talloc_free(ids);
    return ret;
}

/* Match IPA's bound on decoder allocations, including malformed NDR counts.
 * Samba does not yet provide a replacement for this deprecated talloc API. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
static TALLOC_CTX *claims_decode_context(void)
{
    TALLOC_CTX *ctx = talloc_new(NULL);

    if (ctx != NULL
            && talloc_set_memlimit(ctx, 8 * SSS_IPA_CLAIMS_MAX_SIZE) != 0) {
        talloc_free(ctx);
        return NULL;
    }
    return ctx;
}
#pragma GCC diagnostic pop
#endif /* HAVE_IPA_PAC_CLAIMS */

errno_t sss_ipa_claims_decode(TALLOC_CTX *mem_ctx,
                            const uint8_t *data, size_t len,
                            struct sss_ipa_claims **_claims)
{
#ifdef HAVE_IPA_PAC_CLAIMS
    struct CLAIMS_SET_METADATA_NDR decoded = {0};
    struct CLAIMS_SET_METADATA *metadata;
    TALLOC_CTX *tmp_ctx;
    DATA_BLOB blob;
    enum ndr_err_code err;
    errno_t ret = EINVAL;

    if (_claims == NULL) {
        return EINVAL;
    }
    *_claims = NULL;
    if (data == NULL || len == 0 || len > SSS_IPA_CLAIMS_MAX_SIZE) {
        return EINVAL;
    }
    tmp_ctx = claims_decode_context();
    if (tmp_ctx == NULL) {
        return ENOMEM;
    }
    blob = data_blob_const(data, len);
    err = ndr_pull_struct_blob_all(
        &blob, tmp_ctx, &decoded,
        (ndr_pull_flags_fn_t)ndr_pull_CLAIMS_SET_METADATA_NDR);
    if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
        ret = err == NDR_ERR_ALLOC ? ENOMEM : EINVAL;
        goto done;
    }
    metadata = decoded.claims.metadata;
    if (metadata == NULL || metadata->claims_set == NULL
            || metadata->compression_format != CLAIMS_COMPRESSION_FORMAT_NONE
            || metadata->uncompressed_claims_set_size > SSS_IPA_CLAIMS_MAX_SIZE
            || metadata->claims_set_size != metadata->uncompressed_claims_set_size
            || metadata->reserved_type != 0 || metadata->reserved_field_size != 0) {
        goto done;
    }
    /* Only copies the mandatory fields out of the bounded decoder context. */
    ret = claims_extract(mem_ctx, metadata->claims_set->claims.claims, _claims);

done:
    talloc_free(tmp_ctx);
    return ret;
#else
    if (_claims != NULL) {
        *_claims = NULL;
    }
    return ENOTSUP;
#endif
}
