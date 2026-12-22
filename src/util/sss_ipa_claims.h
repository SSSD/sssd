/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef SSS_IPA_CLAIMS_H_
#define SSS_IPA_CLAIMS_H_

#include <stddef.h>
#include <stdint.h>
#include <talloc.h>
#include "sss_client/sss_bot_protocol.h"
#include "util/util_errors.h"

#define SSS_IPA_CLAIM_VERSION "ipa://claim_version"
#define SSS_IPA_CLAIM_OBO_PRINCIPAL "ipa://obo_principal"
#define SSS_IPA_CLAIM_OBO_USERNAME "ipa://obo_username"
#define SSS_IPA_CLAIM_SERVICE_PRINCIPAL "ipa://service_principal"
#define SSS_IPA_CLAIM_SERVICE_REQUEST_ID "ipa://service_request_id"
#define SSS_IPA_CLAIM_SERVICE_DATA "ipa://service_data/"
#define SSS_IPA_CLAIMS_VERSION UINT64_C(1)
#define SSS_IPA_CLAIMS_MAX_SIZE SSS_BOT_CLAIMS_MAX_SIZE
#define SSS_IPA_CLAIMS_MAX_COUNT 4096

struct sss_ipa_claims {
    uint64_t version;
    char *obo_principal;
    char *obo_username;
    char *service_principal;
    char *service_request_id;
};

/*
 * Decode PAC_CLIENT_CLAIMS_INFO, not an entire PAC. The caller must verify
 * the PAC before trusting these claims. Optional service data is validated
 * but is not retained or exported.
 *
 * Returns ENOTSUP when built without Samba's client-claims decoder.
 */
errno_t sss_ipa_claims_decode(TALLOC_CTX *mem_ctx,
                            const uint8_t *data, size_t len,
                            struct sss_ipa_claims **_claims);

#endif /* SSS_IPA_CLAIMS_H_ */
