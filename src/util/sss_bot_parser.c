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

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include "util/sss_bot_parser.h"

int
sss_bot_parse_const(const char *input, struct sss_bot_parser_data *_data)
{
    const char *at_pos;
    const char *random;
    uint64_t uid = 0;
    size_t uid_len;
    size_t len;

    if (input == NULL || _data == NULL) {
        return EINVAL;
    }

    at_pos = strchr(input, '@');
    len = at_pos != NULL ? (size_t)(at_pos - input) : strlen(input);
    if (at_pos != NULL
            && (at_pos[1] == '\0' || strchr(at_pos + 1, '@') != NULL)) {
        return EINVAL;
    }

    if (len < SSS_BOT_PREFIX_LEN + 2 + SSS_BOT_RANDOM_LEN
            || len > SSS_BOT_PREFIX_LEN + 11 + SSS_BOT_RANDOM_LEN
            || memcmp(input, SSS_BOT_PREFIX, SSS_BOT_PREFIX_LEN) != 0) {
        return EINVAL;
    }

    uid_len = len - SSS_BOT_PREFIX_LEN - 1 - SSS_BOT_RANDOM_LEN;
    if (input[SSS_BOT_PREFIX_LEN] == '0'
            || input[SSS_BOT_PREFIX_LEN + uid_len] != '-') {
        return EINVAL;
    }

    for (size_t i = 0; i < uid_len; i++) {
        char c = input[SSS_BOT_PREFIX_LEN + i];
        if (c < '0' || c > '9') {
            return EINVAL;
        }
        uid = uid * 10 + (c - '0');
    }

    /* Match IPA: UID zero and UINT32_MAX are not valid POSIX users. */
    if (uid == 0 || uid >= UINT32_MAX) {
        return EINVAL;
    }

    random = input + len - SSS_BOT_RANDOM_LEN;
    for (size_t i = 0; i < SSS_BOT_RANDOM_LEN; i++) {
        char c = random[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z'))) {
            return EINVAL;
        }
    }

    _data->input = input;
    _data->input_len = strlen(input);
    _data->name = input;
    _data->name_len = len;
    _data->random = random;
    _data->random_len = SSS_BOT_RANDOM_LEN;
    _data->uid = (uint32_t)uid;

    return 0;
}
