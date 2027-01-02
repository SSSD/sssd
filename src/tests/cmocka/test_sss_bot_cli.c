/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "util/sss_bot.h"
#include "tests/cmocka/sss_bot_test_data.h"

static void test_parse_valid(void **state)
{
    struct sss_bot *bot = NULL;

    for (size_t i = 0; i < sizeof(bot_valid) / sizeof(bot_valid[0]); i++) {
        assert_int_equal(sss_bot_cli_parse(bot_valid[i].input, &bot), 0);
        assert_string_equal(bot->input, bot_valid[i].input);
        assert_string_equal(bot->name, bot_valid[i].name);
        assert_string_equal(bot->random, "aB0123456789xyZ9");
        assert_int_equal(bot->uid, bot_valid[i].uid);
        sss_bot_cli_free(bot);
        bot = NULL;
    }
}

static void test_parse_invalid(void **state)
{
    struct sss_bot *bot = NULL;

    for (size_t i = 0; i < sizeof(bot_invalid) / sizeof(bot_invalid[0]); i++) {
        assert_int_equal(sss_bot_cli_parse(bot_invalid[i], &bot), EINVAL);
        assert_null(bot);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_parse_valid),
        cmocka_unit_test(test_parse_invalid),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
