/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <string.h>
#include <popt.h>

#include "tests/cmocka/common_mock.h"
#include "util/sss_bot.h"
#include "tests/cmocka/sss_bot_test_data.h"

static void test_parse_valid(void **state)
{
    struct sss_bot *bot = NULL;
    struct sss_bot *copy;
    TALLOC_CTX *ctx = talloc_new(NULL);

    assert_non_null(ctx);
    for (size_t i = 0; i < sizeof(bot_valid) / sizeof(bot_valid[0]); i++) {
        assert_int_equal(sss_bot_parse(ctx, bot_valid[i].input, &bot), EOK);
        assert_string_equal(bot->input, bot_valid[i].input);
        assert_string_equal(bot->name, bot_valid[i].name);
        assert_string_equal(bot->random, "aB0123456789xyZ9");
        assert_int_equal(bot->uid, bot_valid[i].uid);

        copy = sss_bot_copy(ctx, bot);
        assert_non_null(copy);
        assert_ptr_not_equal(copy->input, bot->input);
        assert_ptr_not_equal(copy->name, bot->name);
        assert_ptr_not_equal(copy->random, bot->random);
        talloc_free(bot);
        assert_string_equal(copy->input, bot_valid[i].input);
        assert_string_equal(copy->name, bot_valid[i].name);
        assert_string_equal(copy->random, "aB0123456789xyZ9");
        assert_int_equal(copy->uid, bot_valid[i].uid);
        talloc_free(copy);
        bot = NULL;
    }
    assert_null(sss_bot_copy(ctx, NULL));
    assert_int_equal(talloc_total_blocks(ctx), 1);
    talloc_free(ctx);
}

static void test_parse_invalid(void **state)
{
    struct sss_bot *bot = NULL;
    TALLOC_CTX *ctx = talloc_new(NULL);

    assert_non_null(ctx);
    for (size_t i = 0; i < sizeof(bot_invalid) / sizeof(bot_invalid[0]); i++) {
        assert_int_equal(sss_bot_parse(ctx, bot_invalid[i], &bot), EINVAL);
        assert_null(bot);
    }
    assert_int_equal(talloc_total_blocks(ctx), 1);
    talloc_free(ctx);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_parse_valid),
        cmocka_unit_test(test_parse_invalid),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
