/*
 * Copyright (c) 2026 JCL Aragon.  All rights reserved.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "checked-size.h"

struct arithmetic_test {
	bool multiply;
	size_t a;
	size_t b;
	bool fits;
	size_t expected;
};

/* Expected results are mathematical boundary values, without allocating. */
static const struct arithmetic_test tests[] = {
	{ false, 0, 0, true, 0 },
	{ false, 1, 2, true, 3 },
	{ false, SIZE_MAX, 0, true, SIZE_MAX },
	{ false, SIZE_MAX - 1, 1, true, SIZE_MAX },
	{ false, SIZE_MAX / 2, SIZE_MAX / 2, true, SIZE_MAX - 1 },
	{ false, SIZE_MAX / 2 + 1, SIZE_MAX / 2, true, SIZE_MAX },
	{ false, SIZE_MAX, 1, false, 0 },
	{ false, SIZE_MAX / 2 + 1, SIZE_MAX / 2 + 1, false, 0 },
	{ false, SIZE_MAX, SIZE_MAX, false, 0 },
	{ true, 0, 0, true, 0 },
	{ true, 0, SIZE_MAX, true, 0 },
	{ true, 1, SIZE_MAX, true, SIZE_MAX },
	{ true, 2, 3, true, 6 },
	{ true, SIZE_MAX / 2, 2, true, SIZE_MAX - 1 },
	{ true, SIZE_MAX / 2 + 1, 2, false, 0 },
	{ true, SIZE_MAX / 3, 3, true, SIZE_MAX - SIZE_MAX % 3 },
	{ true, SIZE_MAX / 3 + 1, 3, false, 0 },
	{ true, SIZE_MAX, 2, false, 0 },
	{ true, SIZE_MAX, SIZE_MAX, false, 0 }
};

static bool
check_result(size_t test_number, bool fits, size_t result,
    const struct arithmetic_test *test, size_t unchanged)
{
	size_t expected = test->fits ? test->expected : unchanged;

	if (fits == test->fits && result == expected)
		return true;
	fprintf(stderr, "test %zu: fits=%d, result=%zu; expected %d, %zu\n",
	    test_number, fits, result, test->fits, expected);
	return false;
}

int
main(int argc, char **argv)
{
	size_t i;
	bool passed = true;

	if (argc == 2 && strcmp(argv[1], "-h") == 0) {
		puts("Usage: checkedsize [-h]\nTest checked size arithmetic.");
		return EXIT_SUCCESS;
	}
	if (argc != 1) {
		fputs("Usage: checkedsize [-h]\n", stderr);
		return EXIT_FAILURE;
	}

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		const struct arithmetic_test *test = &tests[i];
		bool (*operation)(size_t, size_t, size_t *) = test->multiply ?
		    pcapint_size_mul_ok : pcapint_size_add_ok;
		size_t result = 17;
		bool fits = operation(test->a, test->b, &result);

		passed &= check_result(i, fits, result, test, 17);
		result = 17;
		fits = operation(test->b, test->a, &result);
		passed &= check_result(i, fits, result, test, 17);

		/* The optimizer uses an in-place statement-count accumulator. */
		result = test->a;
		fits = operation(result, test->b, &result);
		passed &= check_result(i, fits, result, test, test->a);
		result = test->b;
		fits = operation(test->a, result, &result);
		passed &= check_result(i, fits, result, test, test->b);
	}
	return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
