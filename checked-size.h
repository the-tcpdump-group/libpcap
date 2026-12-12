/*
 * Copyright (c) 2026 JCL Aragon.  All rights reserved.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef checked_size_h
#define checked_size_h

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* Leave the result unchanged if the operation cannot be represented. */
static inline bool
pcapint_size_add_ok(size_t a, size_t b, size_t *result)
{

	if (a > SIZE_MAX - b)
		return false;
	*result = a + b;
	return true;
}

static inline bool
pcapint_size_mul_ok(size_t a, size_t b, size_t *result)
{

	if (b != 0 && a > SIZE_MAX / b)
		return false;
	*result = a * b;
	return true;
}

#endif /* checked_size_h */
