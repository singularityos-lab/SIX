/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Mirko Brombin
 */
#pragma once

/* <bits/struct_mutex.h> contains a member called __unused. */
#include "__unused_workaround_start.h"
#include_next <pthread.h>
#include "__unused_workaround_end.h"
