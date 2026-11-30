/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Mirko Brombin
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef _LINUX_COMPUTE_H_
#define	_LINUX_COMPUTE_H_

struct sbuf;

enum linux_compute_counter {
	SC_COUNTER_HITS,
	SC_COUNTER_MISSES,
	SC_COUNTER_VERIFIED,
	SC_COUNTER_MISMATCHES,
	SC_COUNTER_SAVED_NS,
	SC_COUNTER_SPENT_NS,
	SC_COUNTER_INVALIDATIONS,
	SC_COUNTER_MAX
};

enum linux_compute_attr {
	SC_ATTR_ENABLED,
	SC_ATTR_MODE,
	SC_ATTR_RESET,
	SC_ATTR_CONTEXTS,
	SC_ATTR_RANGES
};

void	linux_compute_show(struct sbuf *, enum linux_compute_attr);
int	linux_compute_store(enum linux_compute_attr, const char *);
uint64_t linux_compute_counter(enum linux_compute_counter);

int	linux_cgroup_class_store(char *);

#endif /* !_LINUX_COMPUTE_H_ */
