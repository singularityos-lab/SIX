/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2019 The FreeBSD Foundation
 *
 * This software was developed by Konstantin Belousov <kib@FreeBSD.org>
 * under sponsorship from the FreeBSD Foundation.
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
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/pctrie.h>
#include <sys/rangeset.h>
#include <vm/uma.h>

#ifdef DIAGNOSTIC
static void rangeset_check(struct rangeset *rs);
#else
#define	rangeset_check(rs)
#endif

static uma_zone_t rs_node_zone;

static void
rs_rangeset_init(void *arg __unused)
{

	rs_node_zone = uma_zcreate("rangeset pctrie nodes",
	    pctrie_node_size(), NULL, NULL, pctrie_zone_init, NULL,
	    UMA_ALIGN_PTR, 0);
}
SYSINIT(rs, SI_SUB_LOCK, SI_ORDER_ANY, rs_rangeset_init, NULL);

static void *
rs_node_alloc(struct pctrie *ptree)
{
	struct rangeset *rs;

	rs = __containerof(ptree, struct rangeset, rs_trie);
	return (uma_zalloc(rs_node_zone, rs->rs_alloc_flags));
}

static void
rs_node_free(struct pctrie *ptree __unused, void *node)
{

	uma_zfree(rs_node_zone, node);
}

PCTRIE_DEFINE(RANGESET, rs_el, re_start, rs_node_alloc, rs_node_free);

void
rangeset_init(struct rangeset *rs, rs_dup_data_t dup_data,
    rs_free_data_t free_data, void *data_ctx, u_int alloc_flags)
{

	pctrie_init(&rs->rs_trie);
	rs->rs_dup_data = dup_data;
	rs->rs_free_data = free_data;
	rs->rs_data_ctx = data_ctx;
	rs->rs_alloc_flags = alloc_flags;
}

void
rangeset_fini(struct rangeset *rs)
{

	rangeset_check(rs);
	rangeset_remove_all(rs);
}

bool
rangeset_check_empty(struct rangeset *rs, uint64_t start, uint64_t end)
{
	struct rs_el *r;

	rangeset_check(rs);
	if (start >= end)
		return (true);
	r = RANGESET_PCTRIE_LOOKUP_LE(&rs->rs_trie, end - 1);
	return (r == NULL || r->re_end <= start);
}

int
rangeset_insert(struct rangeset *rs, uint64_t start, uint64_t end,
    void *data)
{
	struct rs_el *r;
	int error;

	rangeset_check(rs);
	error = rangeset_remove(rs, start, end);
	if (error != 0)
		return (error);
	r = data;
	r->re_start = start;
	r->re_end = end;
	error = RANGESET_PCTRIE_INSERT(&rs->rs_trie, r);
	rangeset_check(rs);
	return (error);
}

static void
rangeset_remove_release(struct rangeset *rs,
    struct rangeset_remove_reservation *reserve)
{

	if (reserve->data != NULL)
		rs->rs_free_data(rs->rs_data_ctx, reserve->data);
	if (reserve->node != NULL)
		uma_zfree(rs_node_zone, reserve->node);
	reserve->data = NULL;
	reserve->node = NULL;
}

static int
rangeset_remove_prepare1(struct rangeset *rs, uint64_t start, uint64_t end,
    rs_pred_t pred, int flags, struct rangeset_remove_reservation *reserve)
{
	struct rs_el *r;

	reserve->data = NULL;
	reserve->node = NULL;
	if (start >= end)
		return (0);
	r = RANGESET_PCTRIE_LOOKUP_LE(&rs->rs_trie, end - 1);
	if (r == NULL || r->re_end <= end ||
	    (pred != NULL && !pred(rs->rs_data_ctx, r)))
		return (0);
	/* Only the right boundary can require a new leaf or trie node. */
	if (r->re_start < start) {
		reserve->data = rs->rs_dup_data(rs->rs_data_ctx, r, flags);
		if (reserve->data == NULL)
			return (ENOMEM);
	}
	reserve->node = uma_zalloc(rs_node_zone, flags);
	if (reserve->node == NULL) {
		rangeset_remove_release(rs, reserve);
		return (ENOMEM);
	}
	return (0);
}

void
rangeset_remove_prepare(struct rangeset *rs, uint64_t start, uint64_t end,
    rs_pred_t pred, struct rangeset_remove_reservation *reserve)
{
	int error;

	error = rangeset_remove_prepare1(rs, start, end, pred, M_WAITOK,
	    reserve);
	MPASS(error == 0);
	(void)error;
}

static void
rangeset_insert_reserved(struct rangeset *rs, struct rs_el *r,
    struct rangeset_remove_reservation *reserve)
{
	struct pctrie_node *parent;
	void *parentp;

	parentp = pctrie_insert_lookup_strict(&rs->rs_trie, &r->re_start,
	    &parent);
	if (parentp != NULL) {
		MPASS(reserve->node != NULL);
		pctrie_insert_node(&r->re_start, parent, parentp, reserve->node);
		reserve->node = NULL;
	}
}

void
rangeset_remove_prepared(struct rangeset *rs, uint64_t start, uint64_t end,
    rs_pred_t pred, struct rangeset_remove_reservation *reserve)
{
	struct rs_el *r, *rn;

	rangeset_check(rs);
	for (; end > 0 && start < end;) {
		r = RANGESET_PCTRIE_LOOKUP_LE(&rs->rs_trie, end - 1);
		if (r == NULL)
			break;

		/*
		 * ------============================--|-------|----
		 *	 rs    	       	       	   re  s       e
		 */
		if (r->re_end <= start)
			break;

		if (r->re_end <= end) {
			if (r->re_start < start) {
				/*
				 * ------========|==============-------|----
				 *	 rs    	 s     	      re       e
				 */
				if (pred == NULL || pred(rs->rs_data_ctx, r))
					r->re_end = start;
				break;
			}

			/*
			 * ------|--------===================----------|----
			 *	 s    	  rs   	       	   re          e
			 */
			end = r->re_start;
			if (pred == NULL || pred(rs->rs_data_ctx, r)) {
				RANGESET_PCTRIE_REMOVE(&rs->rs_trie,
				    r->re_start);
				rs->rs_free_data(rs->rs_data_ctx, r);
			}
			continue;
		}

		/*
		 * ------|--------====================|==========----
		 *	 s    	  rs   	       	      e         re
		 */
		if (r->re_start >= start) {
			if (pred == NULL || pred(rs->rs_data_ctx, r)) {
				RANGESET_PCTRIE_REMOVE(&rs->rs_trie,
				    r->re_start);
				r->re_start = end;
				rangeset_insert_reserved(rs, r, reserve);
			} else {
				end = r->re_start;
			}
			continue;
		}

		/*
		 * ------=========|===================|==========----
		 *	 rs   	  s    	       	      e         re
		 */
		if (pred == NULL || pred(rs->rs_data_ctx, r)) {
			rn = reserve->data;
			MPASS(rn != NULL);
			reserve->data = NULL;
			rn->re_start = end;
			rn->re_end = r->re_end;
			rangeset_insert_reserved(rs, rn, reserve);
			r->re_end = start;
		}
		break;
	}
	rangeset_remove_release(rs, reserve);
	rangeset_check(rs);
}

int
rangeset_remove_pred(struct rangeset *rs, uint64_t start, uint64_t end,
    rs_pred_t pred)
{
	struct rangeset_remove_reservation reserve;
	int error;

	error = rangeset_remove_prepare1(rs, start, end, pred,
	    rs->rs_alloc_flags, &reserve);
	if (error != 0)
		return (error);
	rangeset_remove_prepared(rs, start, end, pred, &reserve);
	return (0);
}

int
rangeset_remove(struct rangeset *rs, uint64_t start, uint64_t end)
{

	return (rangeset_remove_pred(rs, start, end, NULL));
}

static void
rangeset_remove_leaf(struct rs_el *r, void *rsv)
{
	struct rangeset *rs = rsv;

	rs->rs_free_data(rs->rs_data_ctx, r);
}

void
rangeset_remove_all(struct rangeset *rs)
{
	RANGESET_PCTRIE_RECLAIM_CALLBACK(&rs->rs_trie,
	    rangeset_remove_leaf, rs);
}

void *
rangeset_containing(struct rangeset *rs, uint64_t place)
{
	struct rs_el *r;

	rangeset_check(rs);
	r = RANGESET_PCTRIE_LOOKUP_LE(&rs->rs_trie, place);
	if (r != NULL && place < r->re_end)
		return (r);
	return (NULL);
}

bool
rangeset_empty(struct rangeset *rs, uint64_t start, uint64_t end)
{
	struct rs_el *r;

	r = RANGESET_PCTRIE_LOOKUP_GE(&rs->rs_trie, start + 1);
	return (r == NULL || r->re_start >= end);
}

void *
rangeset_beginning(struct rangeset *rs, uint64_t place)
{

	rangeset_check(rs);
	return (RANGESET_PCTRIE_LOOKUP(&rs->rs_trie, place));
}

void *
rangeset_next(struct rangeset *rs, uint64_t place)
{

	rangeset_check(rs);
	return (RANGESET_PCTRIE_LOOKUP_GE(&rs->rs_trie, place));
}

int
rangeset_copy(struct rangeset *dst_rs, struct rangeset *src_rs)
{
	struct rs_el *src_r, *dst_r;
	uint64_t cursor;
	int error;

	MPASS(pctrie_is_empty(&dst_rs->rs_trie));
	rangeset_check(src_rs);
	MPASS(dst_rs->rs_dup_data == src_rs->rs_dup_data);

	error = 0;
	for (cursor = 0;; cursor = src_r->re_start + 1) {
		src_r = RANGESET_PCTRIE_LOOKUP_GE(&src_rs->rs_trie, cursor);
		if (src_r == NULL)
			break;
		dst_r = dst_rs->rs_dup_data(dst_rs->rs_data_ctx, src_r,
		    dst_rs->rs_alloc_flags);
		if (dst_r == NULL) {
			error = ENOMEM;
			break;
		}
		error = RANGESET_PCTRIE_INSERT(&dst_rs->rs_trie, dst_r);
		if (error != 0) {
			dst_rs->rs_free_data(dst_rs->rs_data_ctx, dst_r);
			break;
		}
	}
	if (error != 0)
		rangeset_remove_all(dst_rs);
	return (error);
}

static int
rangeset_remap_insert(struct rangeset *rs, uint64_t start, uint64_t end,
    struct rs_el *source, rs_match_t match)
{
	struct rs_el *r, *next, *new;
	uint64_t limit;
	int error;

	for (; start < end; start = limit) {
		r = rangeset_containing(rs, start);
		if (r != NULL) {
			if (match == NULL || !match(rs->rs_data_ctx, r, source))
				return (EACCES);
			limit = MIN(end, r->re_end);
			continue;
		}
		next = rangeset_next(rs, start);
		limit = next == NULL ? end : MIN(end, next->re_start);
		if (source == NULL)
			continue;
		new = rs->rs_dup_data(rs->rs_data_ctx, source, rs->rs_alloc_flags);
		if (new == NULL)
			return (ENOMEM);
		error = rangeset_insert(rs, start, limit, new);
		if (error != 0) {
			rs->rs_free_data(rs->rs_data_ctx, new);
			return (error);
		}
	}
	return (0);
}

int
rangeset_remap(struct rangeset *dst_rs, struct rangeset *src_rs,
    uint64_t start, uint64_t size, uint64_t destination, uint64_t new_size,
    bool copy, rs_pred_t remove_pred, rs_match_t match)
{
	struct rs_el *r, *next;
	uint64_t cursor, end, limit, copy_size;
	int error;

	MPASS(pctrie_is_empty(&dst_rs->rs_trie));
	if (size == 0 || new_size == 0 || size > UINT64_MAX - start ||
	    new_size > UINT64_MAX - destination)
		return (EINVAL);
	error = rangeset_copy(dst_rs, src_rs);
	if (error != 0)
		return (error);
	if (!copy && start != destination) {
		error = rangeset_remove_pred(dst_rs, start, start + size,
		    remove_pred);
		if (error != 0)
			goto fail;
	}
	error = rangeset_remove_pred(dst_rs, destination,
	    destination + new_size, remove_pred);
	if (error != 0)
		goto fail;
	copy_size = MIN(size, new_size);
	end = start + copy_size;
	for (cursor = start; cursor < end; cursor = limit) {
		r = rangeset_containing(src_rs, cursor);
		if (r != NULL)
			limit = MIN(end, r->re_end);
		else {
			next = rangeset_next(src_rs, cursor);
			limit = next == NULL ? end : MIN(end, next->re_start);
		}
		error = rangeset_remap_insert(dst_rs, destination + cursor - start,
		    destination + limit - start, r, match);
		if (error != 0)
			goto fail;
	}
	if (new_size > copy_size) {
		r = rangeset_containing(src_rs, end - 1);
		error = rangeset_remap_insert(dst_rs, destination + copy_size,
		    destination + new_size, r, match);
		if (error != 0)
			goto fail;
	}
	return (0);
fail:
	rangeset_remove_all(dst_rs);
	return (error);
}

#ifdef DIAGNOSTIC
static void
rangeset_check(struct rangeset *rs)
{
	struct rs_el *r, *rp;
	uint64_t cursor;

	for (cursor = 0, rp = NULL;; cursor = r->re_start + 1, rp = r) {
		r = RANGESET_PCTRIE_LOOKUP_GE(&rs->rs_trie, cursor);
		if (r == NULL)
			break;
		KASSERT(r->re_start < r->re_end,
		    ("invalid interval rs %p elem %p (%#jx, %#jx)",
		    rs, r, (uintmax_t)r->re_start,  (uintmax_t)r->re_end));
		if (rp != NULL) {
			KASSERT(rp->re_end <= r->re_start,
			    ("non-ascending neighbors rs %p "
			    "prev elem %p (%#jx, %#jx) elem %p (%#jx, %#jx)",
			    rs, rp,  (uintmax_t)rp->re_start,
			    (uintmax_t)rp->re_end, r,  (uintmax_t)r->re_start,
			    (uintmax_t)r->re_end));
		}
	}
}
#endif

#include "opt_ddb.h"
#ifdef DDB
#include <sys/kernel.h>
#include <ddb/ddb.h>

DB_SHOW_COMMAND(rangeset, rangeset_show_fn)
{
	struct rangeset *rs;
	struct rs_el *r;
	uint64_t cursor;

	if (!have_addr) {
		db_printf("show rangeset addr\n");
		return;
	}

	rs = (struct rangeset *)addr;
	db_printf("rangeset %p\n", rs);
	for (cursor = 0;; cursor = r->re_start + 1) {
		r = RANGESET_PCTRIE_LOOKUP_GE(&rs->rs_trie, cursor);
		if (r == NULL)
			break;
		db_printf("  el %p start %#jx end %#jx\n",
		    r, r->re_start, r->re_end);
	}
}
#endif
