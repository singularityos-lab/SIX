/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/six_abi.h>
#include <sys/sx.h>
#include <sys/sysent.h>
#include <sys/systm.h>

#include <six/six_handle.h>
#include <six/six_sysproto.h>

#define	SIX_HANDLE_SLOT_COUNT	256
#define	SIX_GRANT_MAX_DEPTH	64

struct six_object {
	u_int		so_refs;
	uint64_t	so_id;
	uint32_t	so_type;
	struct mtx	so_lock;
	uint64_t	so_event_value;
};

struct six_authority {
	u_int		sa_refs;
	struct sx	sa_lock;
	struct six_object *sa_object;
};

struct six_grant {
	u_int		sg_refs;
	struct six_authority *sg_authority;
	struct six_grant *sg_parent;
	uint64_t	sg_id;
	uint64_t	sg_rights;
	uint64_t	sg_generation;
	uint32_t	sg_depth;
	bool		sg_revoked;
};

struct six_handle_entry {
	struct six_grant *she_grant;
	uint64_t	she_rights;
	uint32_t	she_generation;
};

struct six_handle_table {
	struct mtx	sht_lock;
	uint64_t	sht_id;
	struct six_handle_entry sht_entries[SIX_HANDLE_SLOT_COUNT];
};

struct six_consumed_handle {
	struct six_grant *sch_grant;
	struct six_authority *sch_authority;
	struct six_object *sch_object;
	uint64_t	sch_rights;
};

static MALLOC_DEFINE(M_SIX_HANDLE, "six_handle", "SIX native handles");

_Static_assert(sizeof(struct six_handle) == SIX_HANDLE_SIZE,
    "SIX handle size changed");
_Static_assert(offsetof(struct six_handle, sh_table) ==
    SIX_HANDLE_TABLE_OFFSET, "SIX handle table offset changed");
_Static_assert(offsetof(struct six_handle, sh_slot) ==
    SIX_HANDLE_SLOT_OFFSET, "SIX handle slot offset changed");
_Static_assert(offsetof(struct six_handle, sh_generation) ==
    SIX_HANDLE_GENERATION_OFFSET, "SIX handle generation offset changed");
_Static_assert(sizeof(struct six_handle_info) == SIX_HANDLE_INFO_SIZE,
    "SIX handle info size changed");
_Static_assert(offsetof(struct six_handle_info, shi_size) ==
    SIX_HANDLE_INFO_SIZE_OFFSET, "SIX handle info size offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_type) ==
    SIX_HANDLE_INFO_TYPE_OFFSET, "SIX handle info type offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_object_id) ==
    SIX_HANDLE_INFO_OBJECT_ID_OFFSET,
    "SIX handle info object offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_grant_id) ==
    SIX_HANDLE_INFO_GRANT_ID_OFFSET,
    "SIX handle info grant offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_rights) ==
    SIX_HANDLE_INFO_RIGHTS_OFFSET,
    "SIX handle info rights offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_grant_generation) ==
    SIX_HANDLE_INFO_GRANT_GEN_OFFSET,
    "SIX handle info grant generation offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_reserved) ==
    SIX_HANDLE_INFO_RESERVED_OFFSET,
    "SIX handle info reserved offset changed");

static uint64_t
six_random_id(void)
{
	uint64_t id;

	do {
		arc4random_buf(&id, sizeof(id));
	} while (id == 0);
	return (id);
}

static struct six_object *
six_event_alloc(uint64_t initial)
{
	struct six_object *object;

	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_EVENT;
	object->so_event_value = initial;
	mtx_init(&object->so_lock, "six event", NULL, MTX_DEF);
	return (object);
}

static void
six_object_drop(struct six_object *object)
{

	if (!refcount_release(&object->so_refs))
		return;
	mtx_destroy(&object->so_lock);
	free(object, M_SIX_HANDLE);
}

static struct six_authority *
six_authority_alloc(struct six_object *object)
{
	struct six_authority *authority;

	authority = malloc(sizeof(*authority), M_SIX_HANDLE,
	    M_WAITOK | M_ZERO);
	refcount_init(&authority->sa_refs, 1);
	authority->sa_object = object;
	sx_init(&authority->sa_lock, "six authority");
	return (authority);
}

static void
six_authority_hold(struct six_authority *authority)
{

	refcount_acquire(&authority->sa_refs);
}

static void
six_authority_drop(struct six_authority *authority)
{

	if (!refcount_release(&authority->sa_refs))
		return;
	sx_destroy(&authority->sa_lock);
	six_object_drop(authority->sa_object);
	free(authority, M_SIX_HANDLE);
}

static struct six_grant *
six_grant_alloc_root(struct six_object *object, uint64_t rights)
{
	struct six_authority *authority;
	struct six_grant *grant;

	authority = six_authority_alloc(object);
	grant = malloc(sizeof(*grant), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&grant->sg_refs, 1);
	grant->sg_authority = authority;
	grant->sg_id = six_random_id();
	grant->sg_rights = rights;
	grant->sg_generation = 1;
	return (grant);
}

static void
six_grant_hold(struct six_grant *grant)
{

	refcount_acquire(&grant->sg_refs);
}

static void
six_grant_drop(struct six_grant *grant)
{
	struct six_authority *authority;
	struct six_grant *parent;

	if (!refcount_release(&grant->sg_refs))
		return;
	authority = grant->sg_authority;
	parent = grant->sg_parent;
	free(grant, M_SIX_HANDLE);
	if (parent != NULL)
		six_grant_drop(parent);
	six_authority_drop(authority);
}

static struct six_grant *
six_grant_alloc_child(struct six_grant *parent, uint64_t rights)
{
	struct six_grant *grant;

	grant = malloc(sizeof(*grant), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&grant->sg_refs, 1);
	grant->sg_authority = parent->sg_authority;
	six_authority_hold(grant->sg_authority);
	grant->sg_parent = parent;
	six_grant_hold(parent);
	grant->sg_id = six_random_id();
	grant->sg_rights = rights;
	grant->sg_generation = 1;
	grant->sg_depth = parent->sg_depth + 1;
	return (grant);
}

static bool
six_grant_lineage_live(struct six_grant *grant)
{

	for (; grant != NULL; grant = grant->sg_parent) {
		if (grant->sg_revoked)
			return (false);
	}
	return (true);
}

static uint64_t
six_object_rights(const struct six_object *object)
{

	switch (object->so_type) {
	case SIX_OBJECT_EVENT:
		return (SIX_RIGHTS_EVENT_ALL);
	default:
		return (0);
	}
}

static bool
six_rights_subset(uint64_t requested, uint64_t current)
{

	return ((requested & ~current) == 0);
}

static int
six_handle_table_get(struct proc *p, struct six_handle_table **tablep)
{

	if (SV_PROC_ABI(p) != SV_ABI_SIX)
		return (EPROTONOSUPPORT);
	if (p->p_six_handles == NULL)
		return (ENXIO);
	*tablep = p->p_six_handles;
	return (0);
}

static int
six_handle_copyin(const struct six_handle *user_handle,
    struct six_handle *handle)
{
	int error;

	error = copyin(user_handle, handle, sizeof(*handle));
	if (error != 0)
		return (error);
	if (handle->sh_table == 0 || handle->sh_generation == 0)
		return (EBADF);
	return (0);
}

static int
six_handle_validate_locked(struct six_handle_table *table,
    const struct six_handle *handle, struct six_handle_entry **entryp)
{
	struct six_handle_entry *entry;

	mtx_assert(&table->sht_lock, MA_OWNED);
	if (handle->sh_table != table->sht_id ||
	    handle->sh_slot >= SIX_HANDLE_SLOT_COUNT)
		return (EBADF);
	entry = &table->sht_entries[handle->sh_slot];
	if (handle->sh_generation != entry->she_generation)
		return (ESTALE);
	if (entry->she_grant == NULL)
		return (EBADF);
	*entryp = entry;
	return (0);
}

static int
six_handle_install_locked(struct six_handle_table *table,
    struct six_grant *grant, uint64_t rights, struct six_handle *handle)
{
	struct six_handle_entry *entry;
	uint32_t slot;

	mtx_assert(&table->sht_lock, MA_OWNED);
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++) {
		entry = &table->sht_entries[slot];
		if (entry->she_grant == NULL && entry->she_generation != 0)
			break;
	}
	if (slot == SIX_HANDLE_SLOT_COUNT)
		return (EMFILE);
	entry->she_grant = grant;
	entry->she_rights = rights;
	handle->sh_table = table->sht_id;
	handle->sh_slot = slot;
	handle->sh_generation = entry->she_generation;
	return (0);
}

static int
six_handle_close_value(struct proc *p, const struct six_handle *handle)
{
	struct six_handle_entry *entry;
	struct six_handle_table *table;
	struct six_grant *grant;
	int error;

	error = six_handle_table_get(p, &table);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0) {
		grant = entry->she_grant;
		entry->she_grant = NULL;
		entry->she_rights = 0;
		entry->she_generation++;
	} else {
		grant = NULL;
	}
	mtx_unlock(&table->sht_lock);
	if (grant != NULL)
		six_grant_drop(grant);
	return (error);
}

static int
six_handle_pin(struct proc *p, const struct six_handle *handle,
    struct six_handle_table **tablep, struct six_grant **grantp)
{
	struct six_handle_entry *entry;
	struct six_handle_table *table;
	int error;

	error = six_handle_table_get(p, &table);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0) {
		six_grant_hold(entry->she_grant);
		*grantp = entry->she_grant;
		*tablep = table;
	}
	mtx_unlock(&table->sht_lock);
	return (error);
}

static int
six_handle_consume(struct proc *p, const struct six_handle *handle,
    uint64_t required, uint32_t type, struct six_consumed_handle *consumed)
{
	struct six_handle_entry *entry;
	struct six_handle_table *table;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_object *object;
	uint64_t rights;
	int error;

	error = six_handle_pin(p, handle, &table, &grant);
	if (error != 0)
		return (error);
	authority = grant->sg_authority;
	sx_slock(&authority->sa_lock);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0 && entry->she_grant != grant)
		error = ESTALE;
	object = authority->sa_object;
	if (error == 0) {
		rights = entry->she_rights & grant->sg_rights &
		    six_object_rights(object);
		if (!six_rights_subset(required, rights))
			error = ENOTCAPABLE;
		else if (type != 0 && object->so_type != type)
			error = ENOTTY;
		else if (!six_grant_lineage_live(grant))
			error = ECANCELED;
	}
	mtx_unlock(&table->sht_lock);
	if (error != 0) {
		sx_sunlock(&authority->sa_lock);
		six_grant_drop(grant);
		return (error);
	}
	consumed->sch_grant = grant;
	consumed->sch_authority = authority;
	consumed->sch_object = object;
	consumed->sch_rights = rights;
	return (0);
}

static void
six_handle_release(struct six_consumed_handle *consumed)
{

	sx_sunlock(&consumed->sch_authority->sa_lock);
	six_grant_drop(consumed->sch_grant);
}

static void
six_handle_table_destroy(struct proc *p)
{
	struct six_handle_table *table;
	struct six_grant *grant;
	uint32_t slot;

	table = p->p_six_handles;
	if (table == NULL)
		return;
	p->p_six_handles = NULL;
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++) {
		grant = table->sht_entries[slot].she_grant;
		if (grant != NULL)
			six_grant_drop(grant);
	}
	mtx_destroy(&table->sht_lock);
	free(table, M_SIX_HANDLE);
}

int
six_handle_onexec(struct proc *p, struct image_params *imgp __unused)
{
	struct six_handle_table *table;
	uint32_t slot;

	six_handle_table_destroy(p);
	table = malloc(sizeof(*table), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	mtx_init(&table->sht_lock, "six handles", NULL, MTX_DEF);
	table->sht_id = six_random_id();
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++)
		table->sht_entries[slot].she_generation = 1;
	p->p_six_handles = table;
	return (0);
}

void
six_handle_onexec_old(struct thread *td)
{

	six_handle_table_destroy(td->td_proc);
	exec_onexec_old(td);
}

void
six_handle_onexit(struct proc *p)
{

	six_handle_table_destroy(p);
	exit_onexit(p);
}

int
sys_six_event_create(struct thread *td, struct six_event_create_args *uap)
{
	struct six_handle_table *table;
	struct six_object *object;
	struct six_grant *grant;
	struct six_handle handle;
	int error;

	if (uap->size != sizeof(handle) || uap->rights == 0 ||
	    !six_rights_subset(uap->rights, SIX_RIGHTS_EVENT_ALL))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	object = six_event_alloc(uap->initial);
	grant = six_grant_alloc_root(object, uap->rights);
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant, uap->rights, &handle);
	mtx_unlock(&table->sht_lock);
	if (error != 0) {
		six_grant_drop(grant);
		return (error);
	}
	error = copyout(&handle, uap->handle, sizeof(handle));
	if (error != 0)
		(void)six_handle_close_value(td->td_proc, &handle);
	return (error);
}

int
sys_six_handle_query(struct thread *td, struct six_handle_query_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_handle_info info;
	struct six_handle handle;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_consume(td->td_proc, &handle, SIX_RIGHT_QUERY, 0,
	    &consumed);
	if (error != 0)
		return (error);
	memset(&info, 0, sizeof(info));
	info.shi_size = sizeof(info);
	info.shi_type = consumed.sch_object->so_type;
	info.shi_object_id = consumed.sch_object->so_id;
	info.shi_grant_id = consumed.sch_grant->sg_id;
	info.shi_rights = consumed.sch_rights;
	info.shi_grant_generation =
	    consumed.sch_grant->sg_generation;
	six_handle_release(&consumed);
	return (copyout(&info, uap->info, sizeof(info)));
}

int
sys_six_handle_derive(struct thread *td, struct six_handle_derive_args *uap)
{
	struct six_handle_entry *entry;
	struct six_handle_table *table;
	struct six_authority *authority;
	struct six_grant *child, *parent;
	struct six_handle handle, new_handle;
	uint64_t rights;
	int error;

	if (uap->size != sizeof(new_handle) || uap->rights == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_pin(td->td_proc, &handle, &table, &parent);
	if (error != 0)
		return (error);
	if (parent->sg_depth >= SIX_GRANT_MAX_DEPTH) {
		six_grant_drop(parent);
		return (ELOOP);
	}
	child = six_grant_alloc_child(parent, uap->rights);
	authority = parent->sg_authority;
	sx_xlock(&authority->sa_lock);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, &handle, &entry);
	if (error == 0 && entry->she_grant != parent)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & parent->sg_rights &
		    six_object_rights(authority->sa_object);
		if (!six_rights_subset(SIX_RIGHT_DERIVE, rights) ||
		    !six_rights_subset(uap->rights, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(parent))
			error = ECANCELED;
		else
			error = six_handle_install_locked(table, child,
			    uap->rights, &new_handle);
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	six_grant_drop(parent);
	if (error != 0) {
		six_grant_drop(child);
		return (error);
	}
	error = copyout(&new_handle, uap->derived, sizeof(new_handle));
	if (error != 0)
		(void)six_handle_close_value(td->td_proc, &new_handle);
	return (error);
}

int
sys_six_handle_restrict(struct thread *td,
    struct six_handle_restrict_args *uap)
{
	struct six_handle_entry *entry;
	struct six_handle_table *table;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_handle handle;
	uint64_t rights;
	int error;

	if (!six_rights_subset(uap->rights, SIX_RIGHTS_EVENT_ALL))
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_pin(td->td_proc, &handle, &table, &grant);
	if (error != 0)
		return (error);
	authority = grant->sg_authority;
	sx_xlock(&authority->sa_lock);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, &handle, &entry);
	if (error == 0 && entry->she_grant != grant)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & grant->sg_rights &
		    six_object_rights(authority->sa_object);
		if (!six_rights_subset(uap->rights, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(grant))
			error = ECANCELED;
		else
			entry->she_rights = uap->rights;
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	six_grant_drop(grant);
	return (error);
}

int
sys_six_handle_revoke(struct thread *td,
    struct six_handle_revoke_args *uap)
{
	struct six_handle_entry *entry;
	struct six_handle_table *table;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_handle handle;
	uint64_t rights;
	int error;

	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_pin(td->td_proc, &handle, &table, &grant);
	if (error != 0)
		return (error);
	authority = grant->sg_authority;
	sx_xlock(&authority->sa_lock);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, &handle, &entry);
	if (error == 0 && entry->she_grant != grant)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & grant->sg_rights &
		    six_object_rights(authority->sa_object);
		if (!six_rights_subset(SIX_RIGHT_REVOKE, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(grant))
			error = ECANCELED;
		else {
			grant->sg_revoked = true;
			grant->sg_generation++;
		}
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	six_grant_drop(grant);
	return (error);
}

int
sys_six_event_signal(struct thread *td, struct six_event_signal_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_handle handle;
	int error;

	if (uap->value == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_consume(td->td_proc, &handle,
	    SIX_RIGHT_EVENT_SIGNAL, SIX_OBJECT_EVENT, &consumed);
	if (error != 0)
		return (error);
	mtx_lock(&consumed.sch_object->so_lock);
	if (UINT64_MAX - consumed.sch_object->so_event_value < uap->value)
		error = EOVERFLOW;
	else
		consumed.sch_object->so_event_value += uap->value;
	mtx_unlock(&consumed.sch_object->so_lock);
	six_handle_release(&consumed);
	return (error);
}

int
sys_six_event_take(struct thread *td, struct six_event_take_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_handle handle;
	int error;

	if (uap->value == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_consume(td->td_proc, &handle,
	    SIX_RIGHT_EVENT_WAIT, SIX_OBJECT_EVENT, &consumed);
	if (error != 0)
		return (error);
	mtx_lock(&consumed.sch_object->so_lock);
	if (consumed.sch_object->so_event_value < uap->value)
		error = EAGAIN;
	else
		consumed.sch_object->so_event_value -= uap->value;
	mtx_unlock(&consumed.sch_object->so_lock);
	six_handle_release(&consumed);
	return (error);
}

int
sys_six_handle_close(struct thread *td, struct six_handle_close_args *uap)
{
	struct six_handle handle;
	int error;

	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	return (six_handle_close_value(td->td_proc, &handle));
}
