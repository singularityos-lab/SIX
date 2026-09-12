/* SPDX-License-Identifier: MPL-2.0 */

typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;

#ifdef SIX_S1_TEST_MAIN
#include <stdio.h>
#endif

#define MODEL_OBSERVE 1U
#define MODEL_CONTROL 2U

enum model_result {
	MODEL_OK = 0,
	MODEL_AUTH = 1,
	MODEL_CANCELED = 2,
	MODEL_RIGHT = 3,
	MODEL_BUSY = 4,
	MODEL_NOT_FOUND = 5,
};

#ifdef SIX_S1_TEST_MAIN
struct model_reaper_kill {
	int error;
	int fpid;
	uint32_t killed;
};

static void
model_reaper_kill_success(struct model_reaper_kill *result)
{

	result->killed++;
	result->error = MODEL_OK;
}

static void
model_reaper_child_failure(struct model_reaper_kill *result,
    uint32_t observable, int error, int pid)
{

	if (observable && result->error == MODEL_NOT_FOUND) {
		result->fpid = pid;
		result->error = error;
	}
}

static void
model_reaper_subtree_failure(struct model_reaper_kill *result,
    uint32_t observable, int error, int pid)
{

	if (!observable)
		return;
	if (error != MODEL_NOT_FOUND && result->error == MODEL_OK) {
		result->fpid = pid;
		result->error = error;
	}
}
#endif

struct model_subject {
	uint64_t domain;
	uint64_t generation;
	uint64_t principal;
	uint32_t managed;
	uint32_t live;
	uint32_t privileged;
};

struct model_tag {
	uint64_t domain;
	uint64_t generation;
	uint32_t active;
	uint32_t grants;
	uint32_t revoked;
	uint32_t close_pending;
	uint32_t close_armed;
	uint32_t close_active;
	uint32_t close_control;
};

struct model_grant {
	struct model_grant *parent;
	struct model_tag *tag;
	uint32_t rights;
	uint32_t active;
	uint32_t registered;
	uint32_t revoked;
};

struct model_target {
	uint32_t live;
	uint32_t zombie;
	uint32_t closed;
	uint32_t reaped;
	uint32_t reparented;
	uint32_t killed;
	uint32_t unowned;
	uint32_t procdesc_refs;
};

struct model_task_binding {
	uint32_t refs;
	uint32_t bound;
	uint32_t published;
	uint32_t revoked;
};

static int
model_task_bind(struct model_task_binding *binding)
{

	if (binding->revoked)
		return (MODEL_CANCELED);
	if (binding->bound || binding->published)
		return (MODEL_BUSY);
	binding->refs = 1;
	binding->bound = 1;
	return (MODEL_OK);
}

static int
model_task_publish(struct model_task_binding *binding)
{

	if (binding->revoked || !binding->bound || binding->published)
		return (MODEL_CANCELED);
	binding->refs++;
	binding->published = 1;
	return (MODEL_OK);
}

static int
model_task_close(struct model_task_binding *binding)
{

	if (!binding->published)
		return (MODEL_RIGHT);
	binding->published = 0;
	binding->refs--;
	return (MODEL_OK);
}

static int
model_task_revoke(struct model_task_binding *binding)
{

	if (!binding->published || binding->revoked)
		return (MODEL_CANCELED);
	binding->revoked = 1;
	return (MODEL_OK);
}

static int
model_task_local_drop(struct model_task_binding *binding)
{

	if (binding->refs == 0)
		return (MODEL_BUSY);
	binding->refs--;
	return (MODEL_OK);
}

static int
model_process_check(const struct model_subject *subject,
	const struct model_subject *target)
{

	if (!subject->managed && !target->managed)
		return (MODEL_OK);
	if (!subject->managed || !target->managed || !subject->live ||
	    !target->live || subject->domain != target->domain ||
	    subject->generation != target->generation)
		return (MODEL_AUTH);
	return (MODEL_OK);
}

static int
model_wait_check(const struct model_subject *subject,
	const struct model_subject *target, uint32_t designated_reaper,
	uint32_t direct_parent, uint32_t detached, uint32_t zombie)
{

	if (designated_reaper && direct_parent && detached && zombie)
		return (MODEL_OK);
	return (model_process_check(subject, target));
}

static int
model_register(struct model_tag *tag, struct model_grant *parent,
	uint32_t rights, struct model_grant *grant)
{
	struct model_grant *cursor;

	if (tag->revoked || tag->close_armed || tag->close_active ||
	    (parent != (void *)0 && !parent->registered))
		return (MODEL_CANCELED);
	for (cursor = parent; cursor != (void *)0; cursor = cursor->parent) {
		if (cursor->tag != tag || cursor->revoked)
			return (MODEL_CANCELED);
		if ((rights & ~cursor->rights) != 0)
			return (MODEL_RIGHT);
	}
	tag->grants++;
	tag->close_pending = 0;
	grant->parent = parent;
	grant->tag = tag;
	grant->rights = rights;
	grant->active = 0;
	grant->registered = 1;
	grant->revoked = 0;
	return (MODEL_OK);
}

static void
model_update(struct model_grant *grant, uint32_t rights)
{

	grant->rights = rights;
}

static void
model_unregister(struct model_grant *grant, uint32_t close_authorized)
{
	struct model_tag *tag;

	tag = grant->tag;
	grant->registered = 0;
	tag->grants--;
	tag->close_pending = tag->grants == 0 && close_authorized &&
	    !tag->revoked && (grant->rights & MODEL_CONTROL) != 0;
}

static int
model_close_arm(struct model_tag *tag)
{

	if (tag->close_armed || tag->close_active)
		return (MODEL_RIGHT);
	if (tag->grants != 0)
		return (tag->revoked ? MODEL_CANCELED : MODEL_RIGHT);
	tag->close_control = tag->close_pending && !tag->revoked;
	tag->close_pending = 0;
	tag->close_armed = 1;
	return (MODEL_OK);
}

#ifdef SIX_S1_TEST_MAIN
static void
model_close_disarm(struct model_tag *tag)
{

	tag->close_pending = 0;
	tag->close_armed = 0;
	tag->close_control = 0;
}
#endif

static void
model_revoke_grant(struct model_grant *grant)
{

	model_unregister(grant, 0);
	grant->revoked = 1;
}

static int
model_enter(struct model_tag *tag, struct model_grant *grant,
	const struct model_subject *subject, uint32_t rights, uint32_t close,
	uint32_t internal)
{
	struct model_grant *cursor;

	if (!internal && (subject == (void *)0 || !subject->managed ||
	    !subject->live || subject->domain != tag->domain ||
	    subject->generation != tag->generation))
		return (MODEL_AUTH);
	if (!internal && close) {
		if (!tag->close_armed)
			return (tag->revoked ? MODEL_CANCELED : MODEL_RIGHT);
	} else if (tag->revoked)
		return (MODEL_CANCELED);
	else if (!internal) {
		if (grant == (void *)0 || grant->tag != tag ||
		    !grant->registered)
			return (MODEL_RIGHT);
		for (cursor = grant; cursor != (void *)0;
		    cursor = cursor->parent) {
			if (cursor->revoked)
				return (MODEL_CANCELED);
			if ((rights & ~cursor->rights) != 0)
				return (MODEL_RIGHT);
		}
	}
	tag->active++;
	for (cursor = grant; cursor != (void *)0; cursor = cursor->parent)
		cursor->active++;
	if (close) {
		tag->revoked = 1;
		tag->close_pending = 0;
		tag->close_armed = 0;
		tag->close_active = 1;
		tag->close_control = 0;
	}
	return (MODEL_OK);
}

static void
model_exit(struct model_tag *tag, struct model_grant *grant)
{
	struct model_grant *cursor;

	tag->active--;
	for (cursor = grant; cursor != (void *)0; cursor = cursor->parent)
		cursor->active--;
}

static void
model_close_exit(struct model_tag *tag)
{

	tag->close_active = 0;
	model_exit(tag, (void *)0);
}

static void
model_cleanup(struct model_target *target)
{

	if (target->zombie) {
		target->closed = 1;
		target->reaped = 1;
		target->procdesc_refs = 0;
	} else if (target->live) {
		target->closed = 1;
		target->reparented = 1;
		target->unowned = 0;
		target->procdesc_refs = 0;
	} else {
		target->closed = 1;
		target->procdesc_refs = 0;
	}
}

static int
model_close(struct model_tag *tag, const struct model_subject *subject,
	struct model_target *target)
{
	uint32_t control;
	int error;

	control = tag->close_armed && tag->close_control;
	error = model_enter(tag, (void *)0, subject, MODEL_CONTROL, 1, 0);
	if (error != MODEL_OK) {
		tag->revoked = 1;
		tag->close_pending = 0;
		tag->close_armed = 0;
		tag->close_control = 0;
		model_cleanup(target);
		return (error);
	}
	if (target->zombie) {
		target->closed = 1;
		target->reaped = 1;
		target->procdesc_refs = 0;
	} else if (target->live && control) {
		target->closed = 1;
		target->reparented = 1;
		target->killed = 1;
		target->procdesc_refs = 0;
	} else
		model_cleanup(target);
	model_close_exit(tag);
	return (MODEL_OK);
}

static void
model_natural_exit(struct model_target *target,
	const struct model_subject *reaper,
	const struct model_subject *target_subject, uint32_t designated_reaper)
{

	if (!target->live || !target->closed || !target->reparented ||
	    target->killed)
		return;
	target->live = 0;
	target->zombie = 1;
	if (model_wait_check(reaper, target_subject, designated_reaper, 1, 1,
	    1) == MODEL_OK) {
		target->reaped = 1;
		target->procdesc_refs = 0;
	}
}

#ifdef SIX_S1_TEST_MAIN
static int
model_direct_wait(uint32_t managed_procdesc, uint32_t selected,
    uint32_t ptrace_parent, uint32_t traced)
{

	return (managed_procdesc &&
	    !(selected && ptrace_parent && traced) ? MODEL_AUTH : MODEL_OK);
}

static void
model_reap_status(uint32_t child_visible, uint32_t child_tracked,
    uint32_t descendant_visible, int *pid, uint32_t *descendants)
{

	*pid = -1;
	*descendants = 0;
	if (child_visible && child_tracked)
		*pid = 11;
	if (descendant_visible) {
		if (*pid == -1)
			*pid = 12;
		(*descendants)++;
	}
}

static int
model_ordinary_close(uint32_t target_managed, uint32_t subject_managed,
	uint32_t subject_present, struct model_target *target)
{
	int error;

	error = subject_present && subject_managed ? MODEL_AUTH : MODEL_OK;
	if (error != MODEL_OK || target_managed)
		model_cleanup(target);
	else if (target->zombie) {
		target->closed = 1;
		target->reaped = 1;
		target->procdesc_refs = 0;
	} else if (target->live) {
		target->closed = 1;
		target->reparented = 1;
		target->killed = 1;
		target->procdesc_refs = 0;
	}
	return (error);
}
#endif

static void
model_revoke_tag(struct model_tag *tag)
{

	tag->revoked = 1;
	tag->close_pending = 0;
	tag->close_armed = 0;
	tag->close_control = 0;
}

static int
model_grant_drain(struct model_grant *grant)
{

	return (grant->active == 0 ? MODEL_OK : MODEL_BUSY);
}

static int
model_tag_drain(struct model_tag *tag)
{

	return (tag->active == 0 ? MODEL_OK : MODEL_BUSY);
}

int
six_s1_model_vector(uint64_t selector)
{
	struct model_subject subject;
	struct model_grant grant;
	struct model_tag tag;
	struct model_task_binding binding;
	struct model_target target;
	int result;

	subject = (struct model_subject){ selector | 1, 7, selector ^ 9,
	    1, 1, 0 };
	tag = (struct model_tag){ subject.domain, subject.generation, 0, 0,
	    0, 0, 0, 0, 0 };
	result = model_register(&tag, (void *)0, MODEL_OBSERVE, &grant);
	if (result == MODEL_OK)
		result = model_enter(&tag, &grant, &subject, MODEL_OBSERVE,
		    0, 0);
	if (result == MODEL_OK) {
		model_update(&grant, MODEL_OBSERVE);
		model_revoke_grant(&grant);
		if (model_grant_drain(&grant) != MODEL_BUSY)
			result++;
		model_exit(&tag, &grant);
		if (model_grant_drain(&grant) != MODEL_OK)
			result++;
		if (model_close_arm(&tag) != MODEL_OK)
			result++;
		if (model_register(&tag, (void *)0, MODEL_CONTROL, &grant) !=
		    MODEL_CANCELED)
			result++;
		target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
		if (model_close(&tag, &subject, &target) != MODEL_OK ||
		    target.closed != 1 || target.reaped != 0 ||
		    target.reparented != 1 || target.killed != 0 ||
		    target.unowned != 0 || target.procdesc_refs != 0)
			result++;
		model_natural_exit(&target, &subject, &subject, 1);
		if (target.closed != 1 || target.reaped != 1 ||
		    target.procdesc_refs != 0)
			result++;
		model_revoke_tag(&tag);
		if (model_tag_drain(&tag) != MODEL_OK)
			result++;
	}
	binding = (struct model_task_binding){ 0, 0, 0, 0 };
	if (model_task_publish(&binding) != MODEL_CANCELED ||
	    model_task_bind(&binding) != MODEL_OK ||
	    model_task_publish(&binding) != MODEL_OK ||
	    model_task_revoke(&binding) != MODEL_OK ||
	    model_task_bind(&binding) != MODEL_CANCELED ||
	    model_task_close(&binding) != MODEL_OK ||
	    model_task_local_drop(&binding) != MODEL_OK ||
	    binding.refs != 0)
		result++;
	return (result + model_process_check(&subject, &subject));
}

#ifdef SIX_S1_TEST_MAIN
static int
check(int condition)
{

	return (condition ? 0 : 1);
}

int
main(void)
{
	struct model_subject cross, plain, same, stale;
	struct model_grant child, control, observe, revoked;
	struct model_tag active_tag, tag;
	struct model_task_binding binding;
	struct model_target target;
	struct model_reaper_kill reaper_kill;
	uint32_t descendants;
	int failures, pid;

	same = (struct model_subject){ 41, 7, 1, 1, 1, 0 };
	cross = (struct model_subject){ 42, 7, 1, 1, 1, 1 };
	stale = (struct model_subject){ 41, 6, 1, 1, 0, 1 };
	plain = (struct model_subject){ 0, 0, 0, 0, 1, 1 };
	failures = 0;
	model_reap_status(1, 0, 0, &pid, &descendants);
	failures += check(pid == -1 && descendants == 0);
	model_reap_status(1, 1, 1, &pid, &descendants);
	failures += check(pid == 11 && descendants == 1);
	model_reap_status(0, 0, 1, &pid, &descendants);
	failures += check(pid == 12 && descendants == 1);
	failures += check(model_process_check(&same, &same) == MODEL_OK);
	failures += check(model_process_check(&same, &cross) == MODEL_AUTH);
	failures += check(model_process_check(&cross, &same) == MODEL_AUTH);
	failures += check(model_process_check(&same, &stale) == MODEL_AUTH);
	failures += check(model_process_check(&same, &plain) == MODEL_AUTH);
	failures += check(model_process_check(&plain, &same) == MODEL_AUTH);
	failures += check(model_wait_check(&plain, &same, 0, 0, 1, 1) ==
	    MODEL_AUTH);
	failures += check(model_wait_check(&plain, &same, 1, 1, 1, 1) ==
	    MODEL_OK);
	failures += check(model_wait_check(&cross, &same, 0, 0, 1, 1) ==
	    MODEL_AUTH);
	failures += check(model_wait_check(&cross, &same, 1, 1, 1, 1) ==
	    MODEL_OK);
	failures += check(model_wait_check(&same, &same, 1, 1, 1, 1) ==
	    MODEL_OK);
	failures += check(model_wait_check(&cross, &same, 0, 1, 1, 1) ==
	    MODEL_AUTH);
	failures += check(model_wait_check(&cross, &same, 1, 0, 1, 1) ==
	    MODEL_AUTH);
	failures += check(model_wait_check(&cross, &same, 1, 1, 0, 1) ==
	    MODEL_AUTH);
	failures += check(model_wait_check(&cross, &same, 1, 1, 1, 0) ==
	    MODEL_AUTH);
	failures += check(model_direct_wait(1, 1, 0, 1) == MODEL_AUTH);
	failures += check(model_direct_wait(1, 1, 1, 0) == MODEL_AUTH);
	failures += check(model_direct_wait(1, 0, 1, 1) == MODEL_AUTH);
	failures += check(model_direct_wait(1, 1, 1, 1) == MODEL_OK);
	failures += check(model_direct_wait(0, 0, 0, 0) == MODEL_OK);

	target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
	failures += check(model_ordinary_close(0, 0, 1, &target) == MODEL_OK);
	failures += check(target.closed == 1 && target.reparented == 1 &&
	    target.killed == 1 && target.procdesc_refs == 0);
	target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
	failures += check(model_ordinary_close(1, 1, 1, &target) ==
	    MODEL_AUTH);
	failures += check(target.closed == 1 && target.reaped == 0 &&
	    target.reparented == 1 && target.killed == 0 &&
	    target.unowned == 0 && target.procdesc_refs == 0);
	model_natural_exit(&target, &plain, &same, 1);
	failures += check(target.closed == 1 && target.reaped == 1 &&
	    target.procdesc_refs == 0);
	target = (struct model_target){ 0, 1, 0, 0, 0, 0, 0, 2 };
	failures += check(model_ordinary_close(1, 1, 1, &target) ==
	    MODEL_AUTH);
	failures += check(target.closed == 1 && target.reaped == 1 &&
	    target.reparented == 0 && target.killed == 0 &&
	    target.procdesc_refs == 0);
	target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
	failures += check(model_ordinary_close(1, 0, 0, &target) == MODEL_OK);
	failures += check(target.closed == 1 && target.reparented == 1 &&
	    target.killed == 0 && target.unowned == 0 &&
	    target.procdesc_refs == 0);
	target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
	failures += check(model_ordinary_close(1, 0, 1, &target) == MODEL_OK);
	failures += check(target.closed == 1 && target.reparented == 1 &&
	    target.killed == 0 && target.unowned == 0 &&
	    target.procdesc_refs == 0);
	target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
	failures += check(model_ordinary_close(0, 0, 0, &target) == MODEL_OK);
	failures += check(target.closed == 1 && target.reparented == 1 &&
	    target.killed == 1 && target.unowned == 0 &&
	    target.procdesc_refs == 0);

	binding = (struct model_task_binding){ 0, 0, 0, 0 };
	failures += check(model_task_publish(&binding) == MODEL_CANCELED);
	failures += check(model_task_bind(&binding) == MODEL_OK);
	failures += check(binding.refs == 1 && binding.bound == 1 &&
	    binding.published == 0);
	failures += check(model_task_publish(&binding) == MODEL_OK);
	failures += check(binding.refs == 2 && binding.published == 1);
	failures += check(model_task_close(&binding) == MODEL_OK);
	failures += check(binding.refs == 1 && binding.published == 0);
	failures += check(model_task_local_drop(&binding) == MODEL_OK &&
	    binding.refs == 0);

	binding = (struct model_task_binding){ 0, 0, 0, 0 };
	failures += check(model_task_bind(&binding) == MODEL_OK);
	failures += check(model_task_publish(&binding) == MODEL_OK);
	failures += check(model_task_revoke(&binding) == MODEL_OK);
	failures += check(model_task_bind(&binding) == MODEL_CANCELED);
	failures += check(model_task_close(&binding) == MODEL_OK);
	failures += check(model_task_local_drop(&binding) == MODEL_OK &&
	    binding.refs == 0 && binding.revoked == 1);

	tag = (struct model_tag){ 41, 7, 0, 0, 0, 0, 0, 0, 0 };
	failures += check(model_register(&tag, (void *)0, MODEL_OBSERVE,
	    &observe) == MODEL_OK);
	failures += check(model_enter(&tag, &observe, &same, MODEL_OBSERVE,
	    0, 0) == MODEL_OK);
	model_exit(&tag, &observe);
	failures += check(model_enter(&tag, (void *)0, &same, MODEL_OBSERVE,
	    0, 0) == MODEL_RIGHT);
	failures += check(model_enter(&tag, &observe, &same, MODEL_CONTROL,
	    0, 0) == MODEL_RIGHT);
	failures += check(model_enter(&tag, &observe, &cross, MODEL_OBSERVE,
	    0, 0) == MODEL_AUTH);
	failures += check(model_enter(&tag, &observe, (void *)0,
	    MODEL_OBSERVE, 0, 0) == MODEL_AUTH);
	failures += check(model_enter(&tag, (void *)0, (void *)0,
	    MODEL_OBSERVE, 0, 1) == MODEL_OK);
	model_exit(&tag, (void *)0);
	model_update(&observe, 0);
	failures += check(model_enter(&tag, &observe, &same, MODEL_OBSERVE,
	    0, 0) == MODEL_RIGHT);
	model_unregister(&observe, 0);

	failures += check(model_register(&tag, (void *)0, MODEL_CONTROL,
	    &control) == MODEL_OK);
	failures += check(model_register(&tag, (void *)0, MODEL_OBSERVE,
	    &observe) == MODEL_OK);
	model_unregister(&control, 1);
	failures += check(model_enter(&tag, (void *)0, &same, MODEL_CONTROL,
	    1, 0) == MODEL_RIGHT);
	model_unregister(&observe, 0);
	failures += check(model_enter(&tag, (void *)0, &same, MODEL_CONTROL,
	    1, 0) == MODEL_RIGHT);
	target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
	failures += check(model_close(&tag, &same, &target) == MODEL_RIGHT);
	failures += check(target.live == 1 && target.closed == 1 &&
	    target.reaped == 0 && target.reparented == 1 &&
	    target.killed == 0 && target.unowned == 0 &&
	    target.procdesc_refs == 0 && tag.revoked == 1);
	model_natural_exit(&target, &plain, &same, 1);
	failures += check(target.closed == 1 && target.reaped == 1 &&
	    target.procdesc_refs == 0);
	target = (struct model_target){ 0, 1, 0, 0, 0, 0, 0, 2 };
	failures += check(model_close(&tag, &same, &target) == MODEL_CANCELED);
	failures += check(target.closed == 1 && target.reaped == 1 &&
	    target.reparented == 0 && target.killed == 0 &&
	    target.unowned == 0 && target.procdesc_refs == 0);

	tag = (struct model_tag){ 41, 7, 0, 0, 0, 0, 0, 0, 0 };
	failures += check(model_register(&tag, (void *)0, MODEL_CONTROL,
	    &control) == MODEL_OK);
	model_unregister(&control, 1);
	failures += check(model_close_arm(&tag) == MODEL_OK);
	failures += check(model_register(&tag, (void *)0, MODEL_CONTROL,
	    &control) == MODEL_CANCELED);
	model_close_disarm(&tag);
	failures += check(model_enter(&tag, (void *)0, &same, MODEL_CONTROL,
	    1, 0) == MODEL_RIGHT);
	failures += check(model_register(&tag, (void *)0, MODEL_CONTROL,
	    &control) == MODEL_OK);
	model_unregister(&control, 1);
	failures += check(model_close_arm(&tag) == MODEL_OK);
	target = (struct model_target){ 1, 0, 0, 0, 0, 0, 0, 2 };
	failures += check(model_close(&tag, &same, &target) == MODEL_OK);
	failures += check(target.closed == 1 && target.reaped == 0 &&
	    target.reparented == 1 && target.killed == 1 &&
	    target.unowned == 0 && target.procdesc_refs == 0 &&
	    tag.revoked == 1);
	failures += check(model_enter(&tag, (void *)0, &same, MODEL_CONTROL,
	    1, 0) == MODEL_CANCELED);

	tag = (struct model_tag){ 41, 7, 0, 0, 0, 0, 0, 0, 0 };
	failures += check(model_register(&tag, (void *)0,
	    MODEL_OBSERVE | MODEL_CONTROL, &control) == MODEL_OK);
	failures += check(model_register(&tag, &control, MODEL_OBSERVE,
	    &child) == MODEL_OK);
	failures += check(model_enter(&tag, &child, &same, MODEL_OBSERVE,
	    0, 0) == MODEL_OK);
	model_revoke_grant(&control);
	failures += check(model_enter(&tag, &child, &same, MODEL_OBSERVE,
	    0, 0) == MODEL_CANCELED);
	failures += check(model_grant_drain(&control) == MODEL_BUSY);
	model_exit(&tag, &child);
	failures += check(model_grant_drain(&control) == MODEL_OK);
	model_unregister(&child, 0);

	failures += check(model_register(&tag, (void *)0,
	    MODEL_OBSERVE | MODEL_CONTROL, &revoked) == MODEL_OK);
	failures += check(model_enter(&tag, &revoked, &same, MODEL_OBSERVE,
	    0, 0) == MODEL_OK);
	model_revoke_tag(&tag);
	failures += check(model_enter(&tag, &revoked, &same, MODEL_OBSERVE,
	    0, 0) == MODEL_CANCELED);
	failures += check(model_tag_drain(&tag) == MODEL_BUSY);
	model_exit(&tag, &revoked);
	failures += check(model_tag_drain(&tag) == MODEL_OK);
	failures += check(model_enter(&tag, (void *)0, &same, MODEL_CONTROL,
	    1, 0) == MODEL_CANCELED);

	active_tag = (struct model_tag){ 41, 7, 0, 0, 0, 0, 0, 0, 0 };
	failures += check(model_register(&active_tag, (void *)0,
	    MODEL_CONTROL, &control) == MODEL_OK);
	model_unregister(&control, 1);
	failures += check(model_close_arm(&active_tag) == MODEL_OK);
	failures += check(model_enter(&active_tag, (void *)0, &same,
	    MODEL_CONTROL, 1, 0) == MODEL_OK);
	failures += check(active_tag.close_active == 1 &&
	    active_tag.active == 1 && active_tag.revoked == 1);
	failures += check(model_register(&active_tag, (void *)0,
	    MODEL_CONTROL, &control) == MODEL_CANCELED);
	model_revoke_tag(&active_tag);
	failures += check(active_tag.close_active == 1 &&
	    model_tag_drain(&active_tag) == MODEL_BUSY);
	model_close_exit(&active_tag);
	failures += check(active_tag.close_active == 0 &&
	    model_tag_drain(&active_tag) == MODEL_OK);
	model_unregister(&revoked, 0);
	target = (struct model_target){ 0, 1, 0, 0, 0, 0, 0, 2 };
	failures += check(model_close_arm(&tag) == MODEL_OK);
	failures += check(model_register(&tag, (void *)0, MODEL_CONTROL,
	    &control) == MODEL_CANCELED);
	failures += check(model_close(&tag, &same, &target) == MODEL_OK);
	failures += check(target.closed == 1 && target.reaped == 1 &&
	    target.reparented == 0 && target.killed == 0 &&
	    target.unowned == 0 && target.procdesc_refs == 0);
	failures += check(model_enter(&tag, (void *)0, &same, MODEL_CONTROL,
	    1, 0) == MODEL_CANCELED);

	reaper_kill = (struct model_reaper_kill){ MODEL_NOT_FOUND, -1, 0 };
	model_reaper_child_failure(&reaper_kill, 0, MODEL_AUTH, 41);
	failures += check(reaper_kill.error == MODEL_NOT_FOUND &&
	    reaper_kill.fpid == -1 && reaper_kill.killed == 0);
	model_reaper_kill_success(&reaper_kill);
	model_reaper_subtree_failure(&reaper_kill, 0, MODEL_AUTH, 42);
	failures += check(reaper_kill.error == MODEL_OK &&
	    reaper_kill.fpid == -1 && reaper_kill.killed == 1);

	if (failures != 0)
		return (1);
	puts("SIX_S1_PROCESS_MODEL_OK checks=102 exact_grant=1 close_modes=2 "
	    "terminal_close=1 reaper_handoff=1 reaper_wait=1 pid_lifetime=1 "
	    "direct_wait_filter=1 ptrace_wait=1 reaper_zombie_only=1 "
	    "reap_status_hidden=1 reaper_kill_oracle=2 "
	    "bind_before_publish=1 local_ref=1");
	puts("SIX_S1_PROCESS_MODEL_NEGATIVE_OK close_order=4 arm_window=5 "
	    "close_lifecycle=11 zombie_drain=3 ordinary_close=3 lineage=3 "
	    "callerless_control=0 close_bind_race=0 revoke_bind_race=0 "
	    "revoke_race=6");
	return (0);
}
#endif
