/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_EVENT_H_
#define	_SIX_EVENT_H_

#include <sys/types.h>
#include <sys/event.h>
#include <security/mac_six/six_resource.h>

/* Provider storage and callbacks must survive oneshot destruction. */
struct six_event_delivery {
	struct six_resource_guard sed_resource;
	struct kevent sed_event;
	void *sed_arg;
	void (*sed_release)(void *);
	bool (*sed_rearm)(struct knote *, void *);
	bool sed_prepared;
	bool sed_ready;
};

#endif
