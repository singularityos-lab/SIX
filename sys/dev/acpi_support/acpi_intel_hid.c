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


/*
 * Intel HID event device, used for hotkeys and the power button by laptops
 * that do not send them through the keyboard controller.
 */

#include "opt_acpi.h"
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/module.h>

#include <contrib/dev/acpica/include/acpi.h>
#include <contrib/dev/acpica/include/accommon.h>

#include <dev/acpica/acpivar.h>

#define	_COMPONENT	ACPI_OEM
ACPI_MODULE_NAME("INTEL_HID")

#define	INTEL_HID_NOTIFY_EVENT		0xc0
#define	INTEL_HID_NOTIFY_POWER_PRESS	0xce

struct acpi_intel_hid_softc {
	device_t	dev;
	ACPI_HANDLE	handle;
};

static char *intel_hid_ids[] = { "INT33D5", "INTC1051", "INTC1054",
    "INTC1070", "INTC1076", "INTC1077", "INTC1078", NULL };

static void
intel_hid_report(UINT32 code)
{
	char data[16];

	snprintf(data, sizeof(data), "code=0x%x", code);
	devctl_notify("INTEL_HID", "EVENT", "hotkey", data);
}

static void
intel_hid_notify(ACPI_HANDLE h, UINT32 notify, void *context __unused)
{
	int event;

	switch (notify) {
	case INTEL_HID_NOTIFY_EVENT:
		if (ACPI_SUCCESS(acpi_GetInteger(h, "HDEM", &event)))
			intel_hid_report(event);
		break;
	case INTEL_HID_NOTIFY_POWER_PRESS:
		AcpiOsExecute(OSL_NOTIFY_HANDLER, acpi_event_power_button_sleep,
		    devclass_get_softc(devclass_find("acpi"), 0));
		break;
	default:
		intel_hid_report(notify);
		break;
	}
}

static int
acpi_intel_hid_probe(device_t dev)
{
	int rv;

	if (acpi_disabled("intel_hid"))
		return (ENXIO);
	rv = ACPI_ID_PROBE(device_get_parent(dev), dev, intel_hid_ids, NULL);
	if (rv <= 0)
		device_set_desc(dev, "Intel HID events");
	return (rv);
}

static int
acpi_intel_hid_attach(device_t dev)
{
	struct acpi_intel_hid_softc *sc;

	sc = device_get_softc(dev);
	sc->dev = dev;
	sc->handle = acpi_get_handle(dev);
	(void)acpi_SetInteger(sc->handle, "HDSM", 1);
	(void)AcpiEvaluateObject(sc->handle, "BTNL", NULL, NULL);
	if (ACPI_FAILURE(AcpiInstallNotifyHandler(sc->handle,
	    ACPI_DEVICE_NOTIFY, intel_hid_notify, sc)))
		return (ENXIO);
	return (0);
}

static int
acpi_intel_hid_detach(device_t dev)
{
	struct acpi_intel_hid_softc *sc;

	sc = device_get_softc(dev);
	AcpiRemoveNotifyHandler(sc->handle, ACPI_DEVICE_NOTIFY,
	    intel_hid_notify);
	(void)acpi_SetInteger(sc->handle, "HDSM", 0);
	return (0);
}

static device_method_t acpi_intel_hid_methods[] = {
	DEVMETHOD(device_probe, acpi_intel_hid_probe),
	DEVMETHOD(device_attach, acpi_intel_hid_attach),
	DEVMETHOD(device_detach, acpi_intel_hid_detach),
	DEVMETHOD_END
};

static driver_t acpi_intel_hid_driver = {
	"acpi_intel_hid",
	acpi_intel_hid_methods,
	sizeof(struct acpi_intel_hid_softc),
};

DRIVER_MODULE(acpi_intel_hid, acpi, acpi_intel_hid_driver, 0, 0);
MODULE_DEPEND(acpi_intel_hid, acpi, 1, 1, 1);
ACPI_PNP_INFO(intel_hid_ids);
