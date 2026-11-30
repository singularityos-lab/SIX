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
 * Lenovo IdeaPad and Yoga platform device: battery conservation, Fn lock,
 * keyboard backlight and hotkey events.
 */

#include "opt_acpi.h"
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/sysctl.h>

#include <contrib/dev/acpica/include/acpi.h>
#include <contrib/dev/acpica/include/accommon.h>

#include <dev/acpica/acpivar.h>

#define	_COMPONENT	ACPI_OEM
ACPI_MODULE_NAME("IDEAPAD")

#define	IDEAPAD_VPC_DATA	0
#define	IDEAPAD_VPC_CMD		1
#define	IDEAPAD_VPC_POLLS	200
#define	IDEAPAD_CMD_READ_VPC1	0x10
#define	IDEAPAD_CMD_READ_VPC2	0x1a

#define	IDEAPAD_GBMD_CONSERVATION	(1u << 5)
#define	IDEAPAD_SBMC_CONSERVATION_ON	0x03
#define	IDEAPAD_SBMC_CONSERVATION_OFF	0x05

#define	IDEAPAD_HALS_KBD_SUPPORT	(1u << 4)
#define	IDEAPAD_HALS_KBD_STATE		(1u << 5)
#define	IDEAPAD_HALS_FNLOCK_SUPPORT	(1u << 9)
#define	IDEAPAD_HALS_FNLOCK_STATE	(1u << 10)
#define	IDEAPAD_SALS_KBD_ON		0x08
#define	IDEAPAD_SALS_KBD_OFF		0x09
#define	IDEAPAD_SALS_FNLOCK_ON		0x0e
#define	IDEAPAD_SALS_FNLOCK_OFF		0x0f

struct acpi_ideapad_softc {
	device_t	dev;
	ACPI_HANDLE	handle;
};

static char *ideapad_ids[] = { "VPC2004", NULL };

static int
ideapad_get(ACPI_HANDLE h, const char *method, UINT32 *value)
{

	return (ACPI_SUCCESS(acpi_GetInteger(h, __DECONST(char *, method),
	    (int *)value)) ? 0 : ENXIO);
}

static int
ideapad_set(ACPI_HANDLE h, const char *method, UINT32 value)
{

	return (ACPI_SUCCESS(acpi_SetInteger(h, __DECONST(char *, method),
	    value)) ? 0 : ENXIO);
}

static int
ideapad_vpcr(ACPI_HANDLE h, UINT32 reg, UINT32 *value)
{
	ACPI_OBJECT arg, out;
	ACPI_OBJECT_LIST args;
	ACPI_BUFFER buf;

	arg.Type = ACPI_TYPE_INTEGER;
	arg.Integer.Value = reg;
	args.Count = 1;
	args.Pointer = &arg;
	buf.Pointer = &out;
	buf.Length = sizeof(out);
	if (ACPI_FAILURE(AcpiEvaluateObjectTyped(h, "VPCR", &args, &buf,
	    ACPI_TYPE_INTEGER)))
		return (ENXIO);
	*value = out.Integer.Value;
	return (0);
}

static int
ideapad_vpcw(ACPI_HANDLE h, UINT32 reg, UINT32 value)
{
	ACPI_OBJECT arg[2];
	ACPI_OBJECT_LIST args;

	arg[0].Type = ACPI_TYPE_INTEGER;
	arg[0].Integer.Value = reg;
	arg[1].Type = ACPI_TYPE_INTEGER;
	arg[1].Integer.Value = value;
	args.Count = 2;
	args.Pointer = arg;
	return (ACPI_SUCCESS(AcpiEvaluateObject(h, "VPCW", &args, NULL)) ?
	    0 : ENXIO);
}

/*
 * The embedded controller clears the command register once the answer is in
 * the data register.
 */
static int
ideapad_read_ec(ACPI_HANDLE h, UINT32 cmd, UINT32 *value)
{
	UINT32 state;
	int error, i;

	error = ideapad_vpcw(h, IDEAPAD_VPC_CMD, cmd);
	if (error != 0)
		return (error);
	for (i = 0; i < IDEAPAD_VPC_POLLS; i++) {
		error = ideapad_vpcr(h, IDEAPAD_VPC_CMD, &state);
		if (error != 0)
			return (error);
		if (state == 0)
			return (ideapad_vpcr(h, IDEAPAD_VPC_DATA, value));
		DELAY(1000);
	}
	return (ETIMEDOUT);
}

static void
ideapad_report(struct acpi_ideapad_softc *sc, UINT32 cmd, const char *type)
{
	char data[16];
	UINT32 bits;

	if (ideapad_read_ec(sc->handle, cmd, &bits) != 0 || bits == 0)
		return;
	snprintf(data, sizeof(data), "bits=0x%x", bits);
	devctl_notify("IDEAPAD", "VPC", type, data);
}

static void
ideapad_notify_task(void *arg)
{
	struct acpi_ideapad_softc *sc;

	sc = arg;
	ideapad_report(sc, IDEAPAD_CMD_READ_VPC1, "vpc1");
	ideapad_report(sc, IDEAPAD_CMD_READ_VPC2, "vpc2");
}

static void
ideapad_notify(ACPI_HANDLE h __unused, UINT32 notify __unused, void *context)
{

	AcpiOsExecute(OSL_NOTIFY_HANDLER, ideapad_notify_task, context);
}

static int
ideapad_sysctl_conservation(SYSCTL_HANDLER_ARGS)
{
	struct acpi_ideapad_softc *sc;
	UINT32 state;
	int error, value;

	sc = arg1;
	error = ideapad_get(sc->handle, "GBMD", &state);
	if (error != 0)
		return (error);
	value = (state & IDEAPAD_GBMD_CONSERVATION) != 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	return (ideapad_set(sc->handle, "SBMC", value != 0 ?
	    IDEAPAD_SBMC_CONSERVATION_ON : IDEAPAD_SBMC_CONSERVATION_OFF));
}

static int
ideapad_sysctl_hals(SYSCTL_HANDLER_ARGS)
{
	struct acpi_ideapad_softc *sc;
	UINT32 state, bit, on, off;
	int error, value;

	sc = arg1;
	if (arg2 != 0) {
		bit = IDEAPAD_HALS_FNLOCK_STATE;
		on = IDEAPAD_SALS_FNLOCK_ON;
		off = IDEAPAD_SALS_FNLOCK_OFF;
	} else {
		bit = IDEAPAD_HALS_KBD_STATE;
		on = IDEAPAD_SALS_KBD_ON;
		off = IDEAPAD_SALS_KBD_OFF;
	}
	error = ideapad_get(sc->handle, "HALS", &state);
	if (error != 0)
		return (error);
	value = (state & bit) != 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	return (ideapad_set(sc->handle, "SALS", value != 0 ? on : off));
}

static int
acpi_ideapad_probe(device_t dev)
{
	int rv;

	if (acpi_disabled("ideapad"))
		return (ENXIO);
	rv = ACPI_ID_PROBE(device_get_parent(dev), dev, ideapad_ids, NULL);
	if (rv <= 0)
		device_set_desc(dev, "Lenovo IdeaPad platform");
	return (rv);
}

static int
acpi_ideapad_attach(device_t dev)
{
	struct acpi_ideapad_softc *sc;
	struct sysctl_ctx_list *ctx;
	struct sysctl_oid_list *tree;
	UINT32 state;

	sc = device_get_softc(dev);
	sc->dev = dev;
	sc->handle = acpi_get_handle(dev);
	ctx = device_get_sysctl_ctx(dev);
	tree = SYSCTL_CHILDREN(device_get_sysctl_tree(dev));

	if (ideapad_get(sc->handle, "GBMD", &state) == 0)
		SYSCTL_ADD_PROC(ctx, tree, OID_AUTO, "conservation",
		    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, sc, 0,
		    ideapad_sysctl_conservation, "I",
		    "Stop charging near 60 percent");
	if (ideapad_get(sc->handle, "HALS", &state) == 0) {
		if ((state & IDEAPAD_HALS_KBD_SUPPORT) != 0)
			SYSCTL_ADD_PROC(ctx, tree, OID_AUTO, "kbd_backlight",
			    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, sc, 0,
			    ideapad_sysctl_hals, "I", "Keyboard backlight");
		if ((state & IDEAPAD_HALS_FNLOCK_SUPPORT) != 0)
			SYSCTL_ADD_PROC(ctx, tree, OID_AUTO, "fn_lock",
			    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, sc, 1,
			    ideapad_sysctl_hals, "I", "Fn lock");
	}
	if (ACPI_FAILURE(AcpiInstallNotifyHandler(sc->handle,
	    ACPI_DEVICE_NOTIFY, ideapad_notify, sc)))
		return (ENXIO);
	return (0);
}

static int
acpi_ideapad_detach(device_t dev)
{
	struct acpi_ideapad_softc *sc;

	sc = device_get_softc(dev);
	AcpiRemoveNotifyHandler(sc->handle, ACPI_DEVICE_NOTIFY, ideapad_notify);
	return (0);
}

static device_method_t acpi_ideapad_methods[] = {
	DEVMETHOD(device_probe, acpi_ideapad_probe),
	DEVMETHOD(device_attach, acpi_ideapad_attach),
	DEVMETHOD(device_detach, acpi_ideapad_detach),
	DEVMETHOD_END
};

static driver_t acpi_ideapad_driver = {
	"acpi_ideapad",
	acpi_ideapad_methods,
	sizeof(struct acpi_ideapad_softc),
};

DRIVER_MODULE(acpi_ideapad, acpi, acpi_ideapad_driver, 0, 0);
MODULE_DEPEND(acpi_ideapad, acpi, 1, 1, 1);
ACPI_PNP_INFO(ideapad_ids);
