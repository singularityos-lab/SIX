/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/rman.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#include <machine/bus.h>

#include <contrib/dev/acpica/include/acpi.h>
#include <dev/acpica/acpivar.h>
#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>

#define	DPTF_VENDOR_INTEL	0x8086
#define	DPTF_DEVICE_RPL		0xa71d
#define	DPTF_BAR		PCIR_BAR(0)
#define	DPTF_PKG_TEMP		0x5978
#define	DPTF_TJMAX		0x599c
#define	DPTF_TEMP_MASK		0xff
#define	DPTF_TJMAX_SHIFT	16
#define	DPTF_ZERO_C_DK		2732
#define	DPTF_MBOX_DATA		0x5810
#define	DPTF_MBOX_INTERFACE	0x5818
#define	DPTF_MBOX_BUSY		(1U << 31)
#define	DPTF_MBOX_HINT_READ	0x0e
#define	DPTF_MBOX_HINT_WRITE	0x0f
#define	DPTF_MBOX_HINT_VALID	((1U << 31) | (1U << 30))
#define	DPTF_MBOX_HINT_MASK	0xff
#define	DPTF_NOTIFY_PPCC	0x83
#define	DPTF_NLIMITS		2
#define	DPTF_NFIELDS		5

static const struct {
	uint16_t vendor;
	uint16_t device;
} dptf_pci_ids[] = {
	{ DPTF_VENDOR_INTEL, DPTF_DEVICE_RPL },
};

static const char *const dptf_limit_names[DPTF_NFIELDS] = {
	"min_uw", "max_uw", "tmin_us", "tmax_us", "step_uw"
};

static const char *const dptf_hints[] = {
	"none", "idle", "semi_active", "bursty", "sustained", "battery_life"
};

struct dptf_softc {
	ACPI_HANDLE		handle;
	struct resource		*mem;
	struct sx		lock;
	struct sysctl_ctx_list	ctx;
	bool			notify;
	bool			suspended;
};

static int
dptf_power_limit(const ACPI_OBJECT *object, unsigned int index,
    unsigned int field, uint64_t *result)
{
	const ACPI_OBJECT *row, *values;
	uint64_t value;
	unsigned int i, j;

	if (object == NULL || object->Type != ACPI_TYPE_PACKAGE ||
	    object->Package.Count == 0 || object->Package.Elements == NULL ||
	    index >= DPTF_NLIMITS || field >= DPTF_NFIELDS)
		return (EINVAL);
	value = 0;
	for (i = 1; i < object->Package.Count && i <= DPTF_NLIMITS; i++) {
		row = &object->Package.Elements[i];
		if (row->Type != ACPI_TYPE_PACKAGE ||
		    row->Package.Count != DPTF_NFIELDS + 1 ||
		    row->Package.Elements == NULL)
			return (EINVAL);
		values = row->Package.Elements;
		for (j = 0; j <= DPTF_NFIELDS; j++)
			if (values[j].Type != ACPI_TYPE_INTEGER)
				return (EINVAL);
		if (i == index + 1)
			value = values[field + 1].Integer.Value;
	}
	if (index + 1 >= object->Package.Count)
		return (ENOENT);
	if (value > UINT64_MAX / 1000)
		return (ERANGE);
	/* PPCC expresses power in mW and time windows in ms. */
	*result = value * 1000;
	return (0);
}

static int
dptf_limit_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dptf_softc *sc = arg1;
	ACPI_BUFFER buffer = { ACPI_ALLOCATE_BUFFER, NULL };
	uint64_t value;
	int error;

	sx_xlock(&sc->lock);
	if (sc->suspended)
		error = EBUSY;
	else if (ACPI_FAILURE(AcpiEvaluateObject(sc->handle, "PPCC", NULL,
	    &buffer)))
		error = ENXIO;
	else
		error = dptf_power_limit(buffer.Pointer, arg2 / DPTF_NFIELDS,
		    arg2 % DPTF_NFIELDS, &value);
	sx_xunlock(&sc->lock);
	if (buffer.Pointer != NULL)
		ACPI_FREE(buffer.Pointer);
	if (error != 0)
		return (error);
	return (sysctl_handle_64(oidp, &value, 0, req));
}

static int
dptf_temperature_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dptf_softc *sc = arg1;
	uint32_t raw;
	int value;

	sx_slock(&sc->lock);
	if (sc->suspended) {
		sx_sunlock(&sc->lock);
		return (EBUSY);
	}
	raw = bus_read_4(sc->mem, arg2);
	sx_sunlock(&sc->lock);
	if (raw == UINT32_MAX)
		return (ENXIO);
	if (arg2 == DPTF_TJMAX)
		raw >>= DPTF_TJMAX_SHIFT;
	value = (raw & DPTF_TEMP_MASK) * 10 + DPTF_ZERO_C_DK;
	return (sysctl_handle_int(oidp, &value, 0, req));
}

static int
dptf_mailbox_ready(struct dptf_softc *sc)
{
	uint32_t status;
	int i;

	for (i = 0; i < 100; i++) {
		status = bus_read_4(sc->mem, DPTF_MBOX_INTERFACE);
		if (status == UINT32_MAX)
			return (ENXIO);
		if ((status & DPTF_MBOX_BUSY) == 0)
			return (0);
		DELAY(1);
	}
	return (ETIMEDOUT);
}

static int
dptf_workload(struct dptf_softc *sc, bool write, unsigned int *hint)
{
	uint32_t data;
	int error;

	sx_assert(&sc->lock, SA_XLOCKED);
	if (sc->suspended)
		return (EBUSY);
	error = dptf_mailbox_ready(sc);
	if (error != 0)
		return (error);
	if (write) {
		data = *hint;
		if (data != 0)
			data |= DPTF_MBOX_HINT_VALID;
		bus_write_4(sc->mem, DPTF_MBOX_DATA, data);
	}
	bus_write_4(sc->mem, DPTF_MBOX_INTERFACE,
	    DPTF_MBOX_BUSY | (write ? DPTF_MBOX_HINT_WRITE : DPTF_MBOX_HINT_READ));
	error = dptf_mailbox_ready(sc);
	if (error != 0 || write)
		return (error);
	*hint = bus_read_4(sc->mem, DPTF_MBOX_DATA) & DPTF_MBOX_HINT_MASK;
	return (*hint < nitems(dptf_hints) ? 0 : EIO);
}

static int
dptf_workload_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dptf_softc *sc = arg1;
	char name[16];
	unsigned int hint;
	int error;

	sx_xlock(&sc->lock);
	error = dptf_workload(sc, false, &hint);
	sx_xunlock(&sc->lock);
	if (error != 0)
		return (error);
	strlcpy(name, dptf_hints[hint], sizeof(name));
	error = sysctl_handle_string(oidp, name, sizeof(name), req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	for (hint = 0; hint < nitems(dptf_hints); hint++)
		if (strcmp(name, dptf_hints[hint]) == 0)
			break;
	if (hint == nitems(dptf_hints))
		return (EINVAL);
	sx_xlock(&sc->lock);
	error = dptf_workload(sc, true, &hint);
	sx_xunlock(&sc->lock);
	return (error);
}

static void
dptf_notify(ACPI_HANDLE handle, UINT32 event, void *arg __unused)
{

	if (event == DPTF_NOTIFY_PPCC)
		acpi_UserNotify("DPTF", handle, event);
}

static int
dptf_probe(device_t dev)
{

	if (pci_get_vendor(dev) != DPTF_VENDOR_INTEL ||
	    pci_get_device(dev) != DPTF_DEVICE_RPL)
		return (ENXIO);
	device_set_desc(dev, "Intel Raptor Lake processor thermal participant");
	return (BUS_PROBE_DEFAULT);
}

static int
dptf_attach(device_t dev)
{
	struct dptf_softc *sc = device_get_softc(dev);
	struct sysctl_oid_list *children;
	char name[32];
	unsigned int i, j;
	int rid;

	rid = DPTF_BAR;
	sc->mem = bus_alloc_resource_any(dev, SYS_RES_MEMORY, &rid, RF_ACTIVE);
	if (sc->mem == NULL)
		return (ENXIO);
	if (rman_get_size(sc->mem) < DPTF_TJMAX + sizeof(uint32_t)) {
		bus_release_resource(dev, SYS_RES_MEMORY, rid, sc->mem);
		return (ENXIO);
	}

	sc->handle = acpi_get_handle(dev);
	sx_init(&sc->lock, "Intel DPTF");
	sysctl_ctx_init(&sc->ctx);
	children = SYSCTL_CHILDREN(device_get_sysctl_tree(dev));
	SYSCTL_ADD_PROC(&sc->ctx, children, OID_AUTO, "temperature",
	    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, sc, DPTF_PKG_TEMP,
	    dptf_temperature_sysctl, "IK", "Processor package temperature");
	SYSCTL_ADD_PROC(&sc->ctx, children, OID_AUTO, "tjmax",
	    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, sc, DPTF_TJMAX,
	    dptf_temperature_sysctl, "IK", "Maximum junction temperature");
	if (sc->handle != NULL) {
		sc->notify = ACPI_SUCCESS(AcpiInstallNotifyHandler(sc->handle,
		    ACPI_DEVICE_NOTIFY, dptf_notify, NULL));
		for (i = 0; i < DPTF_NLIMITS; i++) {
			for (j = 0; j < DPTF_NFIELDS; j++) {
				snprintf(name, sizeof(name), "power_limit_%u_%s",
				    i, dptf_limit_names[j]);
				SYSCTL_ADD_PROC(&sc->ctx, children, OID_AUTO,
				    name, CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE,
				    sc, i * DPTF_NFIELDS + j, dptf_limit_sysctl,
				    "QU", "Processor power capability");
			}
		}
	}
	SYSCTL_ADD_PROC(&sc->ctx, children, OID_AUTO, "workload",
	    CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_MPSAFE, sc, 0,
	    dptf_workload_sysctl, "A", "Processor workload hint");
	return (0);
}

static int
dptf_detach(device_t dev)
{
	struct dptf_softc *sc = device_get_softc(dev);
	int error;

	if (sc->notify) {
		if (ACPI_FAILURE(AcpiRemoveNotifyHandler(sc->handle,
		    ACPI_DEVICE_NOTIFY, dptf_notify)))
			return (EBUSY);
		sc->notify = false;
	}
	error = sysctl_ctx_free(&sc->ctx);
	if (error != 0)
		return (error);
	bus_release_resource(dev, SYS_RES_MEMORY, DPTF_BAR, sc->mem);
	sx_destroy(&sc->lock);
	return (0);
}

static int
dptf_suspend(device_t dev)
{
	struct dptf_softc *sc = device_get_softc(dev);

	sx_xlock(&sc->lock);
	sc->suspended = true;
	sx_xunlock(&sc->lock);
	return (0);
}

static int
dptf_resume(device_t dev)
{
	struct dptf_softc *sc = device_get_softc(dev);

	sx_xlock(&sc->lock);
	sc->suspended = false;
	sx_xunlock(&sc->lock);
	return (0);
}

static device_method_t dptf_methods[] = {
	DEVMETHOD(device_probe,		dptf_probe),
	DEVMETHOD(device_attach,	dptf_attach),
	DEVMETHOD(device_detach,	dptf_detach),
	DEVMETHOD(device_suspend,	dptf_suspend),
	DEVMETHOD(device_resume,	dptf_resume),
	DEVMETHOD_END
};

static driver_t dptf_driver = {
	"intel_dptf",
	dptf_methods,
	sizeof(struct dptf_softc)
};

DRIVER_MODULE(intel_dptf, pci, dptf_driver, NULL, NULL);
MODULE_DEPEND(intel_dptf, acpi, 1, 1, 1);
MODULE_VERSION(intel_dptf, 1);
MODULE_PNP_INFO("U16:vendor;U16:device", pci, intel_dptf, dptf_pci_ids,
    nitems(dptf_pci_ids));
