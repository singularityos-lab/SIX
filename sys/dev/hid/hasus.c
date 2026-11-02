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
 * Vendor hot keys of ASUS N-KEY keyboards.  The device reports each key as
 * a single code in report 0x5a and a zero code on release, and stays silent
 * until the vendor handshake has been written to the same report.
 */

#include <sys/param.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/systm.h>

#include <dev/evdev/evdev.h>
#include <dev/evdev/input.h>

#include <dev/hid/hid.h>
#include <dev/hid/hidbus.h>

#define	HASUS_REPORT_ID		0x5a
#define	HASUS_REPORT_SIZE	64
#define	HUP_ASUS_VENDOR		0xff31
#define	HUG_ASUS_KBD		0x0076
#define	USB_VENDOR_ASUS		0x0b05

static const struct {
	uint8_t code;
	uint16_t key;
} hasus_keys[] = {
	{ 0x10, KEY_BRIGHTNESSDOWN },
	{ 0x20, KEY_BRIGHTNESSUP },
	{ 0x35, KEY_DISPLAY_OFF },
	{ 0x38, KEY_PROG1 },
	{ 0x4e, KEY_FN_ESC },
	{ 0x6b, KEY_F21 },
	{ 0x6c, KEY_SLEEP },
	{ 0x7c, KEY_MICMUTE },
	{ 0x7e, KEY_EMOJI_PICKER },
	{ 0x82, KEY_CAMERA },
	{ 0x88, KEY_RFKILL },
	{ 0x8b, KEY_PROG1 },
	{ 0x99, KEY_FN_F5 },
	{ 0xb5, KEY_CALC },
	{ 0xc4, KEY_KBDILLUMUP },
	{ 0xc5, KEY_KBDILLUMDOWN },
};

static const struct hid_device_id hasus_devs[] = {
	{ HID_BUS(BUS_USB), HID_VENDOR(USB_VENDOR_ASUS),
	  HID_TLC(HUP_ASUS_VENDOR, HUG_ASUS_KBD) },
	{ HID_BUS(BUS_I2C), HID_VENDOR(USB_VENDOR_ASUS),
	  HID_TLC(HUP_ASUS_VENDOR, HUG_ASUS_KBD) },
};

struct hasus_softc {
	device_t dev;
	struct evdev_dev *evdev;
	uint16_t pressed;
};

static uint16_t
hasus_key(uint8_t code)
{
	size_t i;

	for (i = 0; i < nitems(hasus_keys); i++)
		if (hasus_keys[i].code == code)
			return (hasus_keys[i].key);
	return (KEY_RESERVED);
}

static void
hasus_intr(void *context, void *data, hid_size_t len)
{
	struct hasus_softc *sc = context;
	const uint8_t *buf = data;
	uint16_t key;

	if (len < 2 || buf[0] != HASUS_REPORT_ID)
		return;
	key = hasus_key(buf[1]);
	if (sc->pressed != KEY_RESERVED && sc->pressed != key) {
		evdev_push_key(sc->evdev, sc->pressed, 0);
		sc->pressed = KEY_RESERVED;
	}
	if (key != KEY_RESERVED && key != sc->pressed) {
		evdev_push_key(sc->evdev, key, 1);
		sc->pressed = key;
	}
	evdev_sync(sc->evdev);
}

static int
hasus_ev_open(struct evdev_dev *evdev)
{
	struct hasus_softc *sc = evdev_get_softc(evdev);

	return (hid_intr_start(sc->dev));
}

static int
hasus_ev_close(struct evdev_dev *evdev)
{
	struct hasus_softc *sc = evdev_get_softc(evdev);

	return (hid_intr_stop(sc->dev));
}

static const struct evdev_methods hasus_evdev_methods = {
	.ev_open = hasus_ev_open,
	.ev_close = hasus_ev_close,
};

static int
hasus_handshake(device_t dev)
{
	static const char magic[] = "ASUS Tech.Inc.";
	uint8_t buf[HASUS_REPORT_SIZE];

	memset(buf, 0, sizeof(buf));
	buf[0] = HASUS_REPORT_ID;
	memcpy(buf + 1, magic, sizeof(magic));
	return (hid_set_report(dev, buf, sizeof(buf), HID_FEATURE_REPORT,
	    HASUS_REPORT_ID));
}

static int
hasus_probe(device_t dev)
{
	int error;

	error = HIDBUS_LOOKUP_DRIVER_INFO(dev, hasus_devs);
	if (error != 0)
		return (error);
	hidbus_set_desc(dev, "ASUS hot keys");
	return (BUS_PROBE_DEFAULT);
}

static int
hasus_attach(device_t dev)
{
	struct hasus_softc *sc = device_get_softc(dev);
	const struct hid_device_info *hw = hid_get_device_info(dev);
	size_t i;
	int error;

	sc->dev = dev;
	sc->pressed = KEY_RESERVED;
	error = hasus_handshake(dev);
	if (error != 0)
		device_printf(dev, "handshake failed: %d\n", error);
	hidbus_set_intr(dev, hasus_intr, sc);
	sc->evdev = evdev_alloc();
	evdev_set_name(sc->evdev, device_get_desc(dev));
	evdev_set_phys(sc->evdev, device_get_nameunit(dev));
	evdev_set_id(sc->evdev, hw->idBus, hw->idVendor, hw->idProduct,
	    hw->idVersion);
	evdev_set_serial(sc->evdev, hw->serial);
	evdev_set_methods(sc->evdev, sc, &hasus_evdev_methods);
	evdev_support_event(sc->evdev, EV_SYN);
	evdev_support_event(sc->evdev, EV_KEY);
	for (i = 0; i < nitems(hasus_keys); i++)
		evdev_support_key(sc->evdev, hasus_keys[i].key);
	error = evdev_register(sc->evdev);
	if (error != 0)
		evdev_free(sc->evdev);
	return (error);
}

static int
hasus_detach(device_t dev)
{
	struct hasus_softc *sc = device_get_softc(dev);

	evdev_free(sc->evdev);
	return (0);
}

static device_method_t hasus_methods[] = {
	DEVMETHOD(device_probe,		hasus_probe),
	DEVMETHOD(device_attach,	hasus_attach),
	DEVMETHOD(device_detach,	hasus_detach),
	DEVMETHOD_END
};

static driver_t hasus_driver = {
	"hasus",
	hasus_methods,
	sizeof(struct hasus_softc),
};

DRIVER_MODULE(hasus, hidbus, hasus_driver, NULL, NULL);
MODULE_DEPEND(hasus, hidbus, 1, 1, 1);
MODULE_DEPEND(hasus, hid, 1, 1, 1);
MODULE_DEPEND(hasus, evdev, 1, 1, 1);
MODULE_VERSION(hasus, 1);
HID_PNP_INFO(hasus_devs);
