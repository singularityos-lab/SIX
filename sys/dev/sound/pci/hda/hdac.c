/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2006 Stephane E. Potvin <sepotvin@videotron.ca>
 * Copyright (c) 2006 Ariff Abdullah <ariff@FreeBSD.org>
 * Copyright (c) 2008-2012 Alexander Motin <mav@FreeBSD.org>
 * All rights reserved.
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
 * Intel High Definition Audio (Controller) driver for FreeBSD.
 */

#ifdef HAVE_KERNEL_OPTION_HEADERS
#include "opt_acpi.h"
#include "opt_snd.h"
#endif

#include <dev/sound/pcm/sound.h>
#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>

#include <sys/ctype.h>
#include <sys/endian.h>
#include <sys/eventhandler.h>
#include <sys/firmware.h>
#include <sys/sx.h>
#include <sys/taskqueue.h>

#ifdef DEV_ACPI
#include <contrib/dev/acpica/include/acpi.h>
#endif

#include <dev/sound/pci/hda/hdac_private.h>
#include <dev/sound/pci/hda/hdac_reg.h>
#include <dev/sound/pci/hda/hda_reg.h>
#include <dev/sound/pci/hda/hdac.h>

#define HDA_DRV_TEST_REV	"20120126_0002"

#define hdac_lock(sc)		mtx_lock(&(sc)->lock)
#define hdac_unlock(sc)		mtx_unlock(&(sc)->lock)
#define hdac_lockassert(sc)	mtx_assert(&(sc)->lock, MA_OWNED)

#define HDAC_QUIRK_64BIT	(1 << 0)
#define HDAC_QUIRK_DMAPOS	(1 << 1)
#define HDAC_QUIRK_MSI		(1 << 2)

static const struct {
	const char *key;
	uint32_t value;
} hdac_quirks_tab[] = {
	{ "64bit", HDAC_QUIRK_64BIT },
	{ "dmapos", HDAC_QUIRK_DMAPOS },
	{ "msi", HDAC_QUIRK_MSI },
};

MALLOC_DEFINE(M_HDAC, "hdac", "HDA Controller");

static const struct {
	uint32_t	model;
	const char	*desc;
	char		quirks_on;
	char		quirks_off;
} hdac_devices[] = {
	{ HDA_INTEL_OAK,     "Intel Oaktrail",	0, 0 },
	{ HDA_INTEL_CMLKLP,  "Intel Comet Lake-LP",	0, 0 },
	{ HDA_INTEL_CMLKH,   "Intel Comet Lake-H",	0, 0 },
	{ HDA_INTEL_BAY,     "Intel BayTrail",	0, 0 },
	{ HDA_INTEL_HSW1,    "Intel Haswell",	0, 0 },
	{ HDA_INTEL_HSW2,    "Intel Haswell",	0, 0 },
	{ HDA_INTEL_HSW3,    "Intel Haswell",	0, 0 },
	{ HDA_INTEL_BDW1,    "Intel Broadwell",	0, 0 },
	{ HDA_INTEL_BDW2,    "Intel Broadwell",	0, 0 },
	{ HDA_INTEL_BXTNT,   "Intel Broxton-T",	0, 0 },
	{ HDA_INTEL_CPT,     "Intel Cougar Point",	0, 0 },
	{ HDA_INTEL_PATSBURG,"Intel Patsburg",  0, 0 },
	{ HDA_INTEL_PPT1,    "Intel Panther Point",	0, 0 },
	{ HDA_INTEL_BR,      "Intel Braswell",	0, 0 },
	{ HDA_INTEL_LPT1,    "Intel Lynx Point",	0, 0 },
	{ HDA_INTEL_LPT2,    "Intel Lynx Point",	0, 0 },
	{ HDA_INTEL_WCPT,    "Intel Wildcat Point",	0, 0 },
	{ HDA_INTEL_WELLS1,  "Intel Wellsburg",	0, 0 },
	{ HDA_INTEL_WELLS2,  "Intel Wellsburg",	0, 0 },
	{ HDA_INTEL_LPTLP1,  "Intel Lynx Point-LP",	0, 0 },
	{ HDA_INTEL_LPTLP2,  "Intel Lynx Point-LP",	0, 0 },
	{ HDA_INTEL_SRPTLP,  "Intel Sunrise Point-LP",	0, 0 },
	{ HDA_INTEL_KBLKLP,  "Intel Kaby Lake-LP",	0, 0 },
	{ HDA_INTEL_SRPT,    "Intel Sunrise Point",	0, 0 },
	{ HDA_INTEL_KBLK,    "Intel Kaby Lake",	0, 0 },
	{ HDA_INTEL_KBLKH,   "Intel Kaby Lake-H",	0, 0 },
	{ HDA_INTEL_CFLK,    "Intel Coffee Lake",	0, 0 },
	{ HDA_INTEL_CMLKS,   "Intel Comet Lake-S",	0, 0 },
	{ HDA_INTEL_CNLK,    "Intel Cannon Lake",	0, 0 },
	{ HDA_INTEL_ICLK,    "Intel Ice Lake",		0, 0 },
	{ HDA_INTEL_TGLK,    "Intel Tiger Lake",	0, 0 },
	{ HDA_INTEL_TGLKH,   "Intel Tiger Lake-H",	0, 0 },
	{ HDA_INTEL_GMLK,    "Intel Gemini Lake",	0, 0 },
	{ HDA_INTEL_ALLK,    "Intel Alder Lake",	0, 0 },
	{ HDA_INTEL_ALLKM,   "Intel Alder Lake-M",	0, 0 },
	{ HDA_INTEL_ALLKN,   "Intel Alder Lake-N",	0, 0 },
	{ HDA_INTEL_ALLKP1,  "Intel Alder Lake-P",	0, 0 },
	{ HDA_INTEL_ALLKP2,  "Intel Alder Lake-P",	0, 0 },
	{ HDA_INTEL_ALLKPS,  "Intel Alder Lake-PS",	0, 0 },
	{ HDA_INTEL_RPTLK1,  "Intel Raptor Lake-P",	0, 0 },
	{ HDA_INTEL_RPTLK2,  "Intel Raptor Lake-P",	0, 0 },
	{ HDA_INTEL_RPTLK3,  "Intel Raptor Lake-S",	0, 0 },
	{ HDA_INTEL_MTL,     "Intel Meteor Lake-P",	0, 0 },
	{ HDA_INTEL_ARLS,    "Intel Arrow Lake-S",	0, 0 },
	{ HDA_INTEL_ARL,     "Intel Arrow Lake",	0, 0 },
	{ HDA_INTEL_LNLP,    "Intel Lunar Lake-P",	0, 0 },
{ HDA_INTEL_ADLS,    "Intel Alder Lake-S",	0, 0 },
{ HDA_INTEL_ADLP,    "Intel Alder Lake-P",	0, 0 },
{ HDA_INTEL_ADLPS,    "Intel Alder Lake-PS",	0, 0 },
{ HDA_INTEL_ADLM,    "Intel Alder Lake-M",	0, 0 },
{ HDA_INTEL_ADLPX,    "Intel Alder Lake-PX",	0, 0 },
{ HDA_INTEL_ADLN,    "Intel Alder Lake-N",	0, 0 },
{ HDA_INTEL_RPLS,    "Intel Raptor Lake-S",	0, 0 },
{ HDA_INTEL_RPLP,    "Intel Raptor Lake-P",	0, 0 },
{ HDA_INTEL_RPLP2,    "Intel Raptor Lake-P",	0, 0 },
{ HDA_INTEL_RPLM,    "Intel Raptor Lake-M",	0, 0 },
{ HDA_INTEL_RPLPX,    "Intel Raptor Lake-PX",	0, 0 },
{ HDA_INTEL_JSLK,    "Intel Jasper Lake",	0, 0 },
{ HDA_INTEL_EHL,    "Intel Elkhart Lake",	0, 0 },
{ HDA_INTEL_PTL,    "Intel Panther Lake",	0, 0 },
{ HDA_INTEL_PTLH,    "Intel Panther Lake-H",	0, 0 },
	{ HDA_INTEL_82801F,  "Intel 82801F",	0, 0 },
	{ HDA_INTEL_63XXESB, "Intel 631x/632xESB",	0, 0 },
	{ HDA_INTEL_82801G,  "Intel 82801G",	0, 0 },
	{ HDA_INTEL_82801H,  "Intel 82801H",	0, 0 },
	{ HDA_INTEL_82801I,  "Intel 82801I",	0, 0 },
	{ HDA_INTEL_JLK,     "Intel Jasper Lake",	0, 0 },
	{ HDA_INTEL_82801JI, "Intel 82801JI",	0, 0 },
	{ HDA_INTEL_82801JD, "Intel 82801JD",	0, 0 },
	{ HDA_INTEL_PCH,     "Intel Ibex Peak",	0, 0 },
	{ HDA_INTEL_PCH2,    "Intel Ibex Peak",	0, 0 },
	{ HDA_INTEL_ELLK,    "Intel Elkhart Lake",	0, 0 },
	{ HDA_INTEL_ELLK2,   "Intel Elkhart Lake",	0, 0 },
	{ HDA_INTEL_JLK2,    "Intel Jasper Lake",	0, 0 },
	{ HDA_INTEL_BXTNP,   "Intel Broxton-P",	0, 0 },
	{ HDA_INTEL_SCH,     "Intel SCH",	0, 0 },
	{ HDA_NVIDIA_MCP51,  "NVIDIA MCP51",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_MCP55,  "NVIDIA MCP55",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_MCP61_1, "NVIDIA MCP61",	0, 0 },
	{ HDA_NVIDIA_MCP61_2, "NVIDIA MCP61",	0, 0 },
	{ HDA_NVIDIA_MCP65_1, "NVIDIA MCP65",	0, 0 },
	{ HDA_NVIDIA_MCP65_2, "NVIDIA MCP65",	0, 0 },
	{ HDA_NVIDIA_MCP67_1, "NVIDIA MCP67",	0, 0 },
	{ HDA_NVIDIA_MCP67_2, "NVIDIA MCP67",	0, 0 },
	{ HDA_NVIDIA_MCP73_1, "NVIDIA MCP73",	0, 0 },
	{ HDA_NVIDIA_MCP73_2, "NVIDIA MCP73",	0, 0 },
	{ HDA_NVIDIA_MCP78_1, "NVIDIA MCP78",	0, HDAC_QUIRK_64BIT },
	{ HDA_NVIDIA_MCP78_2, "NVIDIA MCP78",	0, HDAC_QUIRK_64BIT },
	{ HDA_NVIDIA_MCP78_3, "NVIDIA MCP78",	0, HDAC_QUIRK_64BIT },
	{ HDA_NVIDIA_MCP78_4, "NVIDIA MCP78",	0, HDAC_QUIRK_64BIT },
	{ HDA_NVIDIA_MCP79_1, "NVIDIA MCP79",	0, 0 },
	{ HDA_NVIDIA_MCP79_2, "NVIDIA MCP79",	0, 0 },
	{ HDA_NVIDIA_MCP79_3, "NVIDIA MCP79",	0, 0 },
	{ HDA_NVIDIA_MCP79_4, "NVIDIA MCP79",	0, 0 },
	{ HDA_NVIDIA_MCP89_1, "NVIDIA MCP89",	0, 0 },
	{ HDA_NVIDIA_MCP89_2, "NVIDIA MCP89",	0, 0 },
	{ HDA_NVIDIA_MCP89_3, "NVIDIA MCP89",	0, 0 },
	{ HDA_NVIDIA_MCP89_4, "NVIDIA MCP89",	0, 0 },
	{ HDA_NVIDIA_0BE2,   "NVIDIA (0x0be2)",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_0BE3,   "NVIDIA (0x0be3)",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_0BE4,   "NVIDIA (0x0be4)",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_GT100,  "NVIDIA GT100",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_GT104,  "NVIDIA GT104",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_GT106,  "NVIDIA GT106",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_GT108,  "NVIDIA GT108",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_GT116,  "NVIDIA GT116",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_GF119,  "NVIDIA GF119",	0, 0 },
	{ HDA_NVIDIA_GF110_1, "NVIDIA GF110",	0, HDAC_QUIRK_MSI },
	{ HDA_NVIDIA_GF110_2, "NVIDIA GF110",	0, HDAC_QUIRK_MSI },
	{ HDA_ATI_SB450,     "ATI SB450",	0, 0 },
	{ HDA_ATI_SB600,     "ATI SB600",	0, 0 },
	{ HDA_ATI_RS600,     "ATI RS600",	0, 0 },
	{ HDA_ATI_RS690,     "ATI RS690",	0, 0 },
	{ HDA_ATI_RS780,     "ATI RS780",	0, 0 },
	{ HDA_ATI_RS880,     "ATI RS880",	0, 0 },
	{ HDA_ATI_R600,      "ATI R600",	0, 0 },
	{ HDA_ATI_RV610,     "ATI RV610",	0, 0 },
	{ HDA_ATI_RV620,     "ATI RV620",	0, 0 },
	{ HDA_ATI_RV630,     "ATI RV630",	0, 0 },
	{ HDA_ATI_RV635,     "ATI RV635",	0, 0 },
	{ HDA_ATI_RV710,     "ATI RV710",	0, 0 },
	{ HDA_ATI_RV730,     "ATI RV730",	0, 0 },
	{ HDA_ATI_RV740,     "ATI RV740",	0, 0 },
	{ HDA_ATI_RV770,     "ATI RV770",	0, 0 },
	{ HDA_ATI_RV810,     "ATI RV810",	0, 0 },
	{ HDA_ATI_RV830,     "ATI RV830",	0, 0 },
	{ HDA_ATI_RV840,     "ATI RV840",	0, 0 },
	{ HDA_ATI_RV870,     "ATI RV870",	0, 0 },
	{ HDA_ATI_RV910,     "ATI RV910",	0, 0 },
	{ HDA_ATI_RV930,     "ATI RV930",	0, 0 },
	{ HDA_ATI_RV940,     "ATI RV940",	0, 0 },
	{ HDA_ATI_RV970,     "ATI RV970",	0, 0 },
	{ HDA_ATI_R1000,     "ATI R1000",	0, 0 },
	{ HDA_ATI_OLAND,     "ATI Oland",	0, 0 },
	{ HDA_ATI_KABINI,    "ATI Kabini",	0, 0 },
	{ HDA_ATI_TRINITY,   "ATI Trinity",	0, 0 },
	{ HDA_AMD_X370,      "AMD X370",	0, 0 },
	{ HDA_AMD_X570,      "AMD X570",	0, 0 },
	{ HDA_AMD_STONEY,    "AMD Stoney",	0, 0 },
	{ HDA_AMD_RAVEN,     "AMD Raven",	0, 0 },
	{ HDA_AMD_HUDSON2,   "AMD Hudson-2",	0, 0 },
	{ HDA_RDC_M3010,     "RDC M3010",	0, 0 },
	{ HDA_VIA_VT82XX,    "VIA VT8251/8237A",0, 0 },
	{ HDA_VMWARE,        "VMware",		0, 0 },
	{ HDA_SIS_966,       "SiS 966/968",	0, 0 },
	{ HDA_ULI_M5461,     "ULI M5461",	0, 0 },
	{ HDA_CREATIVE_SB1570,	"Creative SB Audigy FX", 0, HDAC_QUIRK_64BIT },
	/* Unknown */
	{ HDA_INTEL_ALL,  "Intel",		0, 0 },
	{ HDA_NVIDIA_ALL, "NVIDIA",		0, 0 },
	{ HDA_ATI_ALL,    "ATI",		0, 0 },
	{ HDA_AMD_ALL,    "AMD",		0, 0 },
	{ HDA_CREATIVE_ALL,    "Creative",	0, 0 },
	{ HDA_VIA_ALL,    "VIA",		0, 0 },
	{ HDA_VMWARE_ALL, "VMware",		0, 0 },
	{ HDA_SIS_ALL,    "SiS",		0, 0 },
	{ HDA_ULI_ALL,    "ULI",		0, 0 },
};

static const struct {
	uint16_t vendor;
	uint8_t reg;
	uint8_t mask;
	uint8_t enable;
} hdac_pcie_snoop[] = {
	{  INTEL_VENDORID, 0x00, 0x00, 0x00 },
	{    ATI_VENDORID, 0x42, 0xf8, 0x02 },
	{    AMD_VENDORID, 0x42, 0xf8, 0x02 },
	{ NVIDIA_VENDORID, 0x4e, 0xf0, 0x0f },
};

/****************************************************************************
 * Function prototypes
 ****************************************************************************/
static void	hdac_intr_handler(void *);
static int	hdac_reset(struct hdac_softc *, bool);
static int	hdac_get_capabilities(struct hdac_softc *);
static void	hdac_dma_cb(void *, bus_dma_segment_t *, int, int);
static int	hdac_dma_alloc(struct hdac_softc *,
					struct hdac_dma *, bus_size_t);
static void	hdac_dma_free(struct hdac_softc *, struct hdac_dma *);
static int	hdac_mem_alloc(struct hdac_softc *);
static void	hdac_mem_free(struct hdac_softc *);
static int	hdac_irq_alloc(struct hdac_softc *);
static void	hdac_irq_free(struct hdac_softc *);
static void	hdac_corb_init(struct hdac_softc *);
static void	hdac_rirb_init(struct hdac_softc *);
static void	hdac_corb_start(struct hdac_softc *);
static void	hdac_rirb_start(struct hdac_softc *);

static void	hdac_attach2(void *);

static uint32_t	hdac_send_command(struct hdac_softc *, nid_t, uint32_t);

static int	hdac_probe(device_t);
static int	hdac_attach(device_t);
static int	hdac_detach(device_t);
static int	hdac_suspend(device_t);
static int	hdac_resume(device_t);

static int	hdac_rirb_flush(struct hdac_softc *sc);
static int	hdac_unsolq_flush(struct hdac_softc *sc);

/* This function surely going to make its way into upper level someday. */
static void
hdac_config_fetch(struct hdac_softc *sc, uint32_t *on, uint32_t *off)
{
	const char *res = NULL;
	int i = 0, j, k, len, inv;

	if (resource_string_value(device_get_name(sc->dev),
	    device_get_unit(sc->dev), "config", &res) != 0)
		return;
	if (!(res != NULL && strlen(res) > 0))
		return;
	HDA_BOOTVERBOSE(
		device_printf(sc->dev, "Config options:");
	);
	for (;;) {
		while (res[i] != '\0' &&
		    (res[i] == ',' || isspace(res[i]) != 0))
			i++;
		if (res[i] == '\0') {
			HDA_BOOTVERBOSE(
				printf("\n");
			);
			return;
		}
		j = i;
		while (res[j] != '\0' &&
		    !(res[j] == ',' || isspace(res[j]) != 0))
			j++;
		len = j - i;
		if (len > 2 && strncmp(res + i, "no", 2) == 0)
			inv = 2;
		else
			inv = 0;
		for (k = 0; len > inv && k < nitems(hdac_quirks_tab); k++) {
			if (strncmp(res + i + inv,
			    hdac_quirks_tab[k].key, len - inv) != 0)
				continue;
			if (len - inv != strlen(hdac_quirks_tab[k].key))
				continue;
			HDA_BOOTVERBOSE(
				printf(" %s%s", (inv != 0) ? "no" : "",
				    hdac_quirks_tab[k].key);
			);
			if (inv == 0) {
				*on |= hdac_quirks_tab[k].value;
				*off &= ~hdac_quirks_tab[k].value;
			} else if (inv != 0) {
				*off |= hdac_quirks_tab[k].value;
				*on &= ~hdac_quirks_tab[k].value;
			}
			break;
		}
		i = j;
	}
}

static void
hdac_one_intr(struct hdac_softc *sc, uint32_t intsts)
{
	device_t dev;
	uint8_t rirbsts;
	int i;

	/* Was this a controller interrupt? */
	if (intsts & HDAC_INTSTS_CIS) {
		/*
		 * Placeholder: if we ever enable any bits in HDAC_WAKEEN, then
		 * we will need to check and clear HDAC_STATESTS.
		 * That event is used to report codec status changes such as
		 * a reset or a wake-up event.
		 */
		/*
		 * Placeholder: if we ever enable HDAC_CORBCTL_CMEIE, then we
		 * will need to check and clear HDAC_CORBSTS_CMEI in
		 * HDAC_CORBSTS.
		 * That event is used to report CORB memory errors.
		 */
		/*
		 * Placeholder: if we ever enable HDAC_RIRBCTL_RIRBOIC, then we
		 * will need to check and clear HDAC_RIRBSTS_RIRBOIS in
		 * HDAC_RIRBSTS.
		 * That event is used to report response FIFO overruns.
		 */

		/* Get as many responses that we can */
		rirbsts = HDAC_READ_1(&sc->mem, HDAC_RIRBSTS);
		while (rirbsts & HDAC_RIRBSTS_RINTFL) {
			HDAC_WRITE_1(&sc->mem,
			    HDAC_RIRBSTS, HDAC_RIRBSTS_RINTFL);
			hdac_rirb_flush(sc);
			rirbsts = HDAC_READ_1(&sc->mem, HDAC_RIRBSTS);
		}
		if (sc->unsolq_rp != sc->unsolq_wp)
			taskqueue_enqueue(taskqueue_thread, &sc->unsolq_task);
	}

	if (intsts & HDAC_INTSTS_SIS_MASK) {
		for (i = 0; i < sc->num_ss; i++) {
			if ((intsts & (1 << i)) == 0)
				continue;
			HDAC_WRITE_1(&sc->mem, (i << 5) + HDAC_SDSTS,
			    HDAC_SDSTS_DESE | HDAC_SDSTS_FIFOE | HDAC_SDSTS_BCIS);
			if ((dev = sc->streams[i].dev) != NULL) {
				HDAC_STREAM_INTR(dev,
				    sc->streams[i].dir, sc->streams[i].stream);
			}
		}
	}
}

/****************************************************************************
 * void hdac_intr_handler(void *)
 *
 * Interrupt handler. Processes interrupts received from the hdac.
 ****************************************************************************/
static void
hdac_intr_handler(void *context)
{
	struct hdac_softc *sc;
	uint32_t intsts;

	sc = (struct hdac_softc *)context;

	/*
	 * Loop until HDAC_INTSTS_GIS gets clear.
	 * It is plausible that hardware interrupts a host only when GIS goes
	 * from zero to one.  GIS is formed by OR-ing multiple hardware
	 * statuses, so it's possible that a previously cleared status gets set
	 * again while another status has not been cleared yet.  Thus, there
	 * will be no new interrupt as GIS always stayed set.  If we don't
	 * re-examine GIS then we can leave it set and never get an interrupt
	 * again.
	 */
	hdac_lock(sc);
	intsts = HDAC_READ_4(&sc->mem, HDAC_INTSTS);
	while (intsts != 0xffffffff && (intsts & HDAC_INTSTS_GIS) != 0) {
		hdac_one_intr(sc, intsts);
		intsts = HDAC_READ_4(&sc->mem, HDAC_INTSTS);
	}
	hdac_unlock(sc);
}

static void
hdac_poll_callback(void *arg)
{
	struct hdac_softc *sc = arg;

	if (sc == NULL)
		return;

	hdac_lock(sc);
	if (sc->polling == 0) {
		hdac_unlock(sc);
		return;
	}
	callout_reset(&sc->poll_callout, sc->poll_ival, hdac_poll_callback, sc);
	hdac_unlock(sc);

	hdac_intr_handler(sc);
}

/****************************************************************************
 * int hdac_reset(hdac_softc *, bool)
 *
 * Reset the hdac to a quiescent and known state.
 ****************************************************************************/
static int
hdac_reset(struct hdac_softc *sc, bool wakeup)
{
	uint32_t gctl;
	int count, i;

	/*
	 * Stop all Streams DMA engine
	 */
	for (i = 0; i < sc->num_iss; i++)
		HDAC_WRITE_4(&sc->mem, HDAC_ISDCTL(sc, i), 0x0);
	for (i = 0; i < sc->num_oss; i++)
		HDAC_WRITE_4(&sc->mem, HDAC_OSDCTL(sc, i), 0x0);
	for (i = 0; i < sc->num_bss; i++)
		HDAC_WRITE_4(&sc->mem, HDAC_BSDCTL(sc, i), 0x0);

	/*
	 * Stop Control DMA engines.
	 */
	HDAC_WRITE_1(&sc->mem, HDAC_CORBCTL, 0x0);
	HDAC_WRITE_1(&sc->mem, HDAC_RIRBCTL, 0x0);

	/*
	 * Reset DMA position buffer.
	 */
	HDAC_WRITE_4(&sc->mem, HDAC_DPIBLBASE, 0x0);
	HDAC_WRITE_4(&sc->mem, HDAC_DPIBUBASE, 0x0);

	/*
	 * Reset the controller. The reset must remain asserted for
	 * a minimum of 100us.
	 */
	gctl = HDAC_READ_4(&sc->mem, HDAC_GCTL);
	HDAC_WRITE_4(&sc->mem, HDAC_GCTL, gctl & ~HDAC_GCTL_CRST);
	count = 10000;
	do {
		gctl = HDAC_READ_4(&sc->mem, HDAC_GCTL);
		if (!(gctl & HDAC_GCTL_CRST))
			break;
		DELAY(10);
	} while (--count);
	if (gctl & HDAC_GCTL_CRST) {
		device_printf(sc->dev, "Unable to put hdac in reset\n");
		return (ENXIO);
	}

	/* If wakeup is not requested - leave the controller in reset state. */
	if (!wakeup)
		return (0);

	DELAY(100);
	gctl = HDAC_READ_4(&sc->mem, HDAC_GCTL);
	HDAC_WRITE_4(&sc->mem, HDAC_GCTL, gctl | HDAC_GCTL_CRST);
	count = 10000;
	do {
		gctl = HDAC_READ_4(&sc->mem, HDAC_GCTL);
		if (gctl & HDAC_GCTL_CRST)
			break;
		DELAY(10);
	} while (--count);
	if (!(gctl & HDAC_GCTL_CRST)) {
		device_printf(sc->dev, "Device stuck in reset\n");
		return (ENXIO);
	}

	/*
	 * Wait for codecs to finish their own reset sequence. The delay here
	 * must be at least 521us (HDA 1.0a section 4.3 Codec Discovery).
	 */
	DELAY(1000);

	return (0);
}

/****************************************************************************
 * int hdac_get_capabilities(struct hdac_softc *);
 *
 * Retreive the general capabilities of the hdac;
 *	Number of Input Streams
 *	Number of Output Streams
 *	Number of bidirectional Streams
 *	64bit ready
 *	CORB and RIRB sizes
 ****************************************************************************/
static int
hdac_get_capabilities(struct hdac_softc *sc)
{
	uint16_t gcap;
	uint8_t corbsize, rirbsize;

	gcap = HDAC_READ_2(&sc->mem, HDAC_GCAP);
	sc->num_iss = HDAC_GCAP_ISS(gcap);
	sc->num_oss = HDAC_GCAP_OSS(gcap);
	sc->num_bss = HDAC_GCAP_BSS(gcap);
	sc->num_ss = sc->num_iss + sc->num_oss + sc->num_bss;
	sc->num_sdo = HDAC_GCAP_NSDO(gcap);
	sc->support_64bit = (gcap & HDAC_GCAP_64OK) != 0;
	if (sc->quirks_on & HDAC_QUIRK_64BIT)
		sc->support_64bit = 1;
	else if (sc->quirks_off & HDAC_QUIRK_64BIT)
		sc->support_64bit = 0;

	corbsize = HDAC_READ_1(&sc->mem, HDAC_CORBSIZE);
	if ((corbsize & HDAC_CORBSIZE_CORBSZCAP_256) ==
	    HDAC_CORBSIZE_CORBSZCAP_256)
		sc->corb_size = 256;
	else if ((corbsize & HDAC_CORBSIZE_CORBSZCAP_16) ==
	    HDAC_CORBSIZE_CORBSZCAP_16)
		sc->corb_size = 16;
	else if ((corbsize & HDAC_CORBSIZE_CORBSZCAP_2) ==
	    HDAC_CORBSIZE_CORBSZCAP_2)
		sc->corb_size = 2;
	else {
		device_printf(sc->dev, "%s: Hardware reports invalid corb size "
		    "(%x), defaulting to 256\n",
		    __func__, corbsize);
		sc->corb_size = 256;
		corbsize = HDAC_CORBSIZE_CORBSIZE(HDAC_CORBSIZE_CORBSIZE_256);
		HDAC_WRITE_1(&sc->mem, HDAC_CORBSIZE, corbsize);
	}

	rirbsize = HDAC_READ_1(&sc->mem, HDAC_RIRBSIZE);
	if ((rirbsize & HDAC_RIRBSIZE_RIRBSZCAP_256) ==
	    HDAC_RIRBSIZE_RIRBSZCAP_256)
		sc->rirb_size = 256;
	else if ((rirbsize & HDAC_RIRBSIZE_RIRBSZCAP_16) ==
	    HDAC_RIRBSIZE_RIRBSZCAP_16)
		sc->rirb_size = 16;
	else if ((rirbsize & HDAC_RIRBSIZE_RIRBSZCAP_2) ==
	    HDAC_RIRBSIZE_RIRBSZCAP_2)
		sc->rirb_size = 2;
	else {
		device_printf(sc->dev, "%s: Hardware reports invalid rirb size "
		    "(%x), defaulting to 256\n",
		    __func__, rirbsize);
		sc->rirb_size = 256;
		rirbsize = HDAC_RIRBSIZE_RIRBSIZE(HDAC_RIRBSIZE_RIRBSIZE_256);
		HDAC_WRITE_1(&sc->mem, HDAC_RIRBSIZE, rirbsize);
	}

	HDA_BOOTVERBOSE(
		device_printf(sc->dev, "Caps: OSS %d, ISS %d, BSS %d, "
		    "NSDO %d%s, CORB %d, RIRB %d\n",
		    sc->num_oss, sc->num_iss, sc->num_bss, 1 << sc->num_sdo,
		    sc->support_64bit ? ", 64bit" : "",
		    sc->corb_size, sc->rirb_size);
	);

	return (0);
}

/****************************************************************************
 * void hdac_dma_cb
 *
 * This function is called by bus_dmamap_load when the mapping has been
 * established. We just record the physical address of the mapping into
 * the struct hdac_dma passed in.
 ****************************************************************************/
static void
hdac_dma_cb(void *callback_arg, bus_dma_segment_t *segs, int nseg, int error)
{
	struct hdac_dma *dma;

	if (error == 0) {
		dma = (struct hdac_dma *)callback_arg;
		dma->dma_paddr = segs[0].ds_addr;
	}
}

/****************************************************************************
 * int hdac_dma_alloc
 *
 * This function allocate and setup a dma region (struct hdac_dma).
 * It must be freed by a corresponding hdac_dma_free.
 ****************************************************************************/
static int
hdac_dma_alloc_aligned(struct hdac_softc *sc, struct hdac_dma *dma,
    bus_size_t size, bus_size_t alignment, bus_addr_t lowaddr)
{
	bus_size_t roundsz;
	int result;

	roundsz = roundup2(size, alignment);
	bzero(dma, sizeof(*dma));

	/*
	 * Create a DMA tag
	 */
	result = bus_dma_tag_create(
	    bus_get_dma_tag(sc->dev),		/* parent */
	    alignment,				/* alignment */
	    0,					/* boundary */
	    lowaddr,				/* lowaddr */
	    BUS_SPACE_MAXADDR,			/* highaddr */
	    NULL,				/* filtfunc */
	    NULL,				/* fistfuncarg */
	    roundsz,				/* maxsize */
	    1,					/* nsegments */
	    roundsz,				/* maxsegsz */
	    0,					/* flags */
	    NULL,				/* lockfunc */
	    NULL,				/* lockfuncarg */
	    &dma->dma_tag);			/* dmat */
	if (result != 0) {
		device_printf(sc->dev, "%s: bus_dma_tag_create failed (%d)\n",
		    __func__, result);
		goto hdac_dma_alloc_fail;
	}

	/*
	 * Allocate DMA memory
	 */
	result = bus_dmamem_alloc(dma->dma_tag, (void **)&dma->dma_vaddr,
	    BUS_DMA_NOWAIT | BUS_DMA_ZERO |
	    ((sc->flags & HDAC_F_DMA_NOCACHE) ? BUS_DMA_NOCACHE :
	     BUS_DMA_COHERENT),
	    &dma->dma_map);
	if (result != 0) {
		device_printf(sc->dev, "%s: bus_dmamem_alloc failed (%d)\n",
		    __func__, result);
		goto hdac_dma_alloc_fail;
	}

	dma->dma_size = roundsz;

	/*
	 * Map the memory
	 */
	result = bus_dmamap_load(dma->dma_tag, dma->dma_map,
	    (void *)dma->dma_vaddr, roundsz, hdac_dma_cb, (void *)dma, 0);
	if (result != 0 || dma->dma_paddr == 0) {
		if (result == 0)
			result = ENOMEM;
		device_printf(sc->dev, "%s: bus_dmamem_load failed (%d)\n",
		    __func__, result);
		goto hdac_dma_alloc_fail;
	}

	HDA_BOOTHVERBOSE(
		device_printf(sc->dev, "%s: size=%ju -> roundsz=%ju\n",
		    __func__, (uintmax_t)size, (uintmax_t)roundsz);
	);

	return (0);

hdac_dma_alloc_fail:
	hdac_dma_free(sc, dma);

	return (result);
}

static int
hdac_dma_alloc(struct hdac_softc *sc, struct hdac_dma *dma, bus_size_t size)
{

	return (hdac_dma_alloc_aligned(sc, dma, size, HDA_DMA_ALIGNMENT,
	    sc->support_64bit ? BUS_SPACE_MAXADDR : BUS_SPACE_MAXADDR_32BIT));
}

/****************************************************************************
 * void hdac_dma_free(struct hdac_softc *, struct hdac_dma *)
 *
 * Free a struct hdac_dma that has been previously allocated via the
 * hdac_dma_alloc function.
 ****************************************************************************/
static void
hdac_dma_free(struct hdac_softc *sc, struct hdac_dma *dma)
{
	if (dma->dma_paddr != 0) {
		/* Flush caches */
		bus_dmamap_sync(dma->dma_tag, dma->dma_map,
		    BUS_DMASYNC_POSTREAD | BUS_DMASYNC_POSTWRITE);
		bus_dmamap_unload(dma->dma_tag, dma->dma_map);
		dma->dma_paddr = 0;
	}
	if (dma->dma_vaddr != NULL) {
		bus_dmamem_free(dma->dma_tag, dma->dma_vaddr, dma->dma_map);
		dma->dma_vaddr = NULL;
	}
	if (dma->dma_tag != NULL) {
		bus_dma_tag_destroy(dma->dma_tag);
		dma->dma_tag = NULL;
	}
	dma->dma_size = 0;
}

/****************************************************************************
 * int hdac_mem_alloc(struct hdac_softc *)
 *
 * Allocate all the bus resources necessary to speak with the physical
 * controller.
 ****************************************************************************/
static int
hdac_mem_alloc(struct hdac_softc *sc)
{
	struct hdac_mem *mem;

	mem = &sc->mem;
	mem->mem_rid = PCIR_BAR(0);
	mem->mem_res = bus_alloc_resource_any(sc->dev, SYS_RES_MEMORY,
	    &mem->mem_rid, RF_ACTIVE);
	if (mem->mem_res == NULL) {
		device_printf(sc->dev,
		    "%s: Unable to allocate memory resource\n", __func__);
		return (ENOMEM);
	}
	mem->mem_tag = rman_get_bustag(mem->mem_res);
	mem->mem_handle = rman_get_bushandle(mem->mem_res);

	return (0);
}

/****************************************************************************
 * void hdac_mem_free(struct hdac_softc *)
 *
 * Free up resources previously allocated by hdac_mem_alloc.
 ****************************************************************************/
static void
hdac_mem_free(struct hdac_softc *sc)
{
	struct hdac_mem *mem;

	mem = &sc->mem;
	if (mem->mem_res != NULL)
		bus_release_resource(sc->dev, SYS_RES_MEMORY, mem->mem_rid,
		    mem->mem_res);
	mem->mem_res = NULL;
}

/****************************************************************************
 * int hdac_irq_alloc(struct hdac_softc *)
 *
 * Allocate and setup the resources necessary for interrupt handling.
 ****************************************************************************/
static int
hdac_irq_alloc(struct hdac_softc *sc)
{
	struct hdac_irq *irq;
	int result;

	irq = &sc->irq;
	irq->irq_rid = 0x0;

	if ((sc->quirks_off & HDAC_QUIRK_MSI) == 0 &&
	    (result = pci_msi_count(sc->dev)) == 1 &&
	    pci_alloc_msi(sc->dev, &result) == 0)
		irq->irq_rid = 0x1;

	irq->irq_res = bus_alloc_resource_any(sc->dev, SYS_RES_IRQ,
	    &irq->irq_rid, RF_SHAREABLE | RF_ACTIVE);
	if (irq->irq_res == NULL) {
		device_printf(sc->dev, "%s: Unable to allocate irq\n",
		    __func__);
		goto hdac_irq_alloc_fail;
	}
	result = bus_setup_intr(sc->dev, irq->irq_res, INTR_MPSAFE | INTR_TYPE_AV,
	    NULL, hdac_intr_handler, sc, &irq->irq_handle);
	if (result != 0) {
		device_printf(sc->dev,
		    "%s: Unable to setup interrupt handler (%d)\n",
		    __func__, result);
		goto hdac_irq_alloc_fail;
	}

	return (0);

hdac_irq_alloc_fail:
	hdac_irq_free(sc);

	return (ENXIO);
}

/****************************************************************************
 * void hdac_irq_free(struct hdac_softc *)
 *
 * Free up resources previously allocated by hdac_irq_alloc.
 ****************************************************************************/
static void
hdac_irq_free(struct hdac_softc *sc)
{
	struct hdac_irq *irq;

	irq = &sc->irq;
	if (irq->irq_res != NULL && irq->irq_handle != NULL)
		bus_teardown_intr(sc->dev, irq->irq_res, irq->irq_handle);
	if (irq->irq_res != NULL)
		bus_release_resource(sc->dev, SYS_RES_IRQ, irq->irq_rid,
		    irq->irq_res);
	if (irq->irq_rid == 0x1)
		pci_release_msi(sc->dev);
	irq->irq_handle = NULL;
	irq->irq_res = NULL;
	irq->irq_rid = 0x0;
}

/****************************************************************************
 * void hdac_corb_init(struct hdac_softc *)
 *
 * Initialize the corb registers for operations but do not start it up yet.
 * The CORB engine must not be running when this function is called.
 ****************************************************************************/
static void
hdac_corb_init(struct hdac_softc *sc)
{
	uint8_t corbsize;
	uint64_t corbpaddr;

	/* Setup the CORB size. */
	switch (sc->corb_size) {
	case 256:
		corbsize = HDAC_CORBSIZE_CORBSIZE(HDAC_CORBSIZE_CORBSIZE_256);
		break;
	case 16:
		corbsize = HDAC_CORBSIZE_CORBSIZE(HDAC_CORBSIZE_CORBSIZE_16);
		break;
	case 2:
		corbsize = HDAC_CORBSIZE_CORBSIZE(HDAC_CORBSIZE_CORBSIZE_2);
		break;
	default:
		panic("%s: Invalid CORB size (%x)\n", __func__, sc->corb_size);
	}
	HDAC_WRITE_1(&sc->mem, HDAC_CORBSIZE, corbsize);

	/* Setup the CORB Address in the hdac */
	corbpaddr = (uint64_t)sc->corb_dma.dma_paddr;
	HDAC_WRITE_4(&sc->mem, HDAC_CORBLBASE, (uint32_t)corbpaddr);
	HDAC_WRITE_4(&sc->mem, HDAC_CORBUBASE, (uint32_t)(corbpaddr >> 32));

	/* Set the WP and RP */
	sc->corb_wp = 0;
	HDAC_WRITE_2(&sc->mem, HDAC_CORBWP, sc->corb_wp);
	HDAC_WRITE_2(&sc->mem, HDAC_CORBRP, HDAC_CORBRP_CORBRPRST);
	/*
	 * The HDA specification indicates that the CORBRPRST bit will always
	 * read as zero. Unfortunately, it seems that at least the 82801G
	 * doesn't reset the bit to zero, which stalls the corb engine.
	 * manually reset the bit to zero before continuing.
	 */
	HDAC_WRITE_2(&sc->mem, HDAC_CORBRP, 0x0);

	/* Enable CORB error reporting */
#if 0
	HDAC_WRITE_1(&sc->mem, HDAC_CORBCTL, HDAC_CORBCTL_CMEIE);
#endif
}

/****************************************************************************
 * void hdac_rirb_init(struct hdac_softc *)
 *
 * Initialize the rirb registers for operations but do not start it up yet.
 * The RIRB engine must not be running when this function is called.
 ****************************************************************************/
static void
hdac_rirb_init(struct hdac_softc *sc)
{
	uint8_t rirbsize;
	uint64_t rirbpaddr;

	/* Setup the RIRB size. */
	switch (sc->rirb_size) {
	case 256:
		rirbsize = HDAC_RIRBSIZE_RIRBSIZE(HDAC_RIRBSIZE_RIRBSIZE_256);
		break;
	case 16:
		rirbsize = HDAC_RIRBSIZE_RIRBSIZE(HDAC_RIRBSIZE_RIRBSIZE_16);
		break;
	case 2:
		rirbsize = HDAC_RIRBSIZE_RIRBSIZE(HDAC_RIRBSIZE_RIRBSIZE_2);
		break;
	default:
		panic("%s: Invalid RIRB size (%x)\n", __func__, sc->rirb_size);
	}
	HDAC_WRITE_1(&sc->mem, HDAC_RIRBSIZE, rirbsize);

	/* Setup the RIRB Address in the hdac */
	rirbpaddr = (uint64_t)sc->rirb_dma.dma_paddr;
	HDAC_WRITE_4(&sc->mem, HDAC_RIRBLBASE, (uint32_t)rirbpaddr);
	HDAC_WRITE_4(&sc->mem, HDAC_RIRBUBASE, (uint32_t)(rirbpaddr >> 32));

	/* Setup the WP and RP */
	sc->rirb_rp = 0;
	HDAC_WRITE_2(&sc->mem, HDAC_RIRBWP, HDAC_RIRBWP_RIRBWPRST);

	/* Setup the interrupt threshold */
	HDAC_WRITE_2(&sc->mem, HDAC_RINTCNT, sc->rirb_size / 2);

	/* Enable Overrun and response received reporting */
#if 0
	HDAC_WRITE_1(&sc->mem, HDAC_RIRBCTL,
	    HDAC_RIRBCTL_RIRBOIC | HDAC_RIRBCTL_RINTCTL);
#else
	HDAC_WRITE_1(&sc->mem, HDAC_RIRBCTL, HDAC_RIRBCTL_RINTCTL);
#endif

	/*
	 * Make sure that the Host CPU cache doesn't contain any dirty
	 * cache lines that falls in the rirb. If I understood correctly, it
	 * should be sufficient to do this only once as the rirb is purely
	 * read-only from now on.
	 */
	bus_dmamap_sync(sc->rirb_dma.dma_tag, sc->rirb_dma.dma_map,
	    BUS_DMASYNC_PREREAD);
}

/****************************************************************************
 * void hdac_corb_start(hdac_softc *)
 *
 * Startup the corb DMA engine
 ****************************************************************************/
static void
hdac_corb_start(struct hdac_softc *sc)
{
	uint32_t corbctl;

	corbctl = HDAC_READ_1(&sc->mem, HDAC_CORBCTL);
	corbctl |= HDAC_CORBCTL_CORBRUN;
	HDAC_WRITE_1(&sc->mem, HDAC_CORBCTL, corbctl);
}

/****************************************************************************
 * void hdac_rirb_start(hdac_softc *)
 *
 * Startup the rirb DMA engine
 ****************************************************************************/
static void
hdac_rirb_start(struct hdac_softc *sc)
{
	uint32_t rirbctl;

	rirbctl = HDAC_READ_1(&sc->mem, HDAC_RIRBCTL);
	rirbctl |= HDAC_RIRBCTL_RIRBDMAEN;
	HDAC_WRITE_1(&sc->mem, HDAC_RIRBCTL, rirbctl);
}

static int
hdac_rirb_flush(struct hdac_softc *sc)
{
	struct hdac_rirb *rirb_base, *rirb;
	nid_t cad;
	uint32_t resp, resp_ex;
	uint8_t rirbwp;
	int ret;

	rirb_base = (struct hdac_rirb *)sc->rirb_dma.dma_vaddr;
	rirbwp = HDAC_READ_1(&sc->mem, HDAC_RIRBWP);
	bus_dmamap_sync(sc->rirb_dma.dma_tag, sc->rirb_dma.dma_map,
	    BUS_DMASYNC_POSTREAD);

	ret = 0;
	while (sc->rirb_rp != rirbwp) {
		sc->rirb_rp++;
		sc->rirb_rp %= sc->rirb_size;
		rirb = &rirb_base[sc->rirb_rp];
		resp = le32toh(rirb->response);
		resp_ex = le32toh(rirb->response_ex);
		cad = HDAC_RIRB_RESPONSE_EX_SDATA_IN(resp_ex);
		if (resp_ex & HDAC_RIRB_RESPONSE_EX_UNSOLICITED) {
			sc->unsolq[sc->unsolq_wp++] = resp;
			sc->unsolq_wp %= HDAC_UNSOLQ_MAX;
			sc->unsolq[sc->unsolq_wp++] = cad;
			sc->unsolq_wp %= HDAC_UNSOLQ_MAX;
		} else if (sc->codecs[cad].pending <= 0) {
			device_printf(sc->dev, "Unexpected unsolicited "
			    "response from address %d: %08x\n", cad, resp);
		} else {
			sc->codecs[cad].response = resp;
			sc->codecs[cad].pending--;
		}
		ret++;
	}

	bus_dmamap_sync(sc->rirb_dma.dma_tag, sc->rirb_dma.dma_map,
	    BUS_DMASYNC_PREREAD);
	return (ret);
}

static int
hdac_unsolq_flush(struct hdac_softc *sc)
{
	device_t child;
	nid_t cad;
	uint32_t resp;
	int ret = 0;

	if (sc->unsolq_st == HDAC_UNSOLQ_READY) {
		sc->unsolq_st = HDAC_UNSOLQ_BUSY;
		while (sc->unsolq_rp != sc->unsolq_wp) {
			resp = sc->unsolq[sc->unsolq_rp++];
			sc->unsolq_rp %= HDAC_UNSOLQ_MAX;
			cad = sc->unsolq[sc->unsolq_rp++];
			sc->unsolq_rp %= HDAC_UNSOLQ_MAX;
			if ((child = sc->codecs[cad].dev) != NULL &&
			    device_is_attached(child))
				HDAC_UNSOL_INTR(child, resp);
			ret++;
		}
		sc->unsolq_st = HDAC_UNSOLQ_READY;
	}

	return (ret);
}

/****************************************************************************
 * uint32_t hdac_send_command
 *
 * Wrapper function that sends only one command to a given codec
 ****************************************************************************/
static uint32_t
hdac_send_command(struct hdac_softc *sc, nid_t cad, uint32_t verb)
{
	int timeout;
	uint32_t *corb;

	hdac_lockassert(sc);
	verb &= ~HDA_CMD_CAD_MASK;
	verb |= ((uint32_t)cad) << HDA_CMD_CAD_SHIFT;
	sc->codecs[cad].response = HDA_INVALID;

	sc->codecs[cad].pending++;
	sc->corb_wp++;
	sc->corb_wp %= sc->corb_size;
	corb = (uint32_t *)sc->corb_dma.dma_vaddr;
	bus_dmamap_sync(sc->corb_dma.dma_tag,
	    sc->corb_dma.dma_map, BUS_DMASYNC_PREWRITE);
	corb[sc->corb_wp] = htole32(verb);
	bus_dmamap_sync(sc->corb_dma.dma_tag,
	    sc->corb_dma.dma_map, BUS_DMASYNC_POSTWRITE);
	HDAC_WRITE_2(&sc->mem, HDAC_CORBWP, sc->corb_wp);

	timeout = 10000;
	do {
		if (hdac_rirb_flush(sc) == 0)
			DELAY(10);
	} while (sc->codecs[cad].pending != 0 && --timeout);

	if (sc->codecs[cad].pending != 0) {
		device_printf(sc->dev, "Command 0x%08x timeout on address %d\n",
		    verb, cad);
		sc->codecs[cad].pending = 0;
	}

	if (sc->unsolq_rp != sc->unsolq_wp)
		taskqueue_enqueue(taskqueue_thread, &sc->unsolq_task);
	return (sc->codecs[cad].response);
}

/****************************************************************************
 * Device Methods
 ****************************************************************************/

/****************************************************************************
 * int hdac_probe(device_t)
 *
 * Probe for the presence of an hdac. If none is found, check for a generic
 * match using the subclass of the device.
 ****************************************************************************/
static int
hdac_probe(device_t dev)
{
	int i, result;
	uint32_t model;
	uint16_t class, subclass;
	char desc[64];

	model = (uint32_t)pci_get_device(dev) << 16;
	model |= (uint32_t)pci_get_vendor(dev) & 0x0000ffff;
	class = pci_get_class(dev);
	subclass = pci_get_subclass(dev);

	bzero(desc, sizeof(desc));
	result = ENXIO;
	for (i = 0; i < nitems(hdac_devices); i++) {
		if (hdac_devices[i].model == model) {
			strlcpy(desc, hdac_devices[i].desc, sizeof(desc));
			result = BUS_PROBE_DEFAULT;
			break;
		}
		if (HDA_DEV_MATCH(hdac_devices[i].model, model) &&
		    class == PCIC_MULTIMEDIA &&
		    subclass == PCIS_MULTIMEDIA_HDA) {
			snprintf(desc, sizeof(desc), "%s (0x%04x)",
			    hdac_devices[i].desc, pci_get_device(dev));
			result = BUS_PROBE_GENERIC;
			break;
		}
	}
	if (result == ENXIO && class == PCIC_MULTIMEDIA &&
	    subclass == PCIS_MULTIMEDIA_HDA) {
		snprintf(desc, sizeof(desc), "Generic (0x%08x)", model);
		result = BUS_PROBE_GENERIC;
	}
	if (result != ENXIO)
		device_set_descf(dev, "%s HDA Controller", desc);

	return (result);
}

static void
hdac_unsolq_task(void *context, int pending)
{
	struct hdac_softc *sc;

	sc = (struct hdac_softc *)context;

	hdac_lock(sc);
	hdac_unsolq_flush(sc);
	hdac_unlock(sc);
}

/****************************************************************************
 * int hdac_attach(device_t)
 *
 * Attach the device into the kernel. Interrupts usually won't be enabled
 * when this function is called. Setup everything that doesn't require
 * interrupts and defer probing of codecs until interrupts are enabled.
 ****************************************************************************/
static int
hdac_attach(device_t dev)
{
	struct hdac_softc *sc;
	int result;
	int i, devid = -1;
	uint32_t model;
	uint16_t class, subclass;
	uint16_t vendor;
	uint8_t v;

	sc = device_get_softc(dev);
	HDA_BOOTVERBOSE(
		device_printf(dev, "PCI card vendor: 0x%04x, device: 0x%04x\n",
		    pci_get_subvendor(dev), pci_get_subdevice(dev));
		device_printf(dev, "HDA Driver Revision: %s\n",
		    HDA_DRV_TEST_REV);
	);

	model = (uint32_t)pci_get_device(dev) << 16;
	model |= (uint32_t)pci_get_vendor(dev) & 0x0000ffff;
	class = pci_get_class(dev);
	subclass = pci_get_subclass(dev);

	for (i = 0; i < nitems(hdac_devices); i++) {
		if (hdac_devices[i].model == model) {
			devid = i;
			break;
		}
		if (HDA_DEV_MATCH(hdac_devices[i].model, model) &&
		    class == PCIC_MULTIMEDIA &&
		    subclass == PCIS_MULTIMEDIA_HDA) {
			devid = i;
			break;
		}
	}

	mtx_init(&sc->lock, device_get_nameunit(dev), "HDA driver mutex",
	    MTX_DEF);
	sc->dev = dev;
	TASK_INIT(&sc->unsolq_task, 0, hdac_unsolq_task, sc);
	callout_init(&sc->poll_callout, 1);
	for (i = 0; i < HDAC_CODEC_MAX; i++)
		sc->codecs[i].dev = NULL;
	if (devid >= 0) {
		sc->quirks_on = hdac_devices[devid].quirks_on;
		sc->quirks_off = hdac_devices[devid].quirks_off;
	} else {
		sc->quirks_on = 0;
		sc->quirks_off = 0;
	}
	if (resource_int_value(device_get_name(dev),
	    device_get_unit(dev), "msi", &i) == 0) {
		if (i == 0)
			sc->quirks_off |= HDAC_QUIRK_MSI;
		else {
			sc->quirks_on |= HDAC_QUIRK_MSI;
			sc->quirks_off |= ~HDAC_QUIRK_MSI;
		}
	}
	hdac_config_fetch(sc, &sc->quirks_on, &sc->quirks_off);
	HDA_BOOTVERBOSE(
		device_printf(sc->dev,
		    "Config options: on=0x%08x off=0x%08x\n",
		    sc->quirks_on, sc->quirks_off);
	);
	sc->poll_ival = hz;
	if (resource_int_value(device_get_name(dev),
	    device_get_unit(dev), "polling", &i) == 0 && i != 0)
		sc->polling = 1;
	else
		sc->polling = 0;

	pci_enable_busmaster(dev);

	vendor = pci_get_vendor(dev);
	if (vendor == INTEL_VENDORID) {
		/* TCSEL -> TC0 */
		v = pci_read_config(dev, 0x44, 1);
		pci_write_config(dev, 0x44, v & 0xf8, 1);
		HDA_BOOTHVERBOSE(
			device_printf(dev, "TCSEL: 0x%02d -> 0x%02d\n", v,
			    pci_read_config(dev, 0x44, 1));
		);
	}

#if defined(__i386__) || defined(__amd64__)
	sc->flags |= HDAC_F_DMA_NOCACHE;

	if (resource_int_value(device_get_name(dev),
	    device_get_unit(dev), "snoop", &i) == 0 && i != 0) {
#else
	sc->flags &= ~HDAC_F_DMA_NOCACHE;
#endif
		/*
		 * Try to enable PCIe snoop to avoid messing around with
		 * uncacheable DMA attribute. Since PCIe snoop register
		 * config is pretty much vendor specific, there are no
		 * general solutions on how to enable it, forcing us (even
		 * Microsoft) to enable uncacheable or write combined DMA
		 * by default.
		 *
		 * http://msdn2.microsoft.com/en-us/library/ms790324.aspx
		 */
		for (i = 0; i < nitems(hdac_pcie_snoop); i++) {
			if (hdac_pcie_snoop[i].vendor != vendor)
				continue;
			sc->flags &= ~HDAC_F_DMA_NOCACHE;
			if (hdac_pcie_snoop[i].reg == 0x00)
				break;
			v = pci_read_config(dev, hdac_pcie_snoop[i].reg, 1);
			if ((v & hdac_pcie_snoop[i].enable) ==
			    hdac_pcie_snoop[i].enable)
				break;
			v &= hdac_pcie_snoop[i].mask;
			v |= hdac_pcie_snoop[i].enable;
			pci_write_config(dev, hdac_pcie_snoop[i].reg, v, 1);
			v = pci_read_config(dev, hdac_pcie_snoop[i].reg, 1);
			if ((v & hdac_pcie_snoop[i].enable) !=
			    hdac_pcie_snoop[i].enable) {
				HDA_BOOTVERBOSE(
					device_printf(dev,
					    "WARNING: Failed to enable PCIe "
					    "snoop!\n");
				);
#if defined(__i386__) || defined(__amd64__)
				sc->flags |= HDAC_F_DMA_NOCACHE;
#endif
			}
			break;
		}
#if defined(__i386__) || defined(__amd64__)
	}
#endif

	HDA_BOOTHVERBOSE(
		device_printf(dev, "DMA Coherency: %s / vendor=0x%04x\n",
		    (sc->flags & HDAC_F_DMA_NOCACHE) ?
		    "Uncacheable" : "PCIe snoop", vendor);
	);

	/* Allocate resources */
	result = hdac_mem_alloc(sc);
	if (result != 0)
		goto hdac_attach_fail;

	/* Get Capabilities */
	hdac_reset(sc, 1);
	result = hdac_get_capabilities(sc);
	if (result != 0)
		goto hdac_attach_fail;

	/* Allocate CORB, RIRB, POS and BDLs dma memory */
	result = hdac_dma_alloc(sc, &sc->corb_dma,
	    sc->corb_size * sizeof(uint32_t));
	if (result != 0)
		goto hdac_attach_fail;
	result = hdac_dma_alloc(sc, &sc->rirb_dma,
	    sc->rirb_size * sizeof(struct hdac_rirb));
	if (result != 0)
		goto hdac_attach_fail;
	sc->streams = malloc(sizeof(struct hdac_stream) * sc->num_ss,
	    M_HDAC, M_ZERO | M_WAITOK);
	for (i = 0; i < sc->num_ss; i++) {
		result = hdac_dma_alloc(sc, &sc->streams[i].bdl,
		    sizeof(struct hdac_bdle) * HDA_BDL_MAX);
		if (result != 0)
			goto hdac_attach_fail;
	}
	if (sc->quirks_on & HDAC_QUIRK_DMAPOS) {
		if (hdac_dma_alloc(sc, &sc->pos_dma, (sc->num_ss) * 8) != 0) {
			HDA_BOOTVERBOSE(
				device_printf(dev, "Failed to "
				    "allocate DMA pos buffer "
				    "(non-fatal)\n");
			);
		} else {
			uint64_t addr = sc->pos_dma.dma_paddr;

			HDAC_WRITE_4(&sc->mem, HDAC_DPIBUBASE, addr >> 32);
			HDAC_WRITE_4(&sc->mem, HDAC_DPIBLBASE,
			    (addr & HDAC_DPLBASE_DPLBASE_MASK) |
			    HDAC_DPLBASE_DPLBASE_DMAPBE);
		}
	}

	result = bus_dma_tag_create(
	    bus_get_dma_tag(sc->dev),		/* parent */
	    HDA_DMA_ALIGNMENT,			/* alignment */
	    0,					/* boundary */
	    (sc->support_64bit) ? BUS_SPACE_MAXADDR :
		BUS_SPACE_MAXADDR_32BIT,	/* lowaddr */
	    BUS_SPACE_MAXADDR,			/* highaddr */
	    NULL,				/* filtfunc */
	    NULL,				/* fistfuncarg */
	    HDA_BUFSZ_MAX,			/* maxsize */
	    1,					/* nsegments */
	    HDA_BUFSZ_MAX,			/* maxsegsz */
	    0,					/* flags */
	    NULL,				/* lockfunc */
	    NULL,				/* lockfuncarg */
	    &sc->chan_dmat);			/* dmat */
	if (result != 0) {
		device_printf(dev, "%s: bus_dma_tag_create failed (%d)\n",
		     __func__, result);
		goto hdac_attach_fail;
	}

	/* Quiesce everything */
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Reset controller...\n");
	);
	hdac_reset(sc, true);

	/* Initialize the CORB and RIRB */
	hdac_corb_init(sc);
	hdac_rirb_init(sc);

	result = hdac_irq_alloc(sc);
	if (result != 0)
		goto hdac_attach_fail;

	/* Defer remaining of initialization until interrupts are enabled */
	sc->intrhook.ich_func = hdac_attach2;
	sc->intrhook.ich_arg = (void *)sc;
	if (cold == 0 || config_intrhook_establish(&sc->intrhook) != 0) {
		sc->intrhook.ich_func = NULL;
		hdac_attach2((void *)sc);
	}

	return (0);

hdac_attach_fail:
	hdac_irq_free(sc);
	if (sc->streams != NULL)
		for (i = 0; i < sc->num_ss; i++)
			hdac_dma_free(sc, &sc->streams[i].bdl);
	free(sc->streams, M_HDAC);
	hdac_dma_free(sc, &sc->rirb_dma);
	hdac_dma_free(sc, &sc->corb_dma);
	hdac_mem_free(sc);
	mtx_destroy(&sc->lock);

	return (ENXIO);
}

static int
sysctl_hdac_pindump(SYSCTL_HANDLER_ARGS)
{
	struct hdac_softc *sc;
	device_t *devlist;
	device_t dev;
	int devcount, i, err, val;

	dev = oidp->oid_arg1;
	sc = device_get_softc(dev);
	if (sc == NULL)
		return (EINVAL);
	val = 0;
	err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == NULL || val == 0)
		return (err);

	/* XXX: Temporary. For debugging. */
	if (val == 100) {
		hdac_suspend(dev);
		return (0);
	} else if (val == 101) {
		hdac_resume(dev);
		return (0);
	}

	bus_topo_lock();

	if ((err = device_get_children(dev, &devlist, &devcount)) != 0) {
		bus_topo_unlock();
		return (err);
	}

	hdac_lock(sc);
	for (i = 0; i < devcount; i++)
		HDAC_PINDUMP(devlist[i]);
	hdac_unlock(sc);

	bus_topo_unlock();

	free(devlist, M_TEMP);
	return (0);
}

static int
hdac_mdata_rate(uint16_t fmt)
{
	static const int mbits[8] = { 8, 16, 32, 32, 32, 32, 32, 32 };
	int rate, bits;

	if (fmt & (1 << 14))
		rate = 44100;
	else
		rate = 48000;
	rate *= ((fmt >> 11) & 0x07) + 1;
	rate /= ((fmt >> 8) & 0x07) + 1;
	bits = mbits[(fmt >> 4) & 0x03];
	bits *= (fmt & 0x0f) + 1;
	return (rate * bits);
}

static int
hdac_bdata_rate(uint16_t fmt, int output)
{
	static const int bbits[8] = { 8, 16, 20, 24, 32, 32, 32, 32 };
	int rate, bits;

	rate = 48000;
	rate *= ((fmt >> 11) & 0x07) + 1;
	bits = bbits[(fmt >> 4) & 0x03];
	bits *= (fmt & 0x0f) + 1;
	if (!output)
		bits = ((bits + 7) & ~0x07) + 10;
	return (rate * bits);
}

static void
hdac_poll_reinit(struct hdac_softc *sc)
{
	int i, pollticks, min = 1000000;
	struct hdac_stream *s;

	if (sc->polling == 0)
		return;
	if (sc->unsol_registered > 0)
		min = hz / 2;
	for (i = 0; i < sc->num_ss; i++) {
		s = &sc->streams[i];
		if (s->running == 0)
			continue;
		pollticks = ((uint64_t)hz * s->blksz) /
		    (hdac_mdata_rate(s->format) / 8);
		pollticks >>= 1;
		if (pollticks > hz)
			pollticks = hz;
		if (pollticks < 1)
			pollticks = 1;
		if (min > pollticks)
			min = pollticks;
	}
	sc->poll_ival = min;
	if (min == 1000000)
		callout_stop(&sc->poll_callout);
	else
		callout_reset(&sc->poll_callout, 1, hdac_poll_callback, sc);
}

static int
sysctl_hdac_polling(SYSCTL_HANDLER_ARGS)
{
	struct hdac_softc *sc;
	device_t dev;
	uint32_t ctl;
	int err, val;

	dev = oidp->oid_arg1;
	sc = device_get_softc(dev);
	if (sc == NULL)
		return (EINVAL);
	hdac_lock(sc);
	val = sc->polling;
	hdac_unlock(sc);
	err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == NULL)
		return (err);
	if (val < 0 || val > 1)
		return (EINVAL);

	hdac_lock(sc);
	if (val != sc->polling) {
		if (val == 0) {
			callout_stop(&sc->poll_callout);
			hdac_unlock(sc);
			callout_drain(&sc->poll_callout);
			hdac_lock(sc);
			sc->polling = 0;
			ctl = HDAC_READ_4(&sc->mem, HDAC_INTCTL);
			ctl |= HDAC_INTCTL_GIE;
			HDAC_WRITE_4(&sc->mem, HDAC_INTCTL, ctl);
		} else {
			ctl = HDAC_READ_4(&sc->mem, HDAC_INTCTL);
			ctl &= ~HDAC_INTCTL_GIE;
			HDAC_WRITE_4(&sc->mem, HDAC_INTCTL, ctl);
			sc->polling = 1;
			hdac_poll_reinit(sc);
		}
	}
	hdac_unlock(sc);

	return (err);
}

#ifdef DEV_ACPI
#define HDAC_SOF_LLCH			0x14
#define HDAC_SOF_CAP_NEXT_MASK		0xffff
#define HDAC_SOF_CAP_ID_SHIFT		16
#define HDAC_SOF_CAP_ID_MASK		0x0fff
#define HDAC_SOF_CAP_PP			0x03
#define HDAC_SOF_CAP_SPIB		0x04
#define HDAC_SOF_CAP_LIMIT		32
#define HDAC_SOF_PPCTL			0x04
#define HDAC_SOF_PPCTL_ENABLE		(1U << 30)
#define HDAC_SOF_SPIBCTL		0x04
#define HDAC_SOF_SPIB_BASE		0x08
#define HDAC_SOF_SPIB_STRIDE		0x08
#define HDAC_SOF_ADSPCS			0x04
#define HDAC_SOF_CORE_RESET		(1U << 0)
#define HDAC_SOF_CORE_STALL		(1U << 8)
#define HDAC_SOF_CORE_POWER		(1U << 16)
#define HDAC_SOF_CORE_POWERED		(1U << 24)
#define HDAC_SOF_IPC_TARGET		0xc0
#define HDAC_SOF_IPC_TARGET_ACK		0xc4
#define HDAC_SOF_IPC_REQ		0xd0
#define HDAC_SOF_IPC_ACK		0xd4
#define HDAC_SOF_IPC_BUSY		(1U << 31)
#define HDAC_SOF_IPC_DONE		(1U << 31)
#define HDAC_SOF_ROM_CONTROL		0x01000000
#define HDAC_SOF_ROM_PURGE		0x00004000
#define HDAC_SOF_ROM_STATUS		0x80000
#define HDAC_SOF_ROM_STATE		0x00ffffff
#define HDAC_SOF_ROM_READY		0x01
#define HDAC_SOF_FW_ENTERED		0x05
#define HDAC_SOF_IPC3_READY		0x70000000
#define HDAC_SOF_IPC3_CMD_MASK		0xf0000000
#define HDAC_SOF_IPC3_REPLY		0x10000000
#define HDAC_SOF_IPC3_HEADER_SIZE		8
#define HDAC_SOF_IPC3_REPLY_SIZE		12
#define HDAC_SOF_IPC3_PM_CTX_SIZE	0x40030000
#define HDAC_SOF_IPC3_PM_CTX_BYTES	76
#define HDAC_SOF_IPC3_ABI_MAJOR		3
#define HDAC_SOF_IPC3_READY_SIZE	108
#define HDAC_SOF_IPC3_ABI_OFFSET	64
#define HDAC_SOF_IPC3_MAX_MSG		384
#define HDAC_SOF_IPC3_WINDOW_BLOCK	1
#define HDAC_SOF_IPC3_WINDOW_HDR		16
#define HDAC_SOF_IPC3_WINDOW_ENTRY	24
#define HDAC_SOF_IPC3_MAX_WINDOWS	16
#define HDAC_SOF_SRAM_WINDOW_SIZE	0x20000
#define HDAC_SOF_IPC3_BOOT_MAILBOX	0x81000
#define HDAC_SOF_CL_FORMAT		0x40
#define HDAC_SOF_LTRP			0x1048
#define HDAC_SOF_LTRP_GB_MASK		0x3f
#define HDAC_SOF_LTRP_GB_US		95
#define HDAC_SOF_XMAN_BYTES	16
#define HDAC_SOF_XMAN_ELEM_BYTES	8
#define HDAC_SOF_CPD_HEADER_BYTES	16
#define HDAC_SOF_CPD_ENTRY_BYTES	24
#define HDAC_SOF_TPLG_MAGIC		0x41536f43
#define HDAC_SOF_TPLG_ABI		5
#define HDAC_SOF_TPLG_BLOCK_SIZE		36
#define HDAC_SOF_TPLG_GRAPH_TYPE	4
#define HDAC_SOF_TPLG_WIDGET_TYPE	5
#define HDAC_SOF_TPLG_NAME_SIZE		44
#define HDAC_SOF_TPLG_ROUTE_SIZE		(3 * HDAC_SOF_TPLG_NAME_SIZE)
#define HDAC_SOF_TPLG_DMIC_ROUTES	6
#define HDAC_SOF_TPLG_DMIC_NODES		(HDAC_SOF_TPLG_DMIC_ROUTES + 1)
#define HDAC_SOF_TPLG_WIDGET_SIZE	132
#define HDAC_SOF_TPLG_WIDGET_CTLS	124
#define HDAC_SOF_TPLG_WIDGET_PRIVATE	128
#define HDAC_SOF_TPLG_CTL_HDR		204
#define HDAC_SOF_TPLG_CTL_MIXER		1
#define HDAC_SOF_TPLG_CTL_BYTES		2
#define HDAC_SOF_TPLG_CTL_MIXER_SIZE	360
#define HDAC_SOF_TPLG_CTL_BYTES_SIZE	240
#define HDAC_SOF_TPLG_TUPLE_HDR		12
#define HDAC_SOF_TPLG_DAPM_SCHEDULER	17
#define HDAC_SOF_TPLG_LINK_TYPE		10
#define HDAC_SOF_TPLG_LINK_SIZE		1656
#define HDAC_SOF_TPLG_LINK_HW_FMT	684
#define HDAC_SOF_TPLG_LINK_HW_COUNT	1636
#define HDAC_SOF_TPLG_LINK_PRIVATE	1652
#define HDAC_SOF_TKN_DAI_TYPE		154
#define HDAC_SOF_TKN_DAI_INDEX		155
#define HDAC_SOF_TKN_DMIC_FIRST		600
#define HDAC_SOF_TKN_PDM_FIRST		700
#define HDAC_SOF_IPC3_DAI_CONFIG		0x80010000
#define HDAC_SOF_IPC3_DAI_DMIC		2
#define HDAC_SOF_IPC3_DAI_HDR_BYTES	52
#define HDAC_SOF_IPC3_DMIC_BYTES		68
#define HDAC_SOF_IPC3_PDM_BYTES		24
#define HDAC_SOF_IPC3_PDM_MAX		4
#define HDAC_SOF_IPC3_DAI_BYTES		(HDAC_SOF_IPC3_DAI_HDR_BYTES + \
    HDAC_SOF_IPC3_DMIC_BYTES + HDAC_SOF_IPC3_PDM_BYTES * HDAC_SOF_IPC3_PDM_MAX)
#define HDAC_SOF_IPC3_COMP_NEW		0x30010000
#define HDAC_SOF_IPC3_COMP_CONNECT	0x30030000
#define HDAC_SOF_IPC3_PIPE_NEW		0x30100000
#define HDAC_SOF_IPC3_PIPE_COMPLETE	0x30120000
#define HDAC_SOF_IPC3_BUFFER_NEW	0x30200000
#define HDAC_SOF_IPC3_COMP_HDR		28
#define HDAC_SOF_IPC3_COMP_CONFIG		36
#define HDAC_SOF_IPC3_UUID_BYTES	16
#define HDAC_SOF_IPC3_ABI_HEADER		32
#define HDAC_SOF_IPC3_ABI_MAGIC		0x00464f53
#define HDAC_SOF_IPC3_PCM_PARAMS		0x60010000
#define HDAC_SOF_IPC3_PCM_REPLY		0x60020000
#define HDAC_SOF_IPC3_PCM_FREE		0x60030000
#define HDAC_SOF_IPC3_PCM_START		0x60040000
#define HDAC_SOF_IPC3_PCM_STOP		0x60050000
#define HDAC_SOF_IPC3_PCM_BYTES		108
#define HDAC_SOF_CAPTURE_PAGES		4
#define HDAC_SOF_TPLG_PCM_TYPE		7
#define HDAC_SOF_TPLG_PCM_SIZE		912
#define HDAC_SOF_TPLG_PCM_ID		92
#define HDAC_SOF_TPLG_PCM_CAPTURE	104
#define HDAC_SOF_TPLG_PCM_CAPS		796
#define HDAC_SOF_TPLG_PCM_PRIVATE	908
#define HDAC_SOF_TPLG_CAP_SIZE		104

struct hdac_sof_dmic_pcm {
	uint64_t	formats;
	uint32_t	rate;
	uint32_t	channels;
	uint32_t	pipeline;
	unsigned int	routes;
	const char	*nodes[HDAC_SOF_TPLG_DMIC_NODES];
	const uint8_t	*widgets[HDAC_SOF_TPLG_DMIC_NODES];
	const uint8_t	*scheduler;
	uint8_t		dai[HDAC_SOF_IPC3_DAI_BYTES];
};

struct hdac_sof_dma {
	struct hdac_dma		bdl;
	struct hdac_dma		iccmax;
	struct hdac_dma		iccmax_bdl;
	struct hdac_dma		capture;
	struct hdac_dma		capture_bdl;
	struct hdac_dma		page_table;
	bus_dma_tag_t		tag;
	bus_dmamap_t		map;
	void			*data;
	size_t			size;
	unsigned int		ndesc;
	bool			mapped;
	int			error;
};

struct hdac_sof_stream_regs {
	uint64_t	bdl;
	uint32_t	cbl;
	uint32_t	pp;
	uint16_t	lvi;
	uint16_t	fmt;
	uint8_t		ctl;
};

struct hdac_sof_capture {
	struct hdac_sof_stream_regs saved;
	unsigned int	off;
	unsigned int	ss;
	uint32_t	id;
	uint32_t	initial_pos;
	bool		reserved;
	bool		params;
	bool		pending;
	bool		started;
};

struct hdac_sof_mailbox {
	uint32_t	offset;
	uint32_t	size;
};

struct hdac_sof_ipc3 {
	struct hdac_sof_mailbox	host;
	struct hdac_sof_mailbox	dsp;
	uint32_t		abi;
};

struct hdac_sof_runtime;

struct hdac_sof_pcm {
	struct hdac_sof_runtime	*runtime;
	struct hdac_sof_dma	dma;
	struct hdac_sof_capture	state;
	struct pcmchan_caps	caps;
	uint32_t		formats[2];
	struct pcm_channel	*channel;
	struct task		intr_task;
	device_t		dev;
	uint32_t		id;
	bool			restart;
};

struct hdac_sof_runtime {
	struct hdac_softc	*sc;
	struct sx		lock;
	struct resource		*dsp;
	const struct firmware	*tplg;
	struct hdac_sof_ipc3	ipc;
	struct hdac_sof_dmic_pcm	topology[2];
	struct hdac_sof_pcm	pcm[2];
	unsigned int		pp_cap;
	bool			suspended;
	bool			failed;
};

static unsigned int
hdac_sof_find_cap(struct hdac_softc *sc, unsigned int id)
{
	rman_res_t size;
	uint32_t header;
	unsigned int i, offset;

	size = rman_get_size(sc->mem.mem_res);
	if (size < HDAC_SOF_LLCH + sizeof(uint16_t))
		return (0);
	offset = HDAC_READ_2(&sc->mem, HDAC_SOF_LLCH);
	for (i = 0; i < HDAC_SOF_CAP_LIMIT && offset != 0; i++) {
		if ((offset & 3) != 0 || offset + sizeof(header) > size)
			break;
		header = HDAC_READ_4(&sc->mem, offset);
		if (header == UINT32_MAX)
			break;
		if (((header >> HDAC_SOF_CAP_ID_SHIFT) & HDAC_SOF_CAP_ID_MASK) ==
		    id) {
			if (offset + 2 * sizeof(uint32_t) <= size)
				return (offset);
			break;
		}
		offset = header & HDAC_SOF_CAP_NEXT_MASK;
	}
	return (0);
}

static int
hdac_sof_ipc3_payload(const uint8_t *data, size_t len, size_t *offset)
{
	size_t full, header, pos, element;
	uint32_t entries;
	const uint8_t *dir;

	if (len < HDAC_SOF_CPD_HEADER_BYTES)
		return (EINVAL);
	full = 0;
	if (memcmp(data, "XMan", 4) == 0) {
		full = le32dec(data + 4);
		header = le32dec(data + 8);
		if (le32dec(data + 12) >> 24 != 1)
			return (EOPNOTSUPP);
		if (header < HDAC_SOF_XMAN_BYTES || header > full ||
		    full > len - HDAC_SOF_CPD_HEADER_BYTES)
			return (EINVAL);
		for (pos = header; pos < full; pos += element) {
			if (full - pos < HDAC_SOF_XMAN_ELEM_BYTES)
				return (EINVAL);
			element = le32dec(data + pos + 4);
			if (element < HDAC_SOF_XMAN_ELEM_BYTES ||
			    element > full - pos)
				return (EINVAL);
		}
	}

	/* The DMA image includes the Intel code partition directory. */
	dir = data + full;
	if (memcmp(dir, "$CPD", 4) != 0)
		return (EINVAL);
	header = dir[10];
	entries = le32dec(dir + 4);
	if (header < HDAC_SOF_CPD_HEADER_BYTES || header > len - full ||
	    entries == 0 || entries > (len - full - header) /
	    HDAC_SOF_CPD_ENTRY_BYTES)
		return (EINVAL);
	*offset = full;
	return (0);
}

static int
hdac_sof_ipc3_windows(const uint8_t *data, size_t len, struct hdac_sof_ipc3 *ipc)
{
	const uint8_t *p, *entry;
	struct hdac_sof_mailbox *box;
	uint64_t addr;
	uint32_t size, windows, region, offset, bytes;
	size_t el_len, pos;
	unsigned int i;

	/* len is the boundary already validated by hdac_sof_ipc3_payload(). */
	if (len < HDAC_SOF_XMAN_BYTES)
		return (ENOENT);
	for (pos = le32dec(data + 8); pos < len; pos += el_len) {
		el_len = le32dec(data + pos + 4);
		if (le32dec(data + pos) != HDAC_SOF_IPC3_WINDOW_BLOCK)
			continue;
		p = data + pos + HDAC_SOF_XMAN_ELEM_BYTES;
		if (el_len < HDAC_SOF_XMAN_ELEM_BYTES + HDAC_SOF_IPC3_WINDOW_HDR)
			return (EINVAL);
		size = le32dec(p);
		windows = le32dec(p + 12);
		if (size < HDAC_SOF_IPC3_WINDOW_HDR ||
		    size > el_len - HDAC_SOF_XMAN_ELEM_BYTES ||
		    le32dec(p + 4) != HDAC_SOF_IPC3_READY ||
		    le32dec(p + 8) != HDAC_SOF_IPC3_WINDOW_BLOCK ||
		    windows > HDAC_SOF_IPC3_MAX_WINDOWS ||
		    windows > (size - HDAC_SOF_IPC3_WINDOW_HDR) /
		    HDAC_SOF_IPC3_WINDOW_ENTRY)
			return (EINVAL);
		for (i = 0; i < windows; i++) {
			entry = p + HDAC_SOF_IPC3_WINDOW_HDR +
			    i * HDAC_SOF_IPC3_WINDOW_ENTRY;
			region = le32dec(entry + 4);
			if (region > 1)
				continue;
			box = region == 0 ? &ipc->host : &ipc->dsp;
			bytes = le32dec(entry + 16);
			offset = le32dec(entry + 20);
			addr = HDAC_SOF_ROM_STATUS + (uint64_t)le32dec(entry + 8) *
			    HDAC_SOF_SRAM_WINDOW_SIZE + offset;
			if (box->size != 0 || bytes < HDAC_SOF_IPC3_MAX_MSG ||
			    ((bytes | offset) & 3) != 0 ||
			    offset >= HDAC_SOF_SRAM_WINDOW_SIZE ||
			    bytes > HDAC_SOF_SRAM_WINDOW_SIZE - offset ||
			    addr + bytes > UINT32_MAX)
				return (EINVAL);
			box->offset = addr;
			box->size = bytes;
		}
		if (ipc->host.size == 0 || ipc->dsp.size == 0 ||
		    (ipc->host.offset < ipc->dsp.offset + ipc->dsp.size &&
		     ipc->dsp.offset < ipc->host.offset + ipc->host.size))
			return (EINVAL);
		return (0);
	}
	return (ENOENT);
}

static void
hdac_sof_set_bdle(struct hdac_bdle *entry, uint64_t addr, uint32_t size)
{

	entry->addrl = htole32((uint32_t)addr);
	entry->addrh = htole32((uint32_t)(addr >> 32));
	entry->len = htole32(size);
	entry->ioc = 0;
}

static void
hdac_sof_dma_load(void *arg, bus_dma_segment_t *segs, int nseg, int error)
{
	struct hdac_sof_dma *dma = arg;
	struct hdac_bdle *bdl;
	size_t offset;
	int i;

	dma->error = error;
	if (error != 0)
		return;
	dma->mapped = true;
	if (nseg < 1 || nseg > HDA_BDL_MAX)
		goto invalid;
	bdl = (struct hdac_bdle *)dma->bdl.dma_vaddr;
	offset = 0;
	for (i = 0; i < nseg; i++) {
		if ((segs[i].ds_addr & (HDA_DMA_ALIGNMENT - 1)) != 0 ||
		    segs[i].ds_len == 0 || (segs[i].ds_len & 1) != 0 ||
		    segs[i].ds_len > dma->size - offset)
			goto invalid;
		hdac_sof_set_bdle(&bdl[i], segs[i].ds_addr, segs[i].ds_len);
		offset += segs[i].ds_len;
	}
	if (offset != dma->size)
		goto invalid;
	if (nseg == 1) {
		/* LVI must describe at least two entries. */
		hdac_sof_set_bdle(&bdl[0], segs[0].ds_addr, HDA_DMA_ALIGNMENT);
		hdac_sof_set_bdle(&bdl[1], segs[0].ds_addr + HDA_DMA_ALIGNMENT,
		    dma->size - HDA_DMA_ALIGNMENT);
		nseg = 2;
	}
	dma->ndesc = nseg;
	return;

invalid:
	dma->error = EINVAL;
}

static void
hdac_sof_dma_free(struct hdac_softc *sc, struct hdac_sof_dma *dma)
{

	hdac_dma_free(sc, &dma->iccmax_bdl);
	hdac_dma_free(sc, &dma->iccmax);
	hdac_dma_free(sc, &dma->page_table);
	hdac_dma_free(sc, &dma->capture_bdl);
	hdac_dma_free(sc, &dma->capture);
	if (dma->mapped) {
		if (dma->ndesc != 0)
			bus_dmamap_sync(dma->tag, dma->map, BUS_DMASYNC_POSTWRITE);
		bus_dmamap_unload(dma->tag, dma->map);
	}
	if (dma->data != NULL)
		bus_dmamem_free(dma->tag, dma->data, dma->map);
	if (dma->tag != NULL)
		bus_dma_tag_destroy(dma->tag);
	hdac_dma_free(sc, &dma->bdl);
}

static int
hdac_sof_dma_prepare(struct hdac_softc *sc, struct hdac_sof_dma *dma,
    const void *payload, size_t size)
{
	int error, flags;

	if (size <= HDA_DMA_ALIGNMENT || (size & 1) != 0 ||
	    size > HDA_BDL_MAX * PAGE_SIZE)
		return (EINVAL);
	memset(dma, 0, sizeof(*dma));
	dma->size = size;
	error = hdac_dma_alloc(sc, &dma->bdl,
	    HDA_BDL_MAX * sizeof(struct hdac_bdle));
	if (error != 0)
		return (error);
	error = bus_dma_tag_create(bus_get_dma_tag(sc->dev), HDA_DMA_ALIGNMENT,
	    0, sc->support_64bit ? BUS_SPACE_MAXADDR : BUS_SPACE_MAXADDR_32BIT,
	    BUS_SPACE_MAXADDR, NULL, NULL, size, HDA_BDL_MAX, PAGE_SIZE, 0,
	    NULL, NULL, &dma->tag);
	if (error != 0)
		goto fail;
	flags = (sc->flags & HDAC_F_DMA_NOCACHE) ? BUS_DMA_NOCACHE :
	    BUS_DMA_COHERENT;
	error = bus_dmamem_alloc(dma->tag, &dma->data, flags, &dma->map);
	if (error != 0)
		goto fail;
	error = bus_dmamap_load(dma->tag, dma->map, dma->data, size,
	    hdac_sof_dma_load, dma, BUS_DMA_NOWAIT);
	if (error == 0)
		error = dma->error;
	if (error != 0)
		goto fail;
	memcpy(dma->data, payload, size);
	bus_dmamap_sync(dma->tag, dma->map, BUS_DMASYNC_PREWRITE);
	bus_dmamap_sync(dma->bdl.dma_tag, dma->bdl.dma_map,
	    BUS_DMASYNC_PREWRITE);
	return (0);

fail:
	hdac_sof_dma_free(sc, dma);
	return (error);
}

static void
hdac_sof_stream_save(struct hdac_softc *sc, unsigned int off,
    unsigned int ppctl, struct hdac_sof_stream_regs *saved)
{

	saved->pp = HDAC_READ_4(&sc->mem, ppctl);
	saved->ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL2);
	saved->bdl = (uint64_t)HDAC_READ_4(&sc->mem, off + HDAC_SDBDPU) << 32;
	saved->bdl |= HDAC_READ_4(&sc->mem, off + HDAC_SDBDPL);
	saved->cbl = HDAC_READ_4(&sc->mem, off + HDAC_SDCBL);
	saved->lvi = HDAC_READ_2(&sc->mem, off + HDAC_SDLVI);
	saved->fmt = HDAC_READ_2(&sc->mem, off + HDAC_SDFMT);
}

static void
hdac_sof_stream_restore(struct hdac_softc *sc, unsigned int off,
    unsigned int ppctl, const struct hdac_sof_stream_regs *saved)
{

	HDAC_WRITE_2(&sc->mem, off + HDAC_SDFMT, saved->fmt);
	HDAC_WRITE_2(&sc->mem, off + HDAC_SDLVI, saved->lvi);
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDCBL, saved->cbl);
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPL, (uint32_t)saved->bdl);
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPU,
	    (uint32_t)(saved->bdl >> 32));
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL2, saved->ctl);
	HDAC_WRITE_4(&sc->mem, ppctl, saved->pp);
	(void)HDAC_READ_4(&sc->mem, ppctl);
}

static int
hdac_sof_dsp_wait(struct resource *dsp, bus_size_t reg, uint32_t mask,
    uint32_t expected, int timeout)
{
	sbintime_t deadline;
	uint32_t value;

	deadline = sbinuptime() + mstosbt(timeout);
	for (;;) {
		value = bus_read_4(dsp, reg);
		if (value == UINT32_MAX)
			return (ENXIO);
		if ((value & mask) == expected)
			return (0);
		if (sbinuptime() >= deadline)
			break;
		pause_sbt("sofdsp", SBT_1MS, 0, C_HARDCLOCK);
	}
	return (ETIMEDOUT);
}

static int
hdac_sof_rom_init(struct resource *dsp, unsigned int tag)
{
	uint32_t core, ack;
	int error;

	core = bus_read_4(dsp, HDAC_SOF_ADSPCS);
	if (core == UINT32_MAX)
		return (ENXIO);
	core |= HDAC_SOF_CORE_STALL | HDAC_SOF_CORE_RESET | HDAC_SOF_CORE_POWER;
	bus_write_4(dsp, HDAC_SOF_ADSPCS, core);
	error = hdac_sof_dsp_wait(dsp, HDAC_SOF_ADSPCS, HDAC_SOF_CORE_POWERED,
	    HDAC_SOF_CORE_POWERED, 50);
	if (error != 0)
		return (error);
	ack = bus_read_4(dsp, HDAC_SOF_IPC_ACK);
	if (ack == UINT32_MAX)
		return (ENXIO);
	if ((ack & HDAC_SOF_IPC_DONE) != 0)
		bus_write_4(dsp, HDAC_SOF_IPC_ACK, HDAC_SOF_IPC_DONE);
	bus_write_4(dsp, HDAC_SOF_IPC_REQ, HDAC_SOF_IPC_BUSY |
	    HDAC_SOF_ROM_CONTROL | HDAC_SOF_ROM_PURGE | ((tag - 1) << 9));
	bus_write_4(dsp, HDAC_SOF_ADSPCS, core & ~HDAC_SOF_CORE_RESET);
	error = hdac_sof_dsp_wait(dsp, HDAC_SOF_ADSPCS, HDAC_SOF_CORE_RESET,
	    0, 50);
	if (error != 0)
		return (error);
	bus_write_4(dsp, HDAC_SOF_ADSPCS,
	    core & ~(HDAC_SOF_CORE_RESET | HDAC_SOF_CORE_STALL));
	error = hdac_sof_dsp_wait(dsp, HDAC_SOF_IPC_ACK, HDAC_SOF_IPC_DONE,
	    HDAC_SOF_IPC_DONE, 500);
	if (error != 0)
		return (error);
	bus_write_4(dsp, HDAC_SOF_IPC_ACK, HDAC_SOF_IPC_DONE);
	return (hdac_sof_dsp_wait(dsp, HDAC_SOF_ROM_STATUS, HDAC_SOF_ROM_STATE,
	    HDAC_SOF_ROM_READY, 300));
}

static int
hdac_sof_rom_power_down(struct resource *dsp)
{
	uint32_t core;

	core = bus_read_4(dsp, HDAC_SOF_ADSPCS);
	if (core == UINT32_MAX)
		return (ENXIO);
	core |= HDAC_SOF_CORE_STALL | HDAC_SOF_CORE_RESET;
	bus_write_4(dsp, HDAC_SOF_ADSPCS, core);
	bus_write_4(dsp, HDAC_SOF_ADSPCS, core & ~HDAC_SOF_CORE_POWER);
	return (hdac_sof_dsp_wait(dsp, HDAC_SOF_ADSPCS, HDAC_SOF_CORE_POWERED,
	    0, 50));
}

static int
hdac_sof_stream_run(struct hdac_softc *sc, unsigned int off, bool run)
{
	uint8_t ctl;
	int i;

	ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
	ctl = run ? ctl | HDAC_SDCTL_RUN : ctl & ~HDAC_SDCTL_RUN;
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL0, ctl);
	for (i = 0; i < 100; i++) {
		ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
		if (ctl == UINT8_MAX)
			return (ENXIO);
		if (((ctl & HDAC_SDCTL_RUN) != 0) == run)
			return (0);
		pause_sbt("sofdma", SBT_1MS, 0, C_HARDCLOCK);
	}
	return (ETIMEDOUT);
}

static int
hdac_sof_ipc3_ready(struct resource *dsp, struct hdac_sof_ipc3 *ipc)
{
	uint32_t size, cmd, abi;
	int error;

	error = hdac_sof_dsp_wait(dsp, HDAC_SOF_IPC_TARGET,
	    HDAC_SOF_IPC_BUSY, HDAC_SOF_IPC_BUSY, 1000);
	if (error != 0)
		return (error);

	size = bus_read_4(dsp, HDAC_SOF_IPC3_BOOT_MAILBOX);
	cmd = bus_read_4(dsp, HDAC_SOF_IPC3_BOOT_MAILBOX + sizeof(uint32_t));
	error = EPROTO;
	if (size >= HDAC_SOF_IPC3_READY_SIZE && size <= HDAC_SOF_IPC3_MAX_MSG &&
	    (cmd & HDAC_SOF_IPC3_CMD_MASK) == HDAC_SOF_IPC3_READY) {
		abi = bus_read_4(dsp, HDAC_SOF_IPC3_BOOT_MAILBOX +
		    HDAC_SOF_IPC3_ABI_OFFSET);
		error = EPROTONOSUPPORT;
		if (abi >> 24 == HDAC_SOF_IPC3_ABI_MAJOR) {
			ipc->abi = abi;
			error = 0;
		}
	}
	bus_write_4(dsp, HDAC_SOF_IPC_TARGET, HDAC_SOF_IPC_BUSY);
	bus_write_4(dsp, HDAC_SOF_IPC_TARGET_ACK, HDAC_SOF_IPC_DONE);
	return (error);
}

/*
 * The caller owns the boot-time mailbox. After a timeout the DSP must be
 * reset before another request can be sent.
 */
static int
hdac_sof_ipc3_send(struct resource *dsp, const struct hdac_sof_ipc3 *ipc,
    const uint8_t *request, size_t length, uint8_t *reply, size_t capacity)
{
	const struct hdac_sof_mailbox *box = &ipc->host;
	uint32_t word, size, cmd, req_cmd, status;
	uint8_t bytes[sizeof(uint32_t)];
	size_t pos, n;
	int error;

	if (length < HDAC_SOF_IPC3_HEADER_SIZE || length > box->size ||
	    length > HDAC_SOF_IPC3_MAX_MSG || le32dec(request) != length ||
	    capacity < HDAC_SOF_IPC3_REPLY_SIZE)
		return (EINVAL);
	error = hdac_sof_dsp_wait(dsp, HDAC_SOF_IPC_REQ, HDAC_SOF_IPC_BUSY,
	    0, 500);
	if (error != 0)
		return (error);
	word = bus_read_4(dsp, HDAC_SOF_IPC_ACK);
	if (word == UINT32_MAX)
		return (ENXIO);
	if ((word & HDAC_SOF_IPC_DONE) != 0)
		return (EBUSY);

	for (pos = 0; pos < length; pos += sizeof(bytes)) {
		n = MIN(sizeof(bytes), length - pos);
		memset(bytes, 0, sizeof(bytes));
		memcpy(bytes, request + pos, n);
		bus_write_4(dsp, box->offset + pos, le32dec(bytes));
	}
	bus_barrier(dsp, box->offset, roundup2(length, sizeof(bytes)),
	    BUS_SPACE_BARRIER_WRITE);
	bus_write_4(dsp, HDAC_SOF_IPC_REQ, HDAC_SOF_IPC_BUSY);
	error = hdac_sof_dsp_wait(dsp, HDAC_SOF_IPC_ACK, HDAC_SOF_IPC_DONE,
	    HDAC_SOF_IPC_DONE, 500);
	if (error != 0)
		return (error);

	bus_barrier(dsp, box->offset, HDAC_SOF_IPC3_MAX_MSG,
	    BUS_SPACE_BARRIER_READ);
	size = bus_read_4(dsp, box->offset);
	cmd = bus_read_4(dsp, box->offset + sizeof(uint32_t));
	status = bus_read_4(dsp, box->offset + 2 * sizeof(uint32_t));
	req_cmd = le32dec(request + sizeof(uint32_t));
	error = EPROTO;
	if (size >= HDAC_SOF_IPC3_REPLY_SIZE && size <= box->size &&
	    size <= HDAC_SOF_IPC3_MAX_MSG &&
	    ((cmd & HDAC_SOF_IPC3_CMD_MASK) == HDAC_SOF_IPC3_REPLY ||
	     cmd == req_cmd || (req_cmd == HDAC_SOF_IPC3_PCM_PARAMS &&
	     cmd == HDAC_SOF_IPC3_PCM_REPLY))) {
		if (status != 0)
			error = (int32_t)status < 0 ? EIO : EPROTO;
		else if (size > capacity)
			error = EMSGSIZE;
		else {
			le32enc(reply, size);
			le32enc(reply + sizeof(uint32_t), cmd);
			le32enc(reply + 2 * sizeof(uint32_t), status);
			for (pos = HDAC_SOF_IPC3_REPLY_SIZE; pos < size;
			    pos += sizeof(bytes)) {
				word = bus_read_4(dsp, box->offset + pos);
				le32enc(bytes, word);
				memcpy(reply + pos, bytes,
				    MIN(sizeof(bytes), size - pos));
			}
			error = 0;
		}
	}
	bus_write_4(dsp, HDAC_SOF_IPC_ACK, HDAC_SOF_IPC_DONE);
	return (error);
}

static int
hdac_sof_ipc3_check(struct resource *dsp, const struct hdac_sof_ipc3 *ipc)
{
	uint8_t request[HDAC_SOF_IPC3_PM_CTX_BYTES] = {0};
	uint8_t reply[HDAC_SOF_IPC3_REPLY_SIZE];

	/* The context-size query leaves the running pipelines unchanged. */
	le32enc(request, sizeof(request));
	le32enc(request + sizeof(uint32_t), HDAC_SOF_IPC3_PM_CTX_SIZE);
	return (hdac_sof_ipc3_send(dsp, ipc, request, sizeof(request),
	    reply, sizeof(reply)));
}

static int
hdac_sof_ipc3_dmic_setup(struct resource *dsp, const struct hdac_sof_ipc3 *ipc,
    const struct hdac_sof_dmic_pcm pcm[2]);

static int
hdac_sof_capture_alloc(struct hdac_softc *sc, struct hdac_sof_dma *dma)
{
	struct hdac_bdle *bdl;
	uint8_t *table;
	uint64_t addr, pair;
	unsigned int i, n;
	int error;

	error = hdac_dma_alloc_aligned(sc, &dma->capture,
	    HDAC_SOF_CAPTURE_PAGES * PAGE_SIZE, PAGE_SIZE,
	    BUS_SPACE_MAXADDR_32BIT);
	if (error != 0)
		return (error);
	error = hdac_dma_alloc(sc, &dma->capture_bdl,
	    HDAC_SOF_CAPTURE_PAGES * sizeof(*bdl));
	if (error != 0)
		return (error);
	error = hdac_dma_alloc_aligned(sc, &dma->page_table,
	    HDAC_SOF_CAPTURE_PAGES * 5 / 2, HDA_DMA_ALIGNMENT,
	    BUS_SPACE_MAXADDR_32BIT);
	if (error != 0)
		return (error);

	addr = dma->capture.dma_paddr;
	bdl = (struct hdac_bdle *)dma->capture_bdl.dma_vaddr;
	table = (uint8_t *)dma->page_table.dma_vaddr;
	for (i = 0; i < HDAC_SOF_CAPTURE_PAGES; i++)
		hdac_sof_set_bdle(&bdl[i], addr + i * PAGE_SIZE, PAGE_SIZE);
	for (i = 0; i < HDAC_SOF_CAPTURE_PAGES; i += 2) {
		pair = (addr + i * PAGE_SIZE) >> PAGE_SHIFT;
		pair |= ((addr + (i + 1) * PAGE_SIZE) >> PAGE_SHIFT) << 20;
		for (n = 0; n < 5; n++)
			*table++ = pair >> (8 * n);
	}
	bus_dmamap_sync(dma->page_table.dma_tag, dma->page_table.dma_map,
	    BUS_DMASYNC_PREWRITE);
	bus_dmamap_sync(dma->capture_bdl.dma_tag, dma->capture_bdl.dma_map,
	    BUS_DMASYNC_PREWRITE);
	return (0);
}

static int
hdac_sof_pcm_params(struct resource *dsp, const struct hdac_sof_ipc3 *ipc,
    uint32_t table, uint32_t id, unsigned int tag,
    const struct hdac_sof_dmic_pcm *pcm)
{
	uint8_t msg[HDAC_SOF_IPC3_PCM_BYTES] = {0};
	uint8_t reply[20];
	int error;

	le32enc(msg, sizeof(msg));
	le32enc(msg + 4, HDAC_SOF_IPC3_PCM_PARAMS);
	le32enc(msg + 8, id);
	le32enc(msg + 24, sizeof(msg) - 24);
	le32enc(msg + 32, table);
	le32enc(msg + 36, HDAC_SOF_CAPTURE_PAGES);
	le32enc(msg + 40, HDAC_SOF_CAPTURE_PAGES * PAGE_SIZE);
	le32enc(msg + 56, 1);
	le32enc(msg + 60, 2);
	le32enc(msg + 68, pcm->rate);
	le16enc(msg + 72, tag);
	le16enc(msg + 74, pcm->channels);
	le16enc(msg + 76, 4);
	le16enc(msg + 78, 4);
	if (ipc->abi >= 0x0300a000) {
		le32enc(msg + 80, PAGE_SIZE);
		le16enc(msg + 84, 1);
	}
	error = hdac_sof_ipc3_send(dsp, ipc, msg, sizeof(msg), reply,
	    sizeof(reply));
	if (error != 0)
		return (error);
	if (le32dec(reply) != sizeof(reply) || le32dec(reply + 12) != id)
		return (EPROTO);
	return (0);
}

static int
hdac_sof_pcm_trigger(struct resource *dsp, const struct hdac_sof_ipc3 *ipc,
    uint32_t cmd, uint32_t id)
{
	uint8_t msg[12], reply[12];

	le32enc(msg, sizeof(msg));
	le32enc(msg + 4, cmd);
	le32enc(msg + 8, id);
	return (hdac_sof_ipc3_send(dsp, ipc, msg, sizeof(msg), reply,
	    sizeof(reply)));
}

static int
hdac_sof_capture_start(struct hdac_softc *sc, struct resource *dsp,
    unsigned int ppctl, const struct hdac_sof_ipc3 *ipc,
    const struct hdac_sof_dmic_pcm *pcm, struct hdac_sof_dma *dma,
    uint32_t id, struct hdac_sof_capture *state)
{
	uint64_t bdl;
	uint16_t format;
	uint8_t ctl;
	unsigned int off, tag;
	int error, ss;

	if ((pcm->formats & (1U << 10)) == 0)
		return (EOPNOTSUPP);
	if (state->reserved)
		return (EBUSY);
	hdac_lock(sc);
	for (ss = 0; ss < sc->num_iss; ss++) {
		off = ss << 5;
		ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
		if (sc->streams[ss].stream == 0 &&
		    (ctl & (HDAC_SDCTL_RUN | HDAC_SDCTL_SRST)) == 0)
			break;
	}
	if (ss == sc->num_iss) {
		hdac_unlock(sc);
		return (EBUSY);
	}
	tag = ss + 1;
	sc->streams[ss].stream = tag;
	state->off = off;
	state->ss = ss;
	state->id = id;
	state->reserved = true;
	hdac_sof_stream_save(sc, off, ppctl, &state->saved);
	format = (pcm->rate == 16000 ? 2U << 8 : 0) | 0x40 |
	    (pcm->channels - 1);
	bdl = dma->capture_bdl.dma_paddr;
	HDAC_WRITE_4(&sc->mem, ppctl, state->saved.pp | (1U << ss));
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL2,
	    (state->saved.ctl & ~HDAC_SDCTL2_STRM_MASK) |
	    (tag << HDAC_SDCTL2_STRM_SHIFT));
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPL, (uint32_t)bdl);
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPU, (uint32_t)(bdl >> 32));
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDCBL, dma->capture.dma_size);
	HDAC_WRITE_2(&sc->mem, off + HDAC_SDLVI, HDAC_SOF_CAPTURE_PAGES - 1);
	HDAC_WRITE_2(&sc->mem, off + HDAC_SDFMT, format);
	hdac_unlock(sc);

	bus_dmamap_sync(dma->capture.dma_tag, dma->capture.dma_map,
	    BUS_DMASYNC_PREWRITE | BUS_DMASYNC_PREREAD);
	error = hdac_sof_pcm_params(dsp, ipc, dma->page_table.dma_paddr,
	    id, tag, pcm);
	state->pending = error == ETIMEDOUT;
	if (error != 0)
		return (error);
	state->params = true;
	state->initial_pos = HDAC_READ_4(&sc->mem, off + HDAC_SDLPIB);
	error = hdac_sof_stream_run(sc, off, true);
	if (error != 0)
		return (error);
	error = hdac_sof_pcm_trigger(dsp, ipc, HDAC_SOF_IPC3_PCM_START, id);
	state->pending = error == ETIMEDOUT;
	state->started = error == 0;
	return (error);
}

static int
hdac_sof_capture_stop(struct hdac_softc *sc, struct resource *dsp,
    unsigned int ppctl, const struct hdac_sof_ipc3 *ipc,
    struct hdac_sof_dma *dma, struct hdac_sof_capture *state, int *stop_error)
{
	int error, second;

	*stop_error = 0;
	if (!state->reserved)
		return (0);
	error = 0;
	if (state->started && !state->pending) {
		error = hdac_sof_pcm_trigger(dsp, ipc, HDAC_SOF_IPC3_PCM_STOP,
		    state->id);
		state->pending = error == ETIMEDOUT;
		if (error == 0)
			state->started = false;
	}
	*stop_error = hdac_sof_stream_run(sc, state->off, false);
	if (*stop_error != 0)
		return (*stop_error);
	if (state->params && !state->pending) {
		second = hdac_sof_pcm_trigger(dsp, ipc, HDAC_SOF_IPC3_PCM_FREE,
		    state->id);
		if (error == 0)
			error = second;
	}
	bus_dmamap_sync(dma->capture.dma_tag, dma->capture.dma_map,
	    BUS_DMASYNC_POSTREAD | BUS_DMASYNC_POSTWRITE);
	hdac_lock(sc);
	state->saved.pp = (HDAC_READ_4(&sc->mem, ppctl) & ~(1U << state->ss)) |
	    (state->saved.pp & (1U << state->ss));
	hdac_sof_stream_restore(sc, state->off, ppctl, &state->saved);
	sc->streams[state->ss].stream = 0;
	memset(state, 0, sizeof(*state));
	hdac_unlock(sc);
	return (error);
}

static int
hdac_sof_capture_test(struct hdac_softc *sc, struct resource *dsp,
    unsigned int ppctl, const struct hdac_sof_ipc3 *ipc,
    const struct hdac_sof_dmic_pcm *pcm, struct hdac_sof_dma *dma,
    uint32_t id, int *stop_error)
{
	struct hdac_sof_capture state = {0};
	const uint8_t *samples;
	sbintime_t deadline;
	uint32_t next;
	size_t i;
	int error, second;

	memset(dma->capture.dma_vaddr, 0x55, dma->capture.dma_size);
	error = hdac_sof_capture_start(sc, dsp, ppctl, ipc, pcm, dma, id,
	    &state);
	if (error == 0) {
		deadline = sbinuptime() + mstosbt(250);
		for (;;) {
			next = HDAC_READ_4(&sc->mem, state.off + HDAC_SDLPIB);
			if (next < dma->capture.dma_size &&
			    next != state.initial_pos)
				break;
			if (sbinuptime() >= deadline) {
				error = ETIMEDOUT;
				break;
			}
			pause_sbt("sofpcm", SBT_1MS, 0, C_HARDCLOCK);
		}
	}
	second = hdac_sof_capture_stop(sc, dsp, ppctl, ipc, dma, &state,
	    stop_error);
	if (error == 0)
		error = second;
	if (error == 0) {
		samples = (const uint8_t *)dma->capture.dma_vaddr;
		for (i = 0; i < dma->capture.dma_size; i++)
			if (samples[i] != 0x55)
				break;
		if (i == dma->capture.dma_size)
			error = EIO;
	}
	return (error);
}

static int
hdac_sof_load_firmware(struct hdac_softc *sc, struct resource *dsp,
    unsigned int ppctl, struct hdac_sof_dma *dma, unsigned int off,
    unsigned int tag, int *stop_error)
{
	struct hdac_sof_stream_regs saved;
	struct hdac_bdle *bdl;
	uint64_t addr;
	uint8_t ctl, guardband, ltrp;
	unsigned int input, ss;
	int error, input_error;

	*stop_error = 0;
	if (rman_get_size(sc->mem.mem_res) <= HDAC_SOF_LTRP)
		return (ENXIO);
	error = hdac_dma_alloc(sc, &dma->iccmax, PAGE_SIZE);
	if (error == 0)
		error = hdac_dma_alloc(sc, &dma->iccmax_bdl, 2 * sizeof(*bdl));
	if (error != 0)
		return (error);

	bdl = (struct hdac_bdle *)dma->iccmax_bdl.dma_vaddr;
	addr = dma->iccmax.dma_paddr;
	hdac_sof_set_bdle(&bdl[0], addr, PAGE_SIZE / 2);
	hdac_sof_set_bdle(&bdl[1], addr + PAGE_SIZE / 2, PAGE_SIZE / 2);
	bus_dmamap_sync(dma->iccmax_bdl.dma_tag, dma->iccmax_bdl.dma_map,
	    BUS_DMASYNC_PREWRITE);

	hdac_lock(sc);
	for (ss = 0; ss < sc->num_iss && ss < 30; ss++) {
		input = ss << 5;
		ctl = HDAC_READ_1(&sc->mem, input + HDAC_SDCTL0);
		if (sc->streams[ss].stream == 0 &&
		    (ctl & (HDAC_SDCTL_RUN | HDAC_SDCTL_SRST)) == 0)
			break;
	}
	if (ss >= sc->num_iss || ss >= 30) {
		hdac_unlock(sc);
		return (EBUSY);
	}
	hdac_sof_stream_save(sc, input, ppctl, &saved);
	sc->streams[ss].stream = ss + 1;
	addr = dma->iccmax_bdl.dma_paddr;
	HDAC_WRITE_4(&sc->mem, input + HDAC_SDBDPL, (uint32_t)addr);
	HDAC_WRITE_4(&sc->mem, input + HDAC_SDBDPU, (uint32_t)(addr >> 32));
	HDAC_WRITE_4(&sc->mem, input + HDAC_SDCBL, PAGE_SIZE);
	HDAC_WRITE_2(&sc->mem, input + HDAC_SDLVI, 1);
	HDAC_WRITE_4(&sc->mem, ppctl, saved.pp | (1U << ss));

	/* Keep the capture stream running until the DSP has entered firmware. */
	ltrp = HDAC_READ_1(&sc->mem, HDAC_SOF_LTRP);
	guardband = ltrp & HDAC_SOF_LTRP_GB_MASK;
	HDAC_WRITE_1(&sc->mem, HDAC_SOF_LTRP,
	    (ltrp & ~HDAC_SOF_LTRP_GB_MASK) |
	    (HDAC_SOF_LTRP_GB_US & HDAC_SOF_LTRP_GB_MASK));
	hdac_unlock(sc);

	bus_dmamap_sync(dma->iccmax.dma_tag, dma->iccmax.dma_map,
	    BUS_DMASYNC_PREREAD);
	error = hdac_sof_stream_run(sc, input, true);
	if (error == 0)
		error = hdac_sof_rom_init(dsp, tag);
	if (error == 0) {
		error = hdac_sof_stream_run(sc, off, true);
		if (error == 0)
			error = hdac_sof_dsp_wait(dsp, HDAC_SOF_ROM_STATUS,
			    HDAC_SOF_ROM_STATE, HDAC_SOF_FW_ENTERED, 3000);
		*stop_error = hdac_sof_stream_run(sc, off, false);
	}
	input_error = hdac_sof_stream_run(sc, input, false);

	hdac_lock(sc);
	ltrp = HDAC_READ_1(&sc->mem, HDAC_SOF_LTRP);
	HDAC_WRITE_1(&sc->mem, HDAC_SOF_LTRP,
	    (ltrp & ~HDAC_SOF_LTRP_GB_MASK) | guardband);
	if (input_error == 0) {
		saved.pp = (HDAC_READ_4(&sc->mem, ppctl) & ~(1U << ss)) |
		    (saved.pp & (1U << ss));
		hdac_sof_stream_restore(sc, input, ppctl, &saved);
		sc->streams[ss].stream = 0;
	}
	hdac_unlock(sc);

	if (input_error == 0) {
		bus_dmamap_sync(dma->iccmax.dma_tag, dma->iccmax.dma_map,
		    BUS_DMASYNC_POSTREAD);
		bus_dmamap_sync(dma->iccmax_bdl.dma_tag, dma->iccmax_bdl.dma_map,
		    BUS_DMASYNC_POSTWRITE);
	} else if (*stop_error == 0)
		*stop_error = input_error;
	return (error);
}

static int
hdac_sof_stream_prepare(struct hdac_softc *sc, unsigned int pp_cap,
    struct hdac_sof_dma *dma, struct hdac_sof_ipc3 *ipc,
    const struct hdac_sof_dmic_pcm *pcm, bool capture, unsigned int *stream,
    struct resource **resident)
{
	struct hdac_sof_stream_regs saved;
	struct resource *dsp;
	uint64_t bdl;
	uint32_t pp, spib, spibctl;
	uint8_t ctl;
	unsigned int off, ppctl, spib_base, spib_off;
	int error, power_error, rid, ss, stop_error, tag;

	rid = PCIR_BAR(4);
	dsp = bus_alloc_resource_any(sc->dev, SYS_RES_MEMORY, &rid, RF_ACTIVE);
	if (dsp == NULL)
		return (ENXIO);
	if (rman_get_size(dsp) < HDAC_SOF_ROM_STATUS + sizeof(uint32_t)) {
		error = ENXIO;
		goto out;
	}
	if (ipc != NULL && (rman_get_size(dsp) <
	    HDAC_SOF_IPC3_BOOT_MAILBOX + HDAC_SOF_IPC3_MAX_MSG ||
	    rman_get_size(dsp) < ipc->host.offset + ipc->host.size ||
	    rman_get_size(dsp) < ipc->dsp.offset + ipc->dsp.size)) {
		error = ENXIO;
		goto out;
	}
	if (capture && pcm != NULL) {
		error = hdac_sof_capture_alloc(sc, dma);
		if (error != 0)
			goto out;
	}

	error = EBUSY;
	ppctl = pp_cap + HDAC_SOF_PPCTL;
	hdac_lock(sc);
	for (ss = sc->num_iss; ss < sc->num_iss + sc->num_oss && ss < 30; ss++) {
		off = ss << 5;
		if (sc->streams[ss].stream == 0 &&
		    (HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0) &
		    (HDAC_SDCTL_RUN | HDAC_SDCTL_SRST)) == 0)
			break;
	}
	if (ss >= sc->num_iss + sc->num_oss || ss >= 30)
		goto unlock;
	tag = ss - sc->num_iss + 1;
	hdac_sof_stream_save(sc, off, ppctl, &saved);

	bdl = dma->bdl.dma_paddr;
	pp = HDAC_SOF_PPCTL_ENABLE | (1U << ss);
	ctl = (saved.ctl & ~HDAC_SDCTL2_STRM_MASK) |
	    (tag << HDAC_SDCTL2_STRM_SHIFT);
	HDAC_WRITE_4(&sc->mem, ppctl, saved.pp | pp);
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL2, ctl);
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPL, (uint32_t)bdl);
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPU, (uint32_t)(bdl >> 32));
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDCBL, dma->size);
	HDAC_WRITE_2(&sc->mem, off + HDAC_SDLVI, dma->ndesc - 1);
	HDAC_WRITE_2(&sc->mem, off + HDAC_SDFMT, HDAC_SOF_CL_FORMAT);
	error = EIO;
	if ((HDAC_READ_4(&sc->mem, ppctl) & pp) == pp &&
	    (HDAC_READ_1(&sc->mem, off + HDAC_SDCTL2) & HDAC_SDCTL2_STRM_MASK)
	    == (ctl & HDAC_SDCTL2_STRM_MASK) &&
	    HDAC_READ_2(&sc->mem, off + HDAC_SDFMT) == HDAC_SOF_CL_FORMAT &&
	    HDAC_READ_2(&sc->mem, off + HDAC_SDLVI) == dma->ndesc - 1 &&
	    HDAC_READ_4(&sc->mem, off + HDAC_SDCBL) == dma->size &&
	    HDAC_READ_4(&sc->mem, off + HDAC_SDBDPL) == (uint32_t)bdl &&
	    HDAC_READ_4(&sc->mem, off + HDAC_SDBDPU) == (uint32_t)(bdl >> 32)) {
		*stream = tag;
		error = 0;
	}
	if (error == 0 && ipc != NULL) {
		spib_base = hdac_sof_find_cap(sc, HDAC_SOF_CAP_SPIB);
		spib_off = spib_base + HDAC_SOF_SPIB_BASE +
		    ss * HDAC_SOF_SPIB_STRIDE;
		if (spib_base != 0 && spib_off + sizeof(uint32_t) >
		    rman_get_size(sc->mem.mem_res)) {
			error = ENXIO;
			goto restore;
		}
		spib = spibctl = 0;
		if (spib_base != 0) {
			spibctl = HDAC_READ_4(&sc->mem,
			    spib_base + HDAC_SOF_SPIBCTL);
			spib = HDAC_READ_4(&sc->mem, spib_off);
			HDAC_WRITE_4(&sc->mem, spib_base + HDAC_SOF_SPIBCTL,
			    spibctl | (1U << ss));
			HDAC_WRITE_4(&sc->mem, spib_off, dma->size);
		}
		sc->streams[ss].stream = tag;
		hdac_unlock(sc);
		error = hdac_sof_load_firmware(sc, dsp, ppctl, dma, off, tag,
		    &stop_error);
		if (error == 0 && stop_error == 0)
			error = hdac_sof_ipc3_ready(dsp, ipc);
		if (error == 0 && stop_error == 0)
			error = hdac_sof_ipc3_check(dsp, ipc);
		if (error == 0 && stop_error == 0 && pcm != NULL)
			error = hdac_sof_ipc3_dmic_setup(dsp, ipc, pcm);
		if (error == 0 && stop_error == 0 && capture && pcm != NULL)
			error = hdac_sof_capture_test(sc, dsp, ppctl, ipc,
			    &pcm[0], dma, 1, &stop_error);
		if (error == 0 && stop_error == 0 && capture && pcm != NULL)
			error = hdac_sof_capture_test(sc, dsp, ppctl, ipc,
			    &pcm[1], dma, 9, &stop_error);
		power_error = 0;
		if (resident == NULL || error != 0 || stop_error != 0)
			power_error = hdac_sof_rom_power_down(dsp);
		else
			saved.pp |= HDAC_SOF_PPCTL_ENABLE;
		hdac_lock(sc);
		if (stop_error != 0 ||
		    ((capture || resident != NULL) && power_error != 0)) {
			/* Keep the descriptors mapped until controller reset. */
			sc->sof_dma = dma;
			error = stop_error != 0 ? stop_error : power_error;
			goto unlock;
		}
		sc->streams[ss].stream = 0;
		if (spib_base != 0) {
			HDAC_WRITE_4(&sc->mem, spib_off, spib);
			HDAC_WRITE_4(&sc->mem, spib_base + HDAC_SOF_SPIBCTL,
			    spibctl);
		}
		if (error == 0)
			error = power_error;
	}
restore:
	hdac_sof_stream_restore(sc, off, ppctl, &saved);
unlock:
	hdac_unlock(sc);
out:
	if (error == 0 && resident != NULL)
		*resident = dsp;
	else
		bus_release_resource(sc->dev, SYS_RES_MEMORY, rid, dsp);
	return (error);
}

static int
hdac_sof_tplg_dmic_path(const uint8_t *data, uint32_t count, uint32_t index,
    struct hdac_sof_dmic_pcm pcm[2])
{
	static const char *const hosts[] = {"PCM6C", "PCM7C"};
	static const char *const dais[] = {"DMIC0.IN", "DMIC1.IN"};
	const char *route, *sink, *source;
	unsigned int endpoint, i, step;
	uint32_t used;
	int match;

	for (endpoint = 0; endpoint < nitems(hosts); endpoint++) {
		sink = hosts[endpoint];
		used = 0;
		for (step = 0; step < count; step++) {
			match = -1;
			for (i = 0; i < count; i++) {
				route = (const char *)data +
				    i * HDAC_SOF_TPLG_ROUTE_SIZE;
				if (strncmp(route, sink, HDAC_SOF_TPLG_NAME_SIZE)
				    != 0)
					continue;
				if (match != -1)
					return (EINVAL);
				match = i;
			}
			if (match == -1) {
				if (step == 0)
					break;
				return (EINVAL);
			}
			if (count != HDAC_SOF_TPLG_DMIC_ROUTES ||
			    (used & (1U << match)) != 0)
				return (EINVAL);
			used |= 1U << match;
			route = (const char *)data +
			    match * HDAC_SOF_TPLG_ROUTE_SIZE;
			source = route + 2 * HDAC_SOF_TPLG_NAME_SIZE;
			if (route[HDAC_SOF_TPLG_NAME_SIZE] != '\0' ||
			    source[0] == '\0' ||
			    memchr(source, '\0', HDAC_SOF_TPLG_NAME_SIZE) == NULL)
				return (EINVAL);
			pcm[endpoint].nodes[step] = sink;
			pcm[endpoint].nodes[step + 1] = source;
			if (strcmp(source, dais[endpoint]) == 0) {
				if (step + 1 != count || pcm[endpoint].routes != 0)
					return (EINVAL);
				pcm[endpoint].pipeline = index;
				pcm[endpoint].routes = count;
				break;
			}
			sink = source;
		}
		if (step == count && count != 0)
			return (EINVAL);
	}
	return (0);
}

static int
hdac_sof_tplg_tuples(const uint8_t *p, size_t len)
{
	uint32_t size, type, count, elem;

	while (len != 0) {
		if (len < HDAC_SOF_TPLG_TUPLE_HDR)
			return (EINVAL);
		size = le32dec(p);
		type = le32dec(p + 4);
		count = le32dec(p + 8);
		if (size < HDAC_SOF_TPLG_TUPLE_HDR || size > len || type > 5)
			return (EINVAL);
		elem = type == 0 ? 20 : type == 1 ? 48 : 8;
		if ((size - HDAC_SOF_TPLG_TUPLE_HDR) % elem != 0 ||
		    count != (size - HDAC_SOF_TPLG_TUPLE_HDR) / elem)
			return (EINVAL);
		p += size;
		len -= size;
	}
	return (0);
}

static int
hdac_sof_tplg_dmic_widgets(const uint8_t *p, size_t len, uint32_t count,
    struct hdac_sof_dmic_pcm *pcm)
{
	static const uint32_t types[] = {12, 16, 4, 16, 18, 16, 14};
	const uint8_t *widget;
	uint32_t type, ctl, extra, size;
	unsigned int i;
	int error;

	while (count-- != 0) {
		if (len < HDAC_SOF_TPLG_WIDGET_SIZE ||
		    le32dec(p) != HDAC_SOF_TPLG_WIDGET_SIZE)
			return (EINVAL);
		widget = p;
		type = le32dec(p + 4);
		ctl = le32dec(p + HDAC_SOF_TPLG_WIDGET_CTLS);
		extra = le32dec(p + HDAC_SOF_TPLG_WIDGET_PRIVATE);
		p += HDAC_SOF_TPLG_WIDGET_SIZE;
		len -= HDAC_SOF_TPLG_WIDGET_SIZE;
		if (extra > len)
			return (EINVAL);
		error = hdac_sof_tplg_tuples(p, extra);
		if (error != 0)
			return (error);
		p += extra;
		len -= extra;
		while (ctl-- != 0) {
			if (len < HDAC_SOF_TPLG_CTL_HDR + sizeof(uint32_t) ||
			    le32dec(p) != HDAC_SOF_TPLG_CTL_HDR)
				return (EINVAL);
			switch (le32dec(p + 4)) {
			case HDAC_SOF_TPLG_CTL_MIXER:
				size = HDAC_SOF_TPLG_CTL_MIXER_SIZE;
				break;
			case HDAC_SOF_TPLG_CTL_BYTES:
				size = HDAC_SOF_TPLG_CTL_BYTES_SIZE;
				break;
			default:
				return (EOPNOTSUPP);
			}
			if (size > len || le32dec(p + HDAC_SOF_TPLG_CTL_HDR) != size)
				return (EINVAL);
			extra = le32dec(p + size - sizeof(uint32_t));
			len -= size;
			if (extra > len)
				return (EINVAL);
			p += size + (size_t)extra;
			len -= extra;
		}
		if (type == HDAC_SOF_TPLG_DAPM_SCHEDULER) {
			if (pcm->scheduler != NULL ||
			    strncmp((const char *)widget + 52,
			    pcm->nodes[HDAC_SOF_TPLG_DMIC_ROUTES],
			    HDAC_SOF_TPLG_NAME_SIZE) != 0)
				return (EINVAL);
			pcm->scheduler = widget;
			continue;
		}
		for (i = 0; i < nitems(types); i++) {
			if (strncmp((const char *)widget + 8, pcm->nodes[i],
			    HDAC_SOF_TPLG_NAME_SIZE) != 0)
				continue;
			if (pcm->widgets[i] != NULL || type != types[i])
				return (EINVAL);
			pcm->widgets[i] = widget;
			break;
		}
		if (i == nitems(types))
			return (EINVAL);
	}
	return (len == 0 ? 0 : EINVAL);
}

static int
hdac_sof_tplg_dmic_components(const uint8_t *p, size_t len,
    struct hdac_sof_dmic_pcm pcm[2])
{
	uint32_t payload, type, index;
	unsigned int i, n;
	int error;

	/* The PCM and route pass already checked all block boundaries. */
	while (len != 0) {
		payload = le32dec(p + 24);
		type = le32dec(p + 12);
		index = le32dec(p + 28);
		for (i = 0; i < 2; i++) {
			if (type != HDAC_SOF_TPLG_WIDGET_TYPE ||
			    index != pcm[i].pipeline)
				continue;
			error = hdac_sof_tplg_dmic_widgets(
			    p + HDAC_SOF_TPLG_BLOCK_SIZE, payload,
			    le32dec(p + 32), &pcm[i]);
			if (error != 0)
				return (error);
		}
		p += HDAC_SOF_TPLG_BLOCK_SIZE + (size_t)payload;
		len -= HDAC_SOF_TPLG_BLOCK_SIZE + (size_t)payload;
	}
	for (i = 0; i < 2; i++) {
		if (pcm[i].scheduler == NULL)
			return (ENOENT);
		for (n = 0; n < nitems(pcm[i].widgets); n++)
			if (pcm[i].widgets[n] == NULL)
				return (ENOENT);
	}
	return (0);
}

static int
hdac_sof_tplg_dmic_dai(const uint8_t *p, size_t len, uint32_t format,
    unsigned int index, struct hdac_sof_dmic_pcm *pcm)
{
	static const uint8_t offsets[] = {
		4, 8, 12, 28, 30, 32, 0, 0, 16, 24, 44,
	};
	const uint8_t *elem;
	uint8_t *params, *pdm;
	uint32_t size, type, n, token, value, field, mask, seen, controllers;
	uint32_t pdm_seen, pdm_ids;
	unsigned int i, mics;
	bool dmic, indexed;
	int error;

	error = hdac_sof_tplg_tuples(p, len);
	if (error != 0)
		return (error);
	if (format > UINT16_MAX)
		return (EINVAL);
	params = pcm->dai + HDAC_SOF_IPC3_DAI_HDR_BYTES;
	pdm = NULL;
	seen = controllers = pdm_seen = pdm_ids = mics = 0;
	dmic = indexed = false;
	for (; len != 0; p += size, len -= size) {
		size = le32dec(p);
		type = le32dec(p + 4);
		n = le32dec(p + 8);
		elem = p + HDAC_SOF_TPLG_TUPLE_HDR;
		if (type == 1) {
			for (i = 0; i < n; i++, elem += 48) {
				if (le32dec(elem) != HDAC_SOF_TKN_DAI_TYPE)
					continue;
				if (dmic || memcmp(elem + 4, "DMIC", sizeof("DMIC"))
				    != 0)
					return (EINVAL);
				dmic = true;
			}
		}
		if (type < 2)
			continue;
		for (i = 0; i < n; i++, elem += 8) {
			token = le32dec(elem);
			value = le32dec(elem + 4);
			if (token == HDAC_SOF_TKN_DAI_INDEX) {
				if (indexed || value != index)
					return (EINVAL);
				indexed = true;
			} else if (token >= HDAC_SOF_TKN_DMIC_FIRST &&
			    token - HDAC_SOF_TKN_DMIC_FIRST < nitems(offsets)) {
				field = token - HDAC_SOF_TKN_DMIC_FIRST;
				mask = 1U << field;
				if (offsets[field] == 0 || (seen & mask) != 0)
					return (EINVAL);
				seen |= mask;
				if (field == 3 || field == 4 || field == 9) {
					if (value > UINT16_MAX)
						return (EINVAL);
					le16enc(params + offsets[field], value);
				} else
					le32enc(params + offsets[field], value);
			} else if (token >= HDAC_SOF_TKN_PDM_FIRST &&
			    token <= HDAC_SOF_TKN_PDM_FIRST + 6) {
				field = token - HDAC_SOF_TKN_PDM_FIRST;
				if (field == 0) {
					if (controllers == HDAC_SOF_IPC3_PDM_MAX ||
					    (pdm != NULL && pdm_seen != 0x7f) ||
					    value >= HDAC_SOF_IPC3_PDM_MAX ||
					    (pdm_ids & (1U << value)) != 0)
						return (EINVAL);
					pdm_ids |= 1U << value;
					pdm = params + HDAC_SOF_IPC3_DMIC_BYTES +
					    controllers++ * HDAC_SOF_IPC3_PDM_BYTES;
					pdm_seen = 0;
				}
				mask = 1U << field;
				if (pdm == NULL || (pdm_seen & mask) != 0 ||
				    (field != 0 && value > (field == 6 ? 15 : 1)))
					return (EINVAL);
				pdm_seen |= mask;
				le16enc(pdm + 4 + field * sizeof(uint16_t), value);
				if (field == 1 || field == 2)
					mics += value;
			}
		}
	}
	if (!dmic || !indexed || seen != 0x73f || pdm_seen != 0x7f ||
	    le32dec(params + 4) != 1 || le32dec(params + 8) < 100000 ||
	    le32dec(params + 8) > le32dec(params + 12) ||
	    le32dec(params + 16) != pcm->rate ||
	    (le16dec(params + 24) != 16 && le16dec(params + 24) != 32) ||
	    le16dec(params + 28) < 20 || le16dec(params + 30) > 80 ||
	    le16dec(params + 28) > le16dec(params + 30) ||
	    le32dec(params + 32) != controllers || mics != pcm->channels)
		return (EINVAL);

	le32enc(pcm->dai, sizeof(pcm->dai));
	le32enc(pcm->dai + 4, HDAC_SOF_IPC3_DAI_CONFIG);
	le32enc(pcm->dai + 8, HDAC_SOF_IPC3_DAI_DMIC);
	le32enc(pcm->dai + 12, index);
	le16enc(pcm->dai + 16, format);
	return (0);
}

static int
hdac_sof_tplg_dmic_links(const uint8_t *p, size_t len,
    struct hdac_sof_dmic_pcm pcm[2])
{
	const uint8_t *link, *widget;
	uint32_t payload, count, extra;
	size_t remain;
	unsigned int i;
	int error;

	while (len != 0) {
		payload = le32dec(p + 24);
		if (le32dec(p + 12) != HDAC_SOF_TPLG_LINK_TYPE)
			goto next;
		count = le32dec(p + 32);
		link = p + HDAC_SOF_TPLG_BLOCK_SIZE;
		remain = payload;
		while (count-- != 0) {
			if (remain < HDAC_SOF_TPLG_LINK_SIZE ||
			    le32dec(link) != HDAC_SOF_TPLG_LINK_SIZE)
				return (EINVAL);
			extra = le32dec(link + HDAC_SOF_TPLG_LINK_PRIVATE);
			remain -= HDAC_SOF_TPLG_LINK_SIZE;
			if (extra > remain)
				return (EINVAL);
			for (i = 0; i < 2; i++) {
				widget = pcm[i].widgets[HDAC_SOF_TPLG_DMIC_ROUTES];
				if (strncmp((const char *)link + 8,
				    (const char *)widget + 52,
				    HDAC_SOF_TPLG_NAME_SIZE) != 0)
					continue;
				if (le32dec(pcm[i].dai) != 0 ||
				    le32dec(link + HDAC_SOF_TPLG_LINK_HW_COUNT) != 1)
					return (EINVAL);
				error = hdac_sof_tplg_dmic_dai(
				    link + HDAC_SOF_TPLG_LINK_SIZE, extra,
				    le32dec(link + HDAC_SOF_TPLG_LINK_HW_FMT), i,
				    &pcm[i]);
				if (error != 0)
					return (error);
			}
			link += HDAC_SOF_TPLG_LINK_SIZE + (size_t)extra;
			remain -= extra;
		}
		if (remain != 0)
			return (EINVAL);
next:
		p += HDAC_SOF_TPLG_BLOCK_SIZE + (size_t)payload;
		len -= HDAC_SOF_TPLG_BLOCK_SIZE + (size_t)payload;
	}
	return (le32dec(pcm[0].dai) != 0 && le32dec(pcm[1].dai) != 0 ?
	    0 : ENOENT);
}

static int
hdac_sof_tplg_dmic(const uint8_t *p, size_t len, unsigned int channels,
    struct hdac_sof_dmic_pcm pcm[2])
{
	static const char *const names[] = {"DMIC", "DMIC16kHz"};
	const uint8_t *obj, *caps;
	uint32_t payload, type, count, extra, id, rate;
	unsigned int i;
	size_t remain;
	int error;

	memset(pcm, 0, 2 * sizeof(*pcm));
	while (len != 0) {
		if (len < HDAC_SOF_TPLG_BLOCK_SIZE ||
		    le32dec(p) != HDAC_SOF_TPLG_MAGIC ||
		    le32dec(p + 4) != HDAC_SOF_TPLG_ABI ||
		    le32dec(p + 16) != HDAC_SOF_TPLG_BLOCK_SIZE)
			return (EINVAL);
		payload = le32dec(p + 24);
		if (payload > len - HDAC_SOF_TPLG_BLOCK_SIZE)
			return (EINVAL);
		count = le32dec(p + 32);
		type = le32dec(p + 12);
		if (type == HDAC_SOF_TPLG_GRAPH_TYPE) {
			if (payload % HDAC_SOF_TPLG_ROUTE_SIZE != 0 ||
			    count != payload / HDAC_SOF_TPLG_ROUTE_SIZE)
				return (EINVAL);
			error = hdac_sof_tplg_dmic_path(p + HDAC_SOF_TPLG_BLOCK_SIZE,
			    count, le32dec(p + 28), pcm);
			if (error != 0)
				return (error);
			goto next;
		}
		if (type != HDAC_SOF_TPLG_PCM_TYPE)
			goto next;
		if (count > payload / HDAC_SOF_TPLG_PCM_SIZE)
			return (EINVAL);
		obj = p + HDAC_SOF_TPLG_BLOCK_SIZE;
		remain = payload;
		while (count-- != 0) {
			if (remain < HDAC_SOF_TPLG_PCM_SIZE ||
			    le32dec(obj) != HDAC_SOF_TPLG_PCM_SIZE)
				return (EINVAL);
			extra = le32dec(obj + HDAC_SOF_TPLG_PCM_PRIVATE);
			remain -= HDAC_SOF_TPLG_PCM_SIZE;
			if (extra > remain)
				return (EINVAL);
			id = le32dec(obj + HDAC_SOF_TPLG_PCM_ID);
			if (id == 6 || id == 7) {
				i = id - 6;
				rate = i == 0 ? 48000 : 16000;
				caps = obj + HDAC_SOF_TPLG_PCM_CAPS;
				if (pcm[i].rate != 0 ||
				    le32dec(obj + HDAC_SOF_TPLG_PCM_CAPTURE) != 1 ||
				    memcmp(obj + sizeof(uint32_t), names[i],
				    strlen(names[i]) + 1) != 0 ||
				    le32dec(caps) != HDAC_SOF_TPLG_CAP_SIZE ||
				    le32dec(caps + 60) != rate ||
				    le32dec(caps + 64) != rate ||
				    le32dec(caps + 68) != channels ||
				    le32dec(caps + 72) != channels ||
				    le64dec(caps + 48) == 0)
					return (EINVAL);
				pcm[i].formats = le64dec(caps + 48);
				pcm[i].rate = rate;
				pcm[i].channels = channels;
			}
			obj += HDAC_SOF_TPLG_PCM_SIZE + (size_t)extra;
			remain -= extra;
		}
		if (remain != 0)
			return (EINVAL);
next:
		p += HDAC_SOF_TPLG_BLOCK_SIZE + (size_t)payload;
		len -= HDAC_SOF_TPLG_BLOCK_SIZE + (size_t)payload;
	}
	if (pcm[0].rate == 0 || pcm[1].rate == 0 ||
	    pcm[0].routes == 0 || pcm[1].routes == 0)
		return (ENOENT);
	if (pcm[0].pipeline == pcm[1].pipeline)
		return (EINVAL);
	return (0);
}

static const void *
hdac_sof_widget_token(const uint8_t *widget, uint32_t type, uint32_t token)
{
	const uint8_t *p, *elem;
	uint32_t len, size, stride, i, count;

	p = widget + HDAC_SOF_TPLG_WIDGET_SIZE;
	len = le32dec(widget + HDAC_SOF_TPLG_WIDGET_PRIVATE);
	stride = type == 0 ? 20 : type == 1 ? 48 : 8;
	for (; len != 0; p += size, len -= size) {
		size = le32dec(p);
		if (le32dec(p + 4) != type)
			continue;
		count = le32dec(p + 8);
		elem = p + HDAC_SOF_TPLG_TUPLE_HDR;
		for (i = 0; i < count; i++, elem += stride)
			if (le32dec(elem) == token)
				return (elem + sizeof(uint32_t));
	}
	return (NULL);
}

static uint32_t
hdac_sof_widget_word(const uint8_t *widget, uint32_t token)
{
	const void *value;

	value = hdac_sof_widget_token(widget, 4, token);
	return (value == NULL ? 0 : le32dec(value));
}

static int
hdac_sof_ipc3_widget(const struct hdac_sof_dmic_pcm *pcm, unsigned int node,
    uint32_t id, uint8_t *msg)
{
	const uint8_t *widget, *ctl, *data;
	const void *uuid, *format;
	uint8_t *config;
	uint32_t cmd, type, data_size, size;

	widget = pcm->widgets[node];
	ctl = widget + HDAC_SOF_TPLG_WIDGET_SIZE +
	    le32dec(widget + HDAC_SOF_TPLG_WIDGET_PRIVATE);
	memset(msg, 0, HDAC_SOF_IPC3_MAX_MSG);
	cmd = HDAC_SOF_IPC3_COMP_NEW;
	config = msg + HDAC_SOF_IPC3_COMP_HDR;
	switch (le32dec(widget + 4)) {
	case 12: /* Host capture. */
		type = 1;
		size = 76;
		le32enc(msg + 64, 1);
		le32enc(msg + 72, hdac_sof_widget_word(widget, 353));
		break;
	case 14: /* DMIC DAI. */
		type = 2;
		size = 80;
		le32enc(msg + 64, 1);
		le32enc(msg + 68, le32dec(pcm->dai + 12));
		le32enc(msg + 72, HDAC_SOF_IPC3_DAI_DMIC);
		break;
	case 4: /* Capture volume. */
		if (le32dec(widget + HDAC_SOF_TPLG_WIDGET_CTLS) == 0 ||
		    le32dec(ctl + 4) != HDAC_SOF_TPLG_CTL_MIXER ||
		    le32dec(ctl + 72) != 1 ||
		    (int32_t)le32dec(ctl + 76) != -5000 ||
		    le32dec(ctl + 80) != 100 || le32dec(ctl + 84) != 1 ||
		    le32dec(ctl + 212) != 70)
			return (EOPNOTSUPP);
		type = 5;
		size = 84;
		le32enc(msg + 64, le32dec(ctl + 224));
		/* The supported scale mutes at step zero and ends at +20 dB. */
		le32enc(msg + 72, 10 * 65536);
		le32enc(msg + 76, hdac_sof_widget_word(widget, 250));
		le32enc(msg + 80, hdac_sof_widget_word(widget, 251));
		break;
	case 16: /* Buffer. */
		cmd = HDAC_SOF_IPC3_BUFFER_NEW;
		type = 12;
		size = 44;
		le32enc(msg + 28, hdac_sof_widget_word(widget, 100));
		le32enc(msg + 32, hdac_sof_widget_word(widget, 101));
		le32enc(msg + 36, hdac_sof_widget_word(widget, 102));
		break;
	case 18: /* EQIIR processing, including the coefficients. */
		if (le32dec(widget + HDAC_SOF_TPLG_WIDGET_CTLS) != 1 ||
		    le32dec(ctl + 4) != HDAC_SOF_TPLG_CTL_BYTES ||
		    le32dec(ctl + HDAC_SOF_TPLG_CTL_BYTES_SIZE - 4) <
		    HDAC_SOF_IPC3_ABI_HEADER)
			return (EINVAL);
		data = ctl + HDAC_SOF_TPLG_CTL_BYTES_SIZE;
		data_size = le32dec(data + 8);
		size = 100;
		if (le32dec(data) != HDAC_SOF_IPC3_ABI_MAGIC ||
		    data_size > le32dec(data - 4) - HDAC_SOF_IPC3_ABI_HEADER ||
		    data_size > HDAC_SOF_IPC3_MAX_MSG - size -
		    HDAC_SOF_IPC3_UUID_BYTES)
			return (EINVAL);
		type = 13;
		le32enc(msg + 64, data_size);
		memcpy(msg + size, data + HDAC_SOF_IPC3_ABI_HEADER, data_size);
		size += data_size;
		break;
	default:
		return (EOPNOTSUPP);
	}
	if (cmd == HDAC_SOF_IPC3_COMP_NEW) {
		uuid = hdac_sof_widget_token(widget, 0, 405);
		if (uuid == NULL)
			return (EINVAL);
		memcpy(msg + size, uuid, HDAC_SOF_IPC3_UUID_BYTES);
		size += HDAC_SOF_IPC3_UUID_BYTES;
		le32enc(msg + 24, HDAC_SOF_IPC3_UUID_BYTES);
		le32enc(config, HDAC_SOF_IPC3_COMP_CONFIG);
		le32enc(config + 8, hdac_sof_widget_word(widget, 400));
		le32enc(config + 12, hdac_sof_widget_word(widget, 401));
		format = hdac_sof_widget_token(widget, 1, 402);
		if (format != NULL) {
			if (memcmp(format, "s32le", sizeof("s32le")) != 0)
				return (EOPNOTSUPP);
			le32enc(config + 20, 2);
		}
	}
	le32enc(msg, size);
	le32enc(msg + 4, cmd);
	le32enc(msg + 8, id);
	le32enc(msg + 12, type);
	le32enc(msg + 16, pcm->pipeline);
	le32enc(msg + 20, hdac_sof_widget_word(widget, 404));
	return (0);
}

static int
hdac_sof_ipc3_cmd(struct resource *dsp, const struct hdac_sof_ipc3 *ipc,
    const uint8_t *msg)
{
	uint8_t reply[20];

	return (hdac_sof_ipc3_send(dsp, ipc, msg, le32dec(msg), reply,
	    sizeof(reply)));
}

static int
hdac_sof_ipc3_dmic_setup(struct resource *dsp, const struct hdac_sof_ipc3 *ipc,
    const struct hdac_sof_dmic_pcm pcm[2])
{
	uint8_t msg[HDAC_SOF_IPC3_MAX_MSG];
	const uint8_t *sched;
	uint32_t base, pipe;
	unsigned int i, n;
	int error;

	for (i = 0; i < 2; i++) {
		base = 1 + i * (HDAC_SOF_TPLG_DMIC_NODES + 1);
		pipe = base + HDAC_SOF_TPLG_DMIC_NODES;
		sched = pcm[i].scheduler;
		for (n = 0; n < HDAC_SOF_TPLG_DMIC_NODES; n++) {
			error = hdac_sof_ipc3_widget(&pcm[i], n, base + n, msg);
			if (error == 0)
				error = hdac_sof_ipc3_cmd(dsp, ipc, msg);
			if (error != 0)
				return (error);
		}
		memset(msg, 0, 48);
		le32enc(msg, 48);
		le32enc(msg + 4, HDAC_SOF_IPC3_PIPE_NEW);
		le32enc(msg + 8, pipe);
		le32enc(msg + 12, pcm[i].pipeline);
		le32enc(msg + 16, base + HDAC_SOF_TPLG_DMIC_ROUTES);
		le32enc(msg + 20, hdac_sof_widget_word(sched, 203));
		le32enc(msg + 24, hdac_sof_widget_word(sched, 200));
		le32enc(msg + 28, hdac_sof_widget_word(sched, 201));
		le32enc(msg + 32, hdac_sof_widget_word(sched, 202));
		le32enc(msg + 36, hdac_sof_widget_word(sched, 204));
		le32enc(msg + 44, hdac_sof_widget_word(sched, 205));
		error = hdac_sof_ipc3_cmd(dsp, ipc, msg);
		if (error != 0)
			return (error);
		for (n = HDAC_SOF_TPLG_DMIC_ROUTES; n > 0; n--) {
			le32enc(msg, 16);
			le32enc(msg + 4, HDAC_SOF_IPC3_COMP_CONNECT);
			le32enc(msg + 8, base + n);
			le32enc(msg + 12, base + n - 1);
			error = hdac_sof_ipc3_cmd(dsp, ipc, msg);
			if (error != 0)
				return (error);
		}
		error = hdac_sof_ipc3_cmd(dsp, ipc, pcm[i].dai);
		if (error != 0)
			return (error);
		le32enc(msg, 12);
		le32enc(msg + 4, HDAC_SOF_IPC3_PIPE_COMPLETE);
		le32enc(msg + 8, pipe);
		error = hdac_sof_ipc3_cmd(dsp, ipc, msg);
		if (error != 0)
			return (error);
	}
	return (0);
}

static const struct firmware *
hdac_sof_tplg_load(device_t dev, unsigned int channels,
    struct hdac_sof_dmic_pcm pcm[2])
{
	const struct firmware *tplg;
	const char *name;
	int error;

	switch (channels) {
	case 2:
		name = "intel/sof-tplg/sof-hda-generic-2ch.tplg";
		break;
	case 4:
		name = "intel/sof-tplg/sof-hda-generic-4ch.tplg";
		break;
	default:
		return (NULL);
	}
	tplg = firmware_get_flags(name, FIRMWARE_GET_NOWARN);
	if (tplg == NULL)
		return (NULL);
	error = hdac_sof_tplg_dmic(tplg->data, tplg->datasize, channels, pcm);
	if (error == 0)
		error = hdac_sof_tplg_dmic_components(tplg->data, tplg->datasize,
		    pcm);
	if (error == 0)
		error = hdac_sof_tplg_dmic_links(tplg->data, tplg->datasize, pcm);
	if (error == 0)
		device_printf(dev,
		    "SOF topology DMIC: %u channels, %u Hz pipeline %u, "
		    "%u Hz pipeline %u\n", pcm[0].channels, pcm[0].rate,
		    pcm[0].pipeline, pcm[1].rate, pcm[1].pipeline);
	else if (bootverbose)
		device_printf(dev, "Invalid SOF DMIC topology: %d\n", error);
	if (error == 0)
		return (tplg);
	firmware_put(tplg, FIRMWARE_UNLOAD);
	return (NULL);
}

static void
hdac_sof_pcm_interrupt(void *arg, int pending __unused)
{
	struct hdac_sof_pcm *pcm = arg;

	chn_intr(pcm->channel);
}

static void
hdac_sof_pcm_stream_intr(device_t dev, int dir __unused, int stream __unused)
{
	struct hdac_sof_pcm *pcm = device_get_ivars(dev);

	taskqueue_enqueue(taskqueue_thread, &pcm->intr_task);
}

static void
hdac_sof_pcm_irq(struct hdac_sof_pcm *pcm, bool enable)
{
	struct hdac_sof_capture *state = &pcm->state;
	struct hdac_softc *sc = pcm->runtime->sc;
	struct hdac_stream *stream;
	uint32_t mask;
	uint8_t ctl;

	if (!state->reserved)
		return;
	hdac_lock(sc);
	stream = &sc->streams[state->ss];
	stream->dev = enable ? pcm->dev : NULL;
	stream->running = enable;
	stream->dir = 0;
	stream->blksz = PAGE_SIZE;
	stream->format = HDAC_READ_2(&sc->mem, state->off + HDAC_SDFMT);
	mask = HDAC_READ_4(&sc->mem, HDAC_INTCTL);
	ctl = HDAC_READ_1(&sc->mem, state->off + HDAC_SDCTL0);
	if (enable) {
		mask |= 1U << state->ss;
		ctl |= HDAC_SDCTL_IOCE;
	} else {
		mask &= ~(1U << state->ss);
		ctl &= ~HDAC_SDCTL_IOCE;
	}
	HDAC_WRITE_1(&sc->mem, state->off + HDAC_SDSTS,
	    HDAC_SDSTS_DESE | HDAC_SDSTS_FIFOE | HDAC_SDSTS_BCIS);
	HDAC_WRITE_1(&sc->mem, state->off + HDAC_SDCTL0, ctl);
	HDAC_WRITE_4(&sc->mem, HDAC_INTCTL, mask);
	hdac_poll_reinit(sc);
	hdac_unlock(sc);
}

static int
hdac_sof_pcm_stop(struct hdac_sof_pcm *pcm)
{
	struct hdac_sof_runtime *rt = pcm->runtime;
	int error, stop_error;

	hdac_sof_pcm_irq(pcm, false);
	error = hdac_sof_capture_stop(rt->sc, rt->dsp,
	    rt->pp_cap + HDAC_SOF_PPCTL, &rt->ipc, &pcm->dma,
	    &pcm->state, &stop_error);
	if (error != 0)
		rt->failed = true;
	return (error);
}

static int
hdac_sof_pcm_start(struct hdac_sof_pcm *pcm)
{
	struct hdac_sof_runtime *rt = pcm->runtime;
	const struct hdac_sof_dmic_pcm *topology;
	int error;

	if (rt->suspended || rt->dsp == NULL || rt->failed)
		return (ENXIO);
	if (pcm->state.reserved)
		return (EBUSY);
	topology = &rt->topology[pcm - rt->pcm];
	memset(pcm->dma.capture.dma_vaddr, 0, pcm->dma.capture.dma_size);
	error = hdac_sof_capture_start(rt->sc, rt->dsp,
	    rt->pp_cap + HDAC_SOF_PPCTL, &rt->ipc, topology, &pcm->dma,
	    pcm->id, &pcm->state);
	if (error == 0)
		hdac_sof_pcm_irq(pcm, true);
	else if (pcm->state.reserved) {
		rt->failed = true;
		hdac_sof_pcm_stop(pcm);
	}
	return (error);
}

static void *
hdac_sof_channel_init(kobj_t obj __unused, void *arg, struct snd_dbuf *buf,
    struct pcm_channel *channel, int dir)
{
	struct hdac_sof_pcm *pcm = arg;

	if (dir != PCMDIR_REC ||
	    sndbuf_setup(buf, pcm->dma.capture.dma_vaddr,
	    pcm->dma.capture.dma_size) != 0 ||
	    sndbuf_resize(buf, HDAC_SOF_CAPTURE_PAGES, PAGE_SIZE) != 0)
		return (NULL);
	pcm->channel = channel;
	return (pcm);
}

static int
hdac_sof_channel_setformat(kobj_t obj __unused, void *arg, uint32_t format)
{
	struct hdac_sof_pcm *pcm = arg;

	return (format == pcm->formats[0] ? 0 : EINVAL);
}

static uint32_t
hdac_sof_channel_setspeed(kobj_t obj __unused, void *arg, uint32_t speed __unused)
{
	struct hdac_sof_pcm *pcm = arg;

	return (pcm->caps.minspeed);
}

static uint32_t
hdac_sof_channel_setblocksize(kobj_t obj __unused, void *arg __unused,
    uint32_t size __unused)
{

	return (PAGE_SIZE);
}

static int
hdac_sof_channel_trigger(kobj_t obj __unused, void *arg, int go)
{
	struct hdac_sof_pcm *pcm = arg;
	struct hdac_sof_runtime *rt = pcm->runtime;
	int error;

	if (!PCMTRIG_COMMON(go))
		return (0);
	CHN_UNLOCK(pcm->channel);
	sx_xlock(&rt->lock);
	CHN_LOCK(pcm->channel);
	if (pcm->channel->trigger != go) {
		sx_xunlock(&rt->lock);
		return (0);
	}
	CHN_UNLOCK(pcm->channel);
	if (go == PCMTRIG_START)
		error = hdac_sof_pcm_start(pcm);
	else {
		pcm->restart = false;
		error = rt->suspended ? 0 : hdac_sof_pcm_stop(pcm);
	}
	sx_xunlock(&rt->lock);
	CHN_LOCK(pcm->channel);
	return (error);
}

static uint32_t
hdac_sof_channel_getptr(kobj_t obj __unused, void *arg)
{
	struct hdac_sof_pcm *pcm = arg;
	struct hdac_softc *sc = pcm->runtime->sc;
	uint32_t pos;

	pos = 0;
	hdac_lock(sc);
	if (pcm->state.reserved && sc->streams[pcm->state.ss].dev == pcm->dev) {
		bus_dmamap_sync(pcm->dma.capture.dma_tag,
		    pcm->dma.capture.dma_map, BUS_DMASYNC_POSTREAD);
		pos = HDAC_READ_4(&sc->mem, pcm->state.off + HDAC_SDLPIB);
	}
	hdac_unlock(sc);
	return (pos < pcm->dma.capture.dma_size ? pos : 0);
}

static struct pcmchan_caps *
hdac_sof_channel_getcaps(kobj_t obj __unused, void *arg)
{
	struct hdac_sof_pcm *pcm = arg;

	return (&pcm->caps);
}

static kobj_method_t hdac_sof_channel_methods[] = {
	KOBJMETHOD(channel_init, hdac_sof_channel_init),
	KOBJMETHOD(channel_setformat, hdac_sof_channel_setformat),
	KOBJMETHOD(channel_setspeed, hdac_sof_channel_setspeed),
	KOBJMETHOD(channel_setblocksize, hdac_sof_channel_setblocksize),
	KOBJMETHOD(channel_trigger, hdac_sof_channel_trigger),
	KOBJMETHOD(channel_getptr, hdac_sof_channel_getptr),
	KOBJMETHOD(channel_getcaps, hdac_sof_channel_getcaps),
	KOBJMETHOD_END
};
CHANNEL_DECLARE(hdac_sof_channel);

static int
hdac_sof_pcm_probe(device_t dev)
{
	struct hdac_sof_pcm *pcm = device_get_ivars(dev);

	if (pcm == NULL || pcm->runtime == NULL)
		return (ENXIO);
	device_set_desc(dev, pcm->id == 1 ? "Intel SOF Digital Microphone" :
	    "Intel SOF Digital Microphone (16 kHz)");
	return (BUS_PROBE_DEFAULT);
}

static int
hdac_sof_pcm_attach(device_t dev)
{
	struct hdac_sof_pcm *pcm = device_get_ivars(dev);
	int error;

	pcm_init(dev, pcm);
	pcm_setflags(dev, pcm_getflags(dev) | SD_F_MPSAFE);
	error = pcm_addchan(dev, PCMDIR_REC, &hdac_sof_channel_class, pcm);
	if (error != 0) {
		pcm_register(dev, "on Intel SOF");
		pcm_unregister(dev);
		return (error);
	}
	error = pcm_register(dev, "on Intel SOF");
	if (error != 0)
		pcm_unregister(dev);
	return (error);
}

static int
hdac_sof_pcm_detach(device_t dev)
{
	struct hdac_sof_pcm *pcm = device_get_ivars(dev);
	struct hdac_sof_runtime *rt = pcm->runtime;

	sx_xlock(&rt->lock);
	pcm->restart = false;
	if (!rt->suspended)
		hdac_sof_pcm_stop(pcm);
	sx_xunlock(&rt->lock);
	taskqueue_drain(taskqueue_thread, &pcm->intr_task);
	return (pcm_unregister(dev));
}

static device_method_t hdac_sof_pcm_methods[] = {
	DEVMETHOD(device_probe, hdac_sof_pcm_probe),
	DEVMETHOD(device_attach, hdac_sof_pcm_attach),
	DEVMETHOD(device_detach, hdac_sof_pcm_detach),
	DEVMETHOD(hdac_stream_intr, hdac_sof_pcm_stream_intr),
	DEVMETHOD_END
};

static driver_t hdac_sof_pcm_driver = {
	"pcm",
	hdac_sof_pcm_methods,
	PCM_SOFTC_SIZE,
};

DRIVER_MODULE(snd_hda_sof_pcm, hdac, hdac_sof_pcm_driver, NULL, NULL);

static int
hdac_sof_runtime_attach(struct hdac_sof_runtime *rt)
{
	struct hdac_softc *sc = rt->sc;
	struct hdac_sof_pcm *pcm;
	struct hdac_bdle *bdl;
	unsigned int i, j;
	int error;

	for (i = 0; i < nitems(rt->pcm); i++) {
		pcm = &rt->pcm[i];
		pcm->runtime = rt;
		pcm->id = 1 + i * (HDAC_SOF_TPLG_DMIC_NODES + 1);
		pcm->formats[0] = SND_FORMAT(AFMT_S32_LE,
		    rt->topology[i].channels, 0);
		pcm->caps.minspeed = rt->topology[i].rate;
		pcm->caps.maxspeed = rt->topology[i].rate;
		pcm->caps.fmtlist = pcm->formats;
		TASK_INIT(&pcm->intr_task, 0, hdac_sof_pcm_interrupt, pcm);
		error = hdac_sof_capture_alloc(sc, &pcm->dma);
		if (error != 0)
			goto fail;
		bdl = (struct hdac_bdle *)pcm->dma.capture_bdl.dma_vaddr;
		for (j = 0; j < HDAC_SOF_CAPTURE_PAGES; j++)
			bdl[j].ioc = htole32(1);
		bus_dmamap_sync(pcm->dma.capture_bdl.dma_tag,
		    pcm->dma.capture_bdl.dma_map, BUS_DMASYNC_PREWRITE);
		pcm->dev = device_add_child(sc->dev, "pcm", DEVICE_UNIT_ANY);
		if (pcm->dev == NULL) {
			error = ENXIO;
			goto fail;
		}
		device_set_ivars(pcm->dev, pcm);
	}
	sx_init(&rt->lock, "hdac sof");
	return (0);

fail:
	for (j = 0; j <= i; j++) {
		pcm = &rt->pcm[j];
		if (pcm->dev != NULL)
			device_delete_child(sc->dev, pcm->dev);
		hdac_sof_dma_free(sc, &pcm->dma);
	}
	return (error);
}

static const char *
hdac_sof_firmware_name(device_t dev)
{

	switch (pci_get_devid(dev)) {
	case HDA_INTEL_TGLK:
		return ("intel/sof/sof-tgl.ri");
	case HDA_INTEL_TGLKH:
		return ("intel/sof/sof-tgl-h.ri");
	case HDA_INTEL_ELLK:
	case HDA_INTEL_ELLK2:
		return ("intel/sof/sof-ehl.ri");
	case HDA_INTEL_ADLS:
		return ("intel/sof/sof-adl-s.ri");
	case HDA_INTEL_ADLP:
	case HDA_INTEL_ADLPS:
	case HDA_INTEL_ADLM:
	case HDA_INTEL_ADLPX:
		return ("intel/sof/sof-adl.ri");
	case HDA_INTEL_ADLN:
		return ("intel/sof/sof-adl-n.ri");
	case HDA_INTEL_RPLS:
		return ("intel/sof/sof-rpl-s.ri");
	case HDA_INTEL_RPLP:
	case HDA_INTEL_RPLP2:
	case HDA_INTEL_RPLM:
	case HDA_INTEL_RPLPX:
		return ("intel/sof/sof-rpl.ri");
	default:
		return (NULL);
	}
}

static void
hdac_sof_probe_firmware(device_t dev, unsigned int channels)
{
	struct hdac_softc *sc = device_get_softc(dev);
	struct hdac_sof_dma *dma;
	struct hdac_sof_runtime *rt;
	struct resource *resident;
	struct hdac_sof_ipc3 ipc = {0};
	struct hdac_sof_dmic_pcm pcm[2];
	const struct firmware *fw, *tplg;
	size_t offset;
	unsigned int pp_cap, stream;
	int boot, error;

	pp_cap = hdac_sof_find_cap(sc, HDAC_SOF_CAP_PP);
	if (pp_cap == 0 || sc->num_oss == 0)
		return;
	SYSCTL_ADD_UINT(device_get_sysctl_ctx(dev),
	    SYSCTL_CHILDREN(device_get_sysctl_tree(dev)), OID_AUTO,
	    "sof_pp_cap", CTLFLAG_RD, NULL, pp_cap,
	    "Intel SOF processing pipe capability offset");

	fw = firmware_get_flags(hdac_sof_firmware_name(dev),
	    FIRMWARE_GET_NOWARN);
	if (fw == NULL)
		return;
	boot = 0;
	resource_int_value(device_get_name(dev), device_get_unit(dev),
	    "sof_boot", &boot);
	tplg = hdac_sof_tplg_load(dev, channels, pcm);
	resident = NULL;
	dma = malloc(sizeof(*dma), M_HDAC, M_WAITOK);
	error = hdac_sof_ipc3_payload(fw->data, fw->datasize, &offset);
	if (error == 0 && boot != 0)
		error = hdac_sof_ipc3_windows(fw->data, offset, &ipc);
	if (error == 0)
		error = hdac_sof_dma_prepare(sc, dma,
		    (const uint8_t *)fw->data + offset, fw->datasize - offset);
	if (error == 0) {
		SYSCTL_ADD_UINT(device_get_sysctl_ctx(dev),
		    SYSCTL_CHILDREN(device_get_sysctl_tree(dev)), OID_AUTO,
		    "sof_payload_bytes", CTLFLAG_RD, NULL,
		    dma->size, "Intel SOF IPC3 code loader payload size");
		error = hdac_sof_stream_prepare(sc, pp_cap, dma,
		    boot != 0 ? &ipc : NULL, tplg != NULL ? pcm : NULL,
		    boot == 2, &stream, boot == 3 && tplg != NULL ?
		    &resident : NULL);
		if (error == 0)
			SYSCTL_ADD_UINT(device_get_sysctl_ctx(dev),
			    SYSCTL_CHILDREN(device_get_sysctl_tree(dev)), OID_AUTO,
			    "sof_loader_stream", CTLFLAG_RD, NULL, stream,
			    "HDA stream tag tested for Intel SOF code loading");
		if (sc->sof_dma != dma)
			hdac_sof_dma_free(sc, dma);
	}
	if (sc->sof_dma != dma)
		free(dma, M_HDAC);
	if (resident != NULL) {
		rt = malloc(sizeof(*rt), M_HDAC, M_WAITOK | M_ZERO);
		rt->sc = sc;
		rt->dsp = resident;
		rt->ipc = ipc;
		rt->tplg = tplg;
		rt->pp_cap = pp_cap;
		memcpy(rt->topology, pcm, sizeof(rt->topology));
		error = hdac_sof_runtime_attach(rt);
		if (error == 0) {
			sc->sof = rt;
			tplg = NULL;
		} else {
			hdac_sof_rom_power_down(resident);
			bus_release_resource(dev, SYS_RES_MEMORY, PCIR_BAR(4),
			    resident);
			free(rt, M_HDAC);
		}
	}
	if (error != 0 && (boot || bootverbose))
		device_printf(dev, "Cannot prepare SOF IPC3 firmware: %d\n",
		    error);
	else if (boot)
		device_printf(dev, "SOF IPC3 ready, ABI %#x%s\n", ipc.abi,
		    sc->sof != NULL ? ", DMIC PCM enabled" :
		    tplg == NULL ? "" : boot == 2 ?
		    ", DMIC DMA advanced at 48 and 16 kHz" :
		    ", DMIC pipelines accepted");
	if (tplg != NULL)
		firmware_put(tplg, FIRMWARE_UNLOAD);
	firmware_put(fw, 0);
}

static void
hdac_sof_runtime_suspend(struct hdac_softc *sc, bool restart)
{
	struct hdac_sof_runtime *rt = sc->sof;
	struct hdac_sof_pcm *pcm;
	unsigned int i;

	if (rt == NULL)
		return;
	sx_xlock(&rt->lock);
	if (!rt->suspended) {
		for (i = 0; i < nitems(rt->pcm); i++) {
			pcm = &rt->pcm[i];
			pcm->restart = restart && pcm->state.started;
			hdac_sof_pcm_stop(pcm);
		}
		if (rt->dsp != NULL) {
			hdac_sof_rom_power_down(rt->dsp);
			bus_release_resource(sc->dev, SYS_RES_MEMORY,
			    PCIR_BAR(4), rt->dsp);
			rt->dsp = NULL;
		}
		rt->suspended = true;
	}
	sx_xunlock(&rt->lock);
	for (i = 0; i < nitems(rt->pcm); i++)
		taskqueue_drain(taskqueue_thread, &rt->pcm[i].intr_task);
}

static void
hdac_sof_runtime_reset(struct hdac_softc *sc)
{
	struct hdac_sof_runtime *rt = sc->sof;
	struct hdac_sof_capture *state;
	unsigned int i;

	if (rt == NULL)
		return;
	sx_xlock(&rt->lock);
	hdac_lock(sc);
	for (i = 0; i < nitems(rt->pcm); i++) {
		state = &rt->pcm[i].state;
		if (state->reserved) {
			sc->streams[state->ss].stream = 0;
			memset(state, 0, sizeof(*state));
		}
	}
	hdac_unlock(sc);
	sx_xunlock(&rt->lock);
}

static void
hdac_sof_runtime_resume(struct hdac_softc *sc)
{
	struct hdac_sof_runtime *rt = sc->sof;
	struct hdac_sof_dma *dma;
	const struct firmware *fw;
	size_t offset;
	unsigned int i, stream;
	int error;

	if (rt == NULL)
		return;
	sx_xlock(&rt->lock);
	if (!rt->suspended)
		goto out;
	if (sc->sof_dma != NULL)
		goto out;
	fw = firmware_get_flags(hdac_sof_firmware_name(sc->dev),
	    FIRMWARE_GET_NOWARN);
	if (fw == NULL)
		goto out;
	dma = malloc(sizeof(*dma), M_HDAC, M_WAITOK | M_ZERO);
	error = hdac_sof_ipc3_payload(fw->data, fw->datasize, &offset);
	if (error == 0)
		error = hdac_sof_dma_prepare(sc, dma,
		    (const uint8_t *)fw->data + offset, fw->datasize - offset);
	if (error == 0) {
		rt->pp_cap = hdac_sof_find_cap(sc, HDAC_SOF_CAP_PP);
		if (rt->pp_cap == 0)
			error = ENXIO;
		else
			error = hdac_sof_stream_prepare(sc, rt->pp_cap, dma,
			    &rt->ipc, rt->topology, false, &stream, &rt->dsp);
		if (sc->sof_dma != dma)
			hdac_sof_dma_free(sc, dma);
	}
	if (sc->sof_dma != dma)
		free(dma, M_HDAC);
	firmware_put(fw, 0);
	if (error != 0) {
		device_printf(sc->dev, "Cannot resume SOF IPC3 firmware: %d\n",
		    error);
		goto out;
	}
	rt->failed = false;
	rt->suspended = false;
	for (i = 0; i < nitems(rt->pcm); i++) {
		if (!rt->pcm[i].restart)
			continue;
		rt->pcm[i].restart = false;
		error = hdac_sof_pcm_start(&rt->pcm[i]);
		if (error != 0)
			device_printf(sc->dev,
			    "Cannot resume SOF DMIC capture: %d\n", error);
	}
out:
	sx_xunlock(&rt->lock);
}

static void
hdac_sof_runtime_free(struct hdac_softc *sc)
{
	struct hdac_sof_runtime *rt = sc->sof;
	unsigned int i;

	if (rt == NULL)
		return;
	for (i = 0; i < nitems(rt->pcm); i++)
		hdac_sof_dma_free(sc, &rt->pcm[i].dma);
	firmware_put(rt->tplg, FIRMWARE_UNLOAD);
	sx_destroy(&rt->lock);
	free(rt, M_HDAC);
	sc->sof = NULL;
}

static int
hdac_dmic_channels(const uint8_t *p, size_t len, unsigned int *channels)
{
	const ACPI_NHLT_GENDEVICE_CONFIG *config;
	const ACPI_NHLT_MICDEVICE_CONFIG *array;
	const ACPI_NHLT_VENDOR_MICDEVICE_CONFIG *vendor;
	size_t config_len, format_len;
	unsigned int i, count, max_channels;

	if (len < offsetof(ACPI_NHLT_CONFIG, Capabilities))
		return (EINVAL);
	config_len = le32dec(p);
	p += offsetof(ACPI_NHLT_CONFIG, Capabilities);
	len -= offsetof(ACPI_NHLT_CONFIG, Capabilities);
	if (config_len >= len)
		return (EINVAL);

	config = (const ACPI_NHLT_GENDEVICE_CONFIG *)p;
	if (config_len >= sizeof(*config) &&
	    config->ConfigType == ACPI_NHLT_CONFIGTYPE_MICARRAY) {
		if (config_len < sizeof(*array))
			return (EINVAL);
		array = (const ACPI_NHLT_MICDEVICE_CONFIG *)p;
		switch (array->ArrayType & 0xf) {
		case ACPI_NHLT_ARRAYTYPE_LINEAR2_SMALL:
		case ACPI_NHLT_ARRAYTYPE_LINEAR2_BIG:
			*channels = 2;
			return (0);
		case ACPI_NHLT_ARRAYTYPE_LINEAR4_GEO1:
		case ACPI_NHLT_ARRAYTYPE_PLANAR4_LSHAPED:
		case ACPI_NHLT_ARRAYTYPE_LINEAR4_GEO2:
			*channels = 4;
			return (0);
		case ACPI_NHLT_ARRAYTYPE_VENDOR:
			vendor = (const ACPI_NHLT_VENDOR_MICDEVICE_CONFIG *)p;
			if (config_len < sizeof(*vendor) ||
			    vendor->MicsCount > (config_len - sizeof(*vendor)) /
			    sizeof(vendor->Mics[0]))
				return (EINVAL);
			*channels = vendor->MicsCount;
			return (0);
		default:
			return (EINVAL);
		}
	}

	p += config_len;
	len -= config_len;
	count = *p++;
	len--;
	max_channels = 0;
	for (i = 0; i < count; i++) {
		if (len < offsetof(ACPI_NHLT_FORMAT_CONFIG, Config.Capabilities))
			return (EINVAL);
		format_len = le32dec(p + offsetof(ACPI_NHLT_FORMAT_CONFIG,
		    Config.CapabilitiesSize));
		max_channels = MAX(max_channels, le16dec(p +
		    offsetof(ACPI_NHLT_WAVE_FORMATEXT, ChannelCount)));
		p += offsetof(ACPI_NHLT_FORMAT_CONFIG, Config.Capabilities);
		len -= offsetof(ACPI_NHLT_FORMAT_CONFIG, Config.Capabilities);
		if (format_len > len)
			return (EINVAL);
		p += format_len;
		len -= format_len;
	}
	*channels = max_channels;
	return (0);
}

static int
hdac_nhlt_dmic_count(const ACPI_TABLE_NHLT *table, unsigned int *count)
{
	const ACPI_NHLT_ENDPOINT *endpoint;
	const uint8_t *p;
	size_t len, endpoint_len;
	unsigned int channels, i, max_channels;
	int error;

	if (table->Header.Length < sizeof(*table))
		return (EINVAL);
	p = (const uint8_t *)(table + 1);
	len = table->Header.Length - sizeof(*table);
	max_channels = 0;
	for (i = 0; i < table->EndpointsCount; i++) {
		if (len < sizeof(*endpoint))
			return (EINVAL);
		endpoint = (const ACPI_NHLT_ENDPOINT *)p;
		endpoint_len = le32dec(p);
		if (endpoint_len < sizeof(*endpoint) || endpoint_len > len)
			return (EINVAL);
		if (endpoint->LinkType == ACPI_NHLT_LINKTYPE_PDM &&
		    endpoint->Direction == ACPI_NHLT_DIR_CAPTURE) {
			error = hdac_dmic_channels(p + sizeof(*endpoint),
			    endpoint_len - sizeof(*endpoint), &channels);
			if (error != 0)
				return (error);
			max_channels = MAX(max_channels, channels);
		}
		p += endpoint_len;
		len -= endpoint_len;
	}
	*count = max_channels;
	return (0);
}

static void
hdac_dmic_configure(device_t dev)
{
	ACPI_TABLE_HEADER *header;
	struct hdac_softc *sc;
	unsigned int count;
	int error;

	if (hdac_sof_firmware_name(dev) == NULL)
		return;
	if (ACPI_FAILURE(AcpiGetTable(ACPI_SIG_NHLT, 1, &header)))
		return;
	error = hdac_nhlt_dmic_count((const ACPI_TABLE_NHLT *)header, &count);
	AcpiPutTable(header);
	if (error == 0)
		SYSCTL_ADD_UINT(device_get_sysctl_ctx(dev),
		    SYSCTL_CHILDREN(device_get_sysctl_tree(dev)), OID_AUTO,
		    "dmic_count", CTLFLAG_RD, NULL, count,
		    "Digital microphones described by ACPI NHLT");
	if (error == 0 && count != 0) {
		sc = device_get_softc(dev);
		bus_topo_lock();
		if (root_mounted())
			hdac_sof_probe_firmware(dev, count);
		else
			sc->sof_channels = count;
		bus_topo_unlock();
	}
}

static eventhandler_tag hdac_sof_root_tag;

static void
hdac_sof_mountroot(void *arg __unused)
{
	struct hdac_softc *sc;
	devclass_t dc;
	device_t dev;
	unsigned int channels;
	int unit;

	bus_topo_lock();
	dc = devclass_find("hdac");
	for (unit = 0; unit < devclass_get_maxunit(dc); unit++) {
		dev = devclass_get_device(dc, unit);
		if (dev == NULL || !device_is_attached(dev))
			continue;
		sc = device_get_softc(dev);
		channels = sc->sof_channels;
		if (channels == 0)
			continue;
		sc->sof_channels = 0;
		/* The firmware lookup can drop Giant while it sleeps. */
		device_busy(dev);
		hdac_sof_probe_firmware(dev, channels);
		if (sc->sof != NULL)
			bus_attach_children(dev);
		device_unbusy(dev);
	}
	bus_topo_unlock();
}

static int
hdac_sof_modevent(module_t mod __unused, int type, void *arg __unused)
{

	switch (type) {
	case MOD_LOAD:
		if (!root_mounted())
			hdac_sof_root_tag = EVENTHANDLER_REGISTER(mountroot,
			    hdac_sof_mountroot, NULL, EVENTHANDLER_PRI_LAST);
		break;
	case MOD_UNLOAD:
		if (hdac_sof_root_tag != NULL)
			EVENTHANDLER_DEREGISTER(mountroot, hdac_sof_root_tag);
		break;
	}
	return (0);
}
#endif

static void
hdac_attach2(void *arg)
{
	struct hdac_softc *sc;
	device_t child;
	uint32_t vendorid, revisionid;
	int i;
	uint16_t statests;

	sc = (struct hdac_softc *)arg;

	hdac_lock(sc);

	/* Remove ourselves from the config hooks */
	if (sc->intrhook.ich_func != NULL) {
		config_intrhook_disestablish(&sc->intrhook);
		sc->intrhook.ich_func = NULL;
	}

	HDA_BOOTHVERBOSE(
		device_printf(sc->dev, "Starting CORB Engine...\n");
	);
	hdac_corb_start(sc);
	HDA_BOOTHVERBOSE(
		device_printf(sc->dev, "Starting RIRB Engine...\n");
	);
	hdac_rirb_start(sc);

	/*
	 * Clear HDAC_WAKEEN as at present we have no use for SDI wake
	 * (status change) interrupts.  The documentation says that we
	 * should not make any assumptions about the state of this register
	 * and set it explicitly.
	 * NB: this needs to be done before the interrupt is enabled as
	 * the handler does not expect this interrupt source.
	 */
	HDAC_WRITE_2(&sc->mem, HDAC_WAKEEN, 0);

	/*
	 * Read and clear post-reset SDI wake status.
	 * Each set bit corresponds to a codec that came out of reset.
	 */
	statests = HDAC_READ_2(&sc->mem, HDAC_STATESTS);
	HDAC_WRITE_2(&sc->mem, HDAC_STATESTS, statests);

	HDA_BOOTHVERBOSE(
		device_printf(sc->dev,
		    "Enabling controller interrupt...\n");
	);
	HDAC_WRITE_4(&sc->mem, HDAC_GCTL, HDAC_READ_4(&sc->mem, HDAC_GCTL) |
	    HDAC_GCTL_UNSOL);
	if (sc->polling == 0) {
		HDAC_WRITE_4(&sc->mem, HDAC_INTCTL,
		    HDAC_INTCTL_CIE | HDAC_INTCTL_GIE);
	}
	DELAY(1000);

	HDA_BOOTHVERBOSE(
		device_printf(sc->dev, "Scanning HDA codecs ...\n");
	);
	hdac_unlock(sc);
	for (i = 0; i < HDAC_CODEC_MAX; i++) {
		if (HDAC_STATESTS_SDIWAKE(statests, i)) {
			HDA_BOOTHVERBOSE(
				device_printf(sc->dev,
				    "Found CODEC at address %d\n", i);
			);
			hdac_lock(sc);
			vendorid = hdac_send_command(sc, i,
			    HDA_CMD_GET_PARAMETER(0, 0x0, HDA_PARAM_VENDOR_ID));
			revisionid = hdac_send_command(sc, i,
			    HDA_CMD_GET_PARAMETER(0, 0x0, HDA_PARAM_REVISION_ID));
			hdac_unlock(sc);
			if (vendorid == HDA_INVALID &&
			    revisionid == HDA_INVALID) {
				device_printf(sc->dev,
				    "CODEC at address %d not responding!\n", i);
				continue;
			}
			sc->codecs[i].vendor_id =
			    HDA_PARAM_VENDOR_ID_VENDOR_ID(vendorid);
			sc->codecs[i].device_id =
			    HDA_PARAM_VENDOR_ID_DEVICE_ID(vendorid);
			sc->codecs[i].revision_id =
			    HDA_PARAM_REVISION_ID_REVISION_ID(revisionid);
			sc->codecs[i].stepping_id =
			    HDA_PARAM_REVISION_ID_STEPPING_ID(revisionid);
			child = device_add_child(sc->dev, "hdacc", DEVICE_UNIT_ANY);
			if (child == NULL) {
				device_printf(sc->dev,
				    "Failed to add CODEC device\n");
				continue;
			}
			device_set_ivars(child, (void *)(intptr_t)i);
			sc->codecs[i].dev = child;
		}
	}
#ifdef DEV_ACPI
	hdac_dmic_configure(sc->dev);
#endif
	bus_attach_children(sc->dev);
	SYSCTL_ADD_PROC(device_get_sysctl_ctx(sc->dev),
	    SYSCTL_CHILDREN(device_get_sysctl_tree(sc->dev)), OID_AUTO,
	    "pindump", CTLTYPE_INT | CTLFLAG_RW, sc->dev,
	    sizeof(sc->dev), sysctl_hdac_pindump, "I", "Dump pin states/data");
	SYSCTL_ADD_PROC(device_get_sysctl_ctx(sc->dev),
	    SYSCTL_CHILDREN(device_get_sysctl_tree(sc->dev)), OID_AUTO,
	    "polling", CTLTYPE_INT | CTLFLAG_RW, sc->dev,
	    sizeof(sc->dev), sysctl_hdac_polling, "I", "Enable polling mode");
}

/****************************************************************************
 * int hdac_shutdown(device_t)
 *
 * Power down HDA bus and codecs.
 ****************************************************************************/
static int
hdac_shutdown(device_t dev)
{
	struct hdac_softc *sc = device_get_softc(dev);

	HDA_BOOTHVERBOSE(
		device_printf(dev, "Shutdown...\n");
	);
	callout_drain(&sc->poll_callout);
	taskqueue_drain(taskqueue_thread, &sc->unsolq_task);
#ifdef DEV_ACPI
	hdac_sof_runtime_suspend(sc, false);
#endif
	bus_generic_shutdown(dev);

	hdac_lock(sc);
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Reset controller...\n");
	);
	hdac_reset(sc, false);
	hdac_unlock(sc);
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Shutdown done\n");
	);
	return (0);
}

/****************************************************************************
 * int hdac_suspend(device_t)
 *
 * Suspend and power down HDA bus and codecs.
 ****************************************************************************/
static int
hdac_suspend(device_t dev)
{
	struct hdac_softc *sc = device_get_softc(dev);
	int error;

	HDA_BOOTHVERBOSE(
		device_printf(dev, "Suspend...\n");
	);
	error = bus_generic_suspend(dev);
	if (error != 0)
		return (error);
#ifdef DEV_ACPI
	hdac_sof_runtime_suspend(sc, true);
#endif

	hdac_lock(sc);
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Reset controller...\n");
	);
	callout_stop(&sc->poll_callout);
	error = hdac_reset(sc, false);
	hdac_unlock(sc);
#ifdef DEV_ACPI
	if (error == 0)
		hdac_sof_runtime_reset(sc);
#endif
	callout_drain(&sc->poll_callout);
	taskqueue_drain(taskqueue_thread, &sc->unsolq_task);
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Suspend done\n");
	);
	return (0);
}

/****************************************************************************
 * int hdac_resume(device_t)
 *
 * Powerup and restore HDA bus and codecs state.
 ****************************************************************************/
static int
hdac_resume(device_t dev)
{
	struct hdac_softc *sc = device_get_softc(dev);
	int error;

	HDA_BOOTHVERBOSE(
		device_printf(dev, "Resume...\n");
	);
	hdac_lock(sc);

	/* Quiesce everything */
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Reset controller...\n");
	);
	hdac_reset(sc, true);

	/* Initialize the CORB and RIRB */
	hdac_corb_init(sc);
	hdac_rirb_init(sc);

	HDA_BOOTHVERBOSE(
		device_printf(dev, "Starting CORB Engine...\n");
	);
	hdac_corb_start(sc);
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Starting RIRB Engine...\n");
	);
	hdac_rirb_start(sc);

	/*
	 * Clear HDAC_WAKEEN as at present we have no use for SDI wake
	 * (status change) events.  The documentation says that we should
	 * not make any assumptions about the state of this register and
	 * set it explicitly.
	 * Also, clear HDAC_STATESTS.
	 * NB: this needs to be done before the interrupt is enabled as
	 * the handler does not expect this interrupt source.
	 */
	HDAC_WRITE_2(&sc->mem, HDAC_WAKEEN, 0);
	HDAC_WRITE_2(&sc->mem, HDAC_STATESTS, HDAC_STATESTS_SDIWAKE_MASK);

	HDA_BOOTHVERBOSE(
		device_printf(dev, "Enabling controller interrupt...\n");
	);
	HDAC_WRITE_4(&sc->mem, HDAC_GCTL, HDAC_READ_4(&sc->mem, HDAC_GCTL) |
	    HDAC_GCTL_UNSOL);
	HDAC_WRITE_4(&sc->mem, HDAC_INTCTL, HDAC_INTCTL_CIE | HDAC_INTCTL_GIE);
	DELAY(1000);
	hdac_poll_reinit(sc);
	hdac_unlock(sc);

	error = bus_generic_resume(dev);
#ifdef DEV_ACPI
	if (error == 0)
		hdac_sof_runtime_resume(sc);
#endif
	HDA_BOOTHVERBOSE(
		device_printf(dev, "Resume done\n");
	);
	return (error);
}

/****************************************************************************
 * int hdac_detach(device_t)
 *
 * Detach and free up resources utilized by the hdac device.
 ****************************************************************************/
static int
hdac_detach(device_t dev)
{
	struct hdac_softc *sc = device_get_softc(dev);
	int i, error;

#ifdef DEV_ACPI
	hdac_sof_runtime_suspend(sc, false);
#endif
	callout_drain(&sc->poll_callout);
	hdac_irq_free(sc);
	taskqueue_drain(taskqueue_thread, &sc->unsolq_task);

	error = bus_generic_detach(dev);
	if (error != 0)
		return (error);

	hdac_lock(sc);
	error = hdac_reset(sc, false);
	hdac_unlock(sc);

#ifdef DEV_ACPI
	if (sc->sof != NULL) {
		if (error != 0)
			return (error);
		hdac_sof_runtime_free(sc);
	}
	if (sc->sof_dma != NULL) {
		if (error != 0)
			return (error);
		hdac_sof_dma_free(sc, sc->sof_dma);
		free(sc->sof_dma, M_HDAC);
		sc->sof_dma = NULL;
	}
#endif
	for (i = 0; i < sc->num_ss; i++)
		hdac_dma_free(sc, &sc->streams[i].bdl);
	free(sc->streams, M_HDAC);
	hdac_dma_free(sc, &sc->pos_dma);
	hdac_dma_free(sc, &sc->rirb_dma);
	hdac_dma_free(sc, &sc->corb_dma);
	if (sc->chan_dmat != NULL) {
		bus_dma_tag_destroy(sc->chan_dmat);
		sc->chan_dmat = NULL;
	}
	hdac_mem_free(sc);
	mtx_destroy(&sc->lock);
	return (0);
}

static bus_dma_tag_t
hdac_get_dma_tag(device_t dev, device_t child)
{
	struct hdac_softc *sc = device_get_softc(dev);

	return (sc->chan_dmat);
}

static int
hdac_print_child(device_t dev, device_t child)
{
	int retval;

	retval = bus_print_child_header(dev, child);
	if (strcmp(device_get_name(child), "hdacc") == 0)
		retval += printf(" at cad %d",
		    (int)(intptr_t)device_get_ivars(child));
	retval += bus_print_child_footer(dev, child);

	return (retval);
}

static int
hdac_child_location(device_t dev, device_t child, struct sbuf *sb)
{

	if (strcmp(device_get_name(child), "hdacc") == 0)
		sbuf_printf(sb, "cad=%d", (int)(intptr_t)device_get_ivars(child));
	return (0);
}

static int
hdac_child_pnpinfo_method(device_t dev, device_t child, struct sbuf *sb)
{
	struct hdac_softc *sc = device_get_softc(dev);
	nid_t cad = (uintptr_t)device_get_ivars(child);

	if (strcmp(device_get_name(child), "hdacc") != 0)
		return (0);
	sbuf_printf(sb,
	    "vendor=0x%04x device=0x%04x revision=0x%02x stepping=0x%02x",
	    sc->codecs[cad].vendor_id, sc->codecs[cad].device_id,
	    sc->codecs[cad].revision_id, sc->codecs[cad].stepping_id);
	return (0);
}

static int
hdac_read_ivar(device_t dev, device_t child, int which, uintptr_t *result)
{
	struct hdac_softc *sc = device_get_softc(dev);
	nid_t cad = (uintptr_t)device_get_ivars(child);

	if (strcmp(device_get_name(child), "hdacc") != 0)
		return (ENOENT);
	switch (which) {
	case HDA_IVAR_CODEC_ID:
		*result = cad;
		break;
	case HDA_IVAR_VENDOR_ID:
		*result = sc->codecs[cad].vendor_id;
		break;
	case HDA_IVAR_DEVICE_ID:
		*result = sc->codecs[cad].device_id;
		break;
	case HDA_IVAR_REVISION_ID:
		*result = sc->codecs[cad].revision_id;
		break;
	case HDA_IVAR_STEPPING_ID:
		*result = sc->codecs[cad].stepping_id;
		break;
	case HDA_IVAR_SUBVENDOR_ID:
		*result = pci_get_subvendor(dev);
		break;
	case HDA_IVAR_SUBDEVICE_ID:
		*result = pci_get_subdevice(dev);
		break;
	case HDA_IVAR_DMA_NOCACHE:
		*result = (sc->flags & HDAC_F_DMA_NOCACHE) != 0;
		break;
	case HDA_IVAR_STRIPES_MASK:
		*result = (1 << (1 << sc->num_sdo)) - 1;
		break;
	default:
		return (ENOENT);
	}
	return (0);
}

static struct mtx *
hdac_get_mtx(device_t dev, device_t child)
{
	struct hdac_softc *sc = device_get_softc(dev);

	return (&sc->lock);
}

static uint32_t
hdac_codec_command(device_t dev, device_t child, uint32_t verb)
{

	return (hdac_send_command(device_get_softc(dev),
	    (intptr_t)device_get_ivars(child), verb));
}

static int
hdac_find_stream(struct hdac_softc *sc, int dir, int stream)
{
	int i, ss;

	ss = -1;
	/* Allocate ISS/OSS first. */
	if (dir == 0) {
		for (i = 0; i < sc->num_iss; i++) {
			if (sc->streams[i].stream == stream) {
				ss = i;
				break;
			}
		}
	} else {
		for (i = 0; i < sc->num_oss; i++) {
			if (sc->streams[i + sc->num_iss].stream == stream) {
				ss = i + sc->num_iss;
				break;
			}
		}
	}
	/* Fallback to BSS. */
	if (ss == -1) {
		for (i = 0; i < sc->num_bss; i++) {
			if (sc->streams[i + sc->num_iss + sc->num_oss].stream
			    == stream) {
				ss = i + sc->num_iss + sc->num_oss;
				break;
			}
		}
	}
	return (ss);
}

static int
hdac_stream_alloc(device_t dev, device_t child, int dir, int format, int stripe,
    uint32_t **dmapos)
{
	struct hdac_softc *sc = device_get_softc(dev);
	nid_t cad = (uintptr_t)device_get_ivars(child);
	int stream, ss, bw, maxbw, prevbw;

	/* Look for empty stream. */
	ss = hdac_find_stream(sc, dir, 0);

	/* Return if found nothing. */
	if (ss < 0)
		return (0);

	/* Check bus bandwidth. */
	bw = hdac_bdata_rate(format, dir);
	if (dir == 1) {
		bw *= 1 << (sc->num_sdo - stripe);
		prevbw = sc->sdo_bw_used;
		maxbw = 48000 * 960 * (1 << sc->num_sdo);
	} else {
		prevbw = sc->codecs[cad].sdi_bw_used;
		maxbw = 48000 * 464;
	}
	HDA_BOOTHVERBOSE(
		device_printf(dev, "%dKbps of %dKbps bandwidth used%s\n",
		    (bw + prevbw) / 1000, maxbw / 1000,
		    bw + prevbw > maxbw ? " -- OVERFLOW!" : "");
	);
	if (bw + prevbw > maxbw)
		return (0);
	if (dir == 1)
		sc->sdo_bw_used += bw;
	else
		sc->codecs[cad].sdi_bw_used += bw;

	/* Allocate stream number */
	if (ss >= sc->num_iss + sc->num_oss)
		stream = 15 - (ss - sc->num_iss - sc->num_oss);
	else if (ss >= sc->num_iss)
		stream = ss - sc->num_iss + 1;
	else
		stream = ss + 1;

	sc->streams[ss].dev = child;
	sc->streams[ss].dir = dir;
	sc->streams[ss].stream = stream;
	sc->streams[ss].bw = bw;
	sc->streams[ss].format = format;
	sc->streams[ss].stripe = stripe;
	if (dmapos != NULL) {
		if (sc->pos_dma.dma_vaddr != NULL)
			*dmapos = (uint32_t *)(sc->pos_dma.dma_vaddr + ss * 8);
		else
			*dmapos = NULL;
	}
	return (stream);
}

static void
hdac_stream_free(device_t dev, device_t child, int dir, int stream)
{
	struct hdac_softc *sc = device_get_softc(dev);
	nid_t cad = (uintptr_t)device_get_ivars(child);
	int ss;

	ss = hdac_find_stream(sc, dir, stream);
	KASSERT(ss >= 0,
	    ("Free for not allocated stream (%d/%d)\n", dir, stream));
	if (dir == 1)
		sc->sdo_bw_used -= sc->streams[ss].bw;
	else
		sc->codecs[cad].sdi_bw_used -= sc->streams[ss].bw;
	sc->streams[ss].stream = 0;
	sc->streams[ss].dev = NULL;
}

static int
hdac_stream_start(device_t dev, device_t child, int dir, int stream,
    bus_addr_t buf, int blksz, int blkcnt)
{
	struct hdac_softc *sc = device_get_softc(dev);
	struct hdac_bdle *bdle;
	uint64_t addr;
	int i, ss, off;
	uint32_t ctl;

	ss = hdac_find_stream(sc, dir, stream);
	KASSERT(ss >= 0,
	    ("Start for not allocated stream (%d/%d)\n", dir, stream));

	addr = (uint64_t)buf;
	bdle = (struct hdac_bdle *)sc->streams[ss].bdl.dma_vaddr;
	for (i = 0; i < blkcnt; i++, bdle++) {
		bdle->addrl = htole32((uint32_t)addr);
		bdle->addrh = htole32((uint32_t)(addr >> 32));
		bdle->len = htole32(blksz);
		bdle->ioc = htole32(1);
		addr += blksz;
	}

	bus_dmamap_sync(sc->streams[ss].bdl.dma_tag,
	    sc->streams[ss].bdl.dma_map, BUS_DMASYNC_PREWRITE);

	off = ss << 5;
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDCBL, blksz * blkcnt);
	HDAC_WRITE_2(&sc->mem, off + HDAC_SDLVI, blkcnt - 1);
	addr = sc->streams[ss].bdl.dma_paddr;
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPL, (uint32_t)addr);
	HDAC_WRITE_4(&sc->mem, off + HDAC_SDBDPU, (uint32_t)(addr >> 32));

	ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL2);
	if (dir)
		ctl |= HDAC_SDCTL2_DIR;
	else
		ctl &= ~HDAC_SDCTL2_DIR;
	ctl &= ~HDAC_SDCTL2_STRM_MASK;
	ctl |= stream << HDAC_SDCTL2_STRM_SHIFT;
	ctl &= ~HDAC_SDCTL2_STRIPE_MASK;
	ctl |= sc->streams[ss].stripe << HDAC_SDCTL2_STRIPE_SHIFT;
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL2, ctl);

	HDAC_WRITE_2(&sc->mem, off + HDAC_SDFMT, sc->streams[ss].format);

	ctl = HDAC_READ_4(&sc->mem, HDAC_INTCTL);
	ctl |= 1 << ss;
	HDAC_WRITE_4(&sc->mem, HDAC_INTCTL, ctl);

	HDAC_WRITE_1(&sc->mem, off + HDAC_SDSTS,
	    HDAC_SDSTS_DESE | HDAC_SDSTS_FIFOE | HDAC_SDSTS_BCIS);
	ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
	ctl |= HDAC_SDCTL_IOCE | HDAC_SDCTL_FEIE | HDAC_SDCTL_DEIE |
	    HDAC_SDCTL_RUN;
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL0, ctl);

	sc->streams[ss].blksz = blksz;
	sc->streams[ss].running = 1;
	hdac_poll_reinit(sc);
	return (0);
}

static void
hdac_stream_stop(device_t dev, device_t child, int dir, int stream)
{
	struct hdac_softc *sc = device_get_softc(dev);
	int ss, off;
	uint32_t ctl;

	ss = hdac_find_stream(sc, dir, stream);
	KASSERT(ss >= 0,
	    ("Stop for not allocated stream (%d/%d)\n", dir, stream));

	bus_dmamap_sync(sc->streams[ss].bdl.dma_tag,
	    sc->streams[ss].bdl.dma_map, BUS_DMASYNC_POSTWRITE);

	off = ss << 5;
	ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
	ctl &= ~(HDAC_SDCTL_IOCE | HDAC_SDCTL_FEIE | HDAC_SDCTL_DEIE |
	    HDAC_SDCTL_RUN);
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL0, ctl);

	ctl = HDAC_READ_4(&sc->mem, HDAC_INTCTL);
	ctl &= ~(1 << ss);
	HDAC_WRITE_4(&sc->mem, HDAC_INTCTL, ctl);

	sc->streams[ss].running = 0;
	hdac_poll_reinit(sc);
}

static void
hdac_stream_reset(device_t dev, device_t child, int dir, int stream)
{
	struct hdac_softc *sc = device_get_softc(dev);
	int timeout = 1000;
	int to = timeout;
	int ss, off;
	uint32_t ctl;

	ss = hdac_find_stream(sc, dir, stream);
	KASSERT(ss >= 0,
	    ("Reset for not allocated stream (%d/%d)\n", dir, stream));

	off = ss << 5;
	ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
	ctl |= HDAC_SDCTL_SRST;
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL0, ctl);
	do {
		ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
		if (ctl & HDAC_SDCTL_SRST)
			break;
		DELAY(10);
	} while (--to);
	if (!(ctl & HDAC_SDCTL_SRST))
		device_printf(dev, "Reset setting timeout\n");
	ctl &= ~HDAC_SDCTL_SRST;
	HDAC_WRITE_1(&sc->mem, off + HDAC_SDCTL0, ctl);
	to = timeout;
	do {
		ctl = HDAC_READ_1(&sc->mem, off + HDAC_SDCTL0);
		if (!(ctl & HDAC_SDCTL_SRST))
			break;
		DELAY(10);
	} while (--to);
	if (ctl & HDAC_SDCTL_SRST)
		device_printf(dev, "Reset timeout!\n");
}

static uint32_t
hdac_stream_getptr(device_t dev, device_t child, int dir, int stream)
{
	struct hdac_softc *sc = device_get_softc(dev);
	int ss, off;

	ss = hdac_find_stream(sc, dir, stream);
	KASSERT(ss >= 0,
	    ("Reset for not allocated stream (%d/%d)\n", dir, stream));

	off = ss << 5;
	return (HDAC_READ_4(&sc->mem, off + HDAC_SDLPIB));
}

static int
hdac_unsol_alloc(device_t dev, device_t child, int tag)
{
	struct hdac_softc *sc = device_get_softc(dev);

	sc->unsol_registered++;
	hdac_poll_reinit(sc);
	return (tag);
}

static void
hdac_unsol_free(device_t dev, device_t child, int tag)
{
	struct hdac_softc *sc = device_get_softc(dev);

	sc->unsol_registered--;
	hdac_poll_reinit(sc);
}

static device_method_t hdac_methods[] = {
	/* device interface */
	DEVMETHOD(device_probe,		hdac_probe),
	DEVMETHOD(device_attach,	hdac_attach),
	DEVMETHOD(device_detach,	hdac_detach),
	DEVMETHOD(device_shutdown,	hdac_shutdown),
	DEVMETHOD(device_suspend,	hdac_suspend),
	DEVMETHOD(device_resume,	hdac_resume),
	/* Bus interface */
	DEVMETHOD(bus_get_dma_tag,	hdac_get_dma_tag),
	DEVMETHOD(bus_print_child,	hdac_print_child),
	DEVMETHOD(bus_child_location,	hdac_child_location),
	DEVMETHOD(bus_child_pnpinfo,	hdac_child_pnpinfo_method),
	DEVMETHOD(bus_read_ivar,	hdac_read_ivar),
	DEVMETHOD(hdac_get_mtx,		hdac_get_mtx),
	DEVMETHOD(hdac_codec_command,	hdac_codec_command),
	DEVMETHOD(hdac_stream_alloc,	hdac_stream_alloc),
	DEVMETHOD(hdac_stream_free,	hdac_stream_free),
	DEVMETHOD(hdac_stream_start,	hdac_stream_start),
	DEVMETHOD(hdac_stream_stop,	hdac_stream_stop),
	DEVMETHOD(hdac_stream_reset,	hdac_stream_reset),
	DEVMETHOD(hdac_stream_getptr,	hdac_stream_getptr),
	DEVMETHOD(hdac_unsol_alloc,	hdac_unsol_alloc),
	DEVMETHOD(hdac_unsol_free,	hdac_unsol_free),
	DEVMETHOD_END
};

static driver_t hdac_driver = {
	"hdac",
	hdac_methods,
	sizeof(struct hdac_softc),
};

#ifdef DEV_ACPI
DRIVER_MODULE_ORDERED(snd_hda, pci, hdac_driver, hdac_sof_modevent, NULL,
    SI_ORDER_ANY);
MODULE_DEPEND(snd_hda, firmware, 1, 1, 1);
#else
DRIVER_MODULE_ORDERED(snd_hda, pci, hdac_driver, NULL, NULL, SI_ORDER_ANY);
#endif
