/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SYS_SIX_PSTORE_H_
#define	_SYS_SIX_PSTORE_H_

#include <sys/types.h>

#define	SIX_SLOG_BLOB		31
#define	SIX_SLOG_STAGE		32
#define	SIX_SLOG_ROOT_MOUNTED	33
#define	SIX_SLOG_INIT_STARTED	34
#define	SIX_SLOG_INIT_EXIT	35
#define	SIX_SLOG_PANIC		36
#define	SIX_SLOG_WATCHDOG	38
#define	SIX_SLOG_SUSPEND	39
#define	SIX_SLOG_RESUME		40
#define	SIX_SLOG_TPM_LAUNCH	42
#define	SIX_SLOG_DRIVER_FAIL	43

#define	SIX_SLOG_STAGE_DRIVERS	1
#define	SIX_SLOG_STAGE_ROOT	2
#define	SIX_SLOG_STAGE_UP	3

#define	SIX_SLOG_TPM_OK		0
#define	SIX_SLOG_TPM_REFUSED	1
#define	SIX_SLOG_TPM_UNPROVISIONED 2

#ifdef _KERNEL
void	six_slog_event(uint8_t code, u_int argc, uint64_t a0, uint64_t a1,
	    uint64_t a2);
#endif

#endif /* _SYS_SIX_PSTORE_H_ */
