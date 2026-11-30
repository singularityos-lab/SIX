/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2022 Bjoern A. Zeeb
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

#ifndef	_LINUXKPI_LINUX_QRTR_H
#define	_LINUXKPI_LINUX_QRTR_H

/* Qualcomm IPC Router (QRTR) */

#include <sys/socket.h>
#include <sys/types.h>

struct sockaddr_qrtr {
	sa_family_t		sq_family;
	uint32_t		sq_node;
	uint32_t		sq_port;
};

#define	QRTR_NODE_BCAST	UINT32_MAX
#define	QRTR_PORT_CTRL	(UINT32_MAX - 1)

enum lkpi_qrtr_type {
	QRTR_TYPE_DATA = 1,
	QRTR_TYPE_HELLO,
	QRTR_TYPE_BYE,
	QRTR_TYPE_NEW_SERVER,
	QRTR_TYPE_DEL_SERVER,
	QRTR_TYPE_DEL_CLIENT,
	QRTR_TYPE_RESUME_TX,
	QRTR_TYPE_EXIT,
	QRTR_TYPE_PING,
	QRTR_TYPE_NEW_LOOKUP,
	QRTR_TYPE_DEL_LOOKUP,
};

struct mhi_controller;

struct lkpi_qrtr_packet {
	uint32_t	type;
	uint32_t	source_node;
	uint32_t	source_port;
	uint32_t	destination_node;
	uint32_t	destination_port;
	bool		confirm;
	const void	*payload;
	size_t		length;
};

struct lkpi_qrtr_service {
	uint32_t	service;
	uint32_t	instance;
	uint32_t	node;
	uint32_t	port;
};

int linuxkpi_qrtr_decode(const void *, size_t, struct lkpi_qrtr_packet *);
int linuxkpi_qrtr_mhi_recv(struct mhi_controller *, void *, size_t,
    struct lkpi_qrtr_packet *, size_t *);
int linuxkpi_qrtr_mhi_send(struct mhi_controller *, const struct lkpi_qrtr_packet *);
int linuxkpi_qrtr_mhi_hello(struct mhi_controller *, uint32_t, uint32_t);
int linuxkpi_qrtr_mhi_resume(struct mhi_controller *,
    const struct lkpi_qrtr_packet *);
int linuxkpi_qrtr_service(const struct lkpi_qrtr_packet *,
    struct lkpi_qrtr_service *);

#endif	/* _LINUXKPI_LINUX_QRTR_H */
