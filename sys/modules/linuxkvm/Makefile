.PATH: ${SRCTOP}/sys/amd64/vmm

KMOD=	linuxkvm
SRCS=	vmm_kvm.c
SRCS+=	vnode_if.h opt_compat.h

CFLAGS+= -I${SRCTOP}/sys/amd64/vmm -I${SRCTOP}/sys/amd64/vmm/io
CFLAGS+= -DCOMPAT_LINUX64 -DVMM_KEEP_STATS

.include <bsd.kmod.mk>
