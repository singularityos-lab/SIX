/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * EROFS mount and node state.
 */

#ifndef _FS_EROFS_EROFS_H_
#define	_FS_EROFS_EROFS_H_

#include <fs/erofs/erofs_fmt.h>

MALLOC_DECLARE(M_EROFS);

struct erofs_mount {
	struct mount	*em_mp;
	struct vnode	*em_devvp;
	struct g_consumer *em_cp;
	struct cdev	*em_dev;
	struct sx	em_lock;
	struct erofs_sb	em_sb;
};

struct erofs_node {
	struct vnode	*en_vp;
	struct erofs_inode en_ip;
};

#define	VFSTOEROFS(mp)	((struct erofs_mount *)((mp)->mnt_data))
#define	VTOEN(vp)	((struct erofs_node *)((vp)->v_data))
#define	VTOEN_SMR(vp)	((struct erofs_node *)vn_load_v_data_smr(vp))

extern struct vop_vector erofs_vnodeops;
extern struct vop_vector erofs_fifoops;

void	erofs_node_free(struct erofs_node *en);
int	erofs_vget(struct mount *mp, ino_t ino, int flags, struct vnode **vpp);

#endif
