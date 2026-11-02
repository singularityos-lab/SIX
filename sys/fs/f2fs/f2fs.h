/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * F2FS mount and node state.
 */

#ifndef _FS_F2FS_F2FS_H_
#define	_FS_F2FS_F2FS_H_

#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/taskqueue.h>
#include <opencrypto/cryptodev.h>

#include <fs/f2fs/f2fs_fmt.h>
#include <fs/f2fs/f2fs_crypt.h>

MALLOC_DECLARE(M_F2FS);

#define	F2FS_INO_HASH	4096
#define	F2FS_CACHE_HASH	8192
#define	F2FS_CACHE_BLOCKS 8192
#define	F2FS_CACHE_MAX	65536
#define	F2FS_DIO	256
#define	F2FS_PLUGS	8
#define	F2FS_PLUG_BLOCKS 256
#define	F2FS_RA_MAX	256
#define	F2FS_RA_STEP	64
#define	F2FS_RB	8
#define	F2FS_CACHE_WRITES 1024

struct f2fs_cblk {
	LIST_ENTRY(f2fs_cblk) cb_hash;
	TAILQ_ENTRY(f2fs_cblk) cb_lru;
	uint64_t	cb_off;
	uint8_t		*cb_data;
	int		cb_busy;
	int		cb_error;
};

struct f2fs_node;
struct f2fs_mount;

struct f2fs_dio {
	struct task	di_task;
	SLIST_ENTRY(f2fs_dio) di_link;
	struct f2fs_mount *di_fm;
	struct f2fs_node *di_fn;
	struct buf	*di_bp;
	uint8_t		*di_tmp;
};

struct f2fs_plug {
	struct f2fs_mount *pl_fm;
	uint64_t	pl_start;
	uint32_t	pl_count;
	int		pl_busy;
	uint8_t		*pl_data;
};

struct f2fs_rb {
	struct task	rb_task;
	struct f2fs_mount *rb_fm;
	struct f2fs_node *rb_fn;
	uint32_t	rb_count;
	int		rb_busy;
	int		rb_error;
	uint8_t		*rb_data;
	struct buf	*rb_bufs[F2FS_RA_MAX];
};

struct f2fs_mkey {
	LIST_ENTRY(f2fs_mkey) mk_link;
	uint8_t		mk_id[FSCRYPT_KEY_ID];
	uint32_t	mk_len;
	uint8_t		mk_raw[FSCRYPT_MASTER_MAX];
};

struct f2fs_node;
LIST_HEAD(f2fs_nlist, f2fs_node);

struct f2fs_mount {
	struct mount	*fm_mp;
	struct vnode	*fm_devvp;
	struct g_consumer *fm_cp;
	struct cdev	*fm_dev;
	struct sx	fm_lock;
	struct f2fs_sb	fm_sb;
	int		fm_rw;
	LIST_HEAD(, f2fs_mkey) fm_keys;
	struct f2fs_nlist fm_ino[F2FS_INO_HASH];
	struct mtx	fm_cmtx;
	struct f2fs_cblk *fm_cblks;
	uint8_t		*fm_cdata;
	u_int		fm_ccount;
	struct f2fs_dio	*fm_dios;
	uint8_t		*fm_dtmp;
	SLIST_HEAD(, f2fs_dio) fm_dfree;
	struct taskqueue *fm_tq;
	u_int		fm_dio;
	struct f2fs_plug fm_plugs[F2FS_PLUGS];
	struct f2fs_plug *fm_plug;
	uint8_t		*fm_pdata;
	struct f2fs_rb	fm_rbs[F2FS_RB];
	uint8_t		*fm_rdata;
	TAILQ_HEAD(, f2fs_cblk) fm_clru;
	u_int		fm_delwri;
	LIST_HEAD(, f2fs_cblk) fm_chash[F2FS_CACHE_HASH];
	int		fm_cwrites;
	int		fm_cerror;
};

struct f2fs_node {
	struct vnode	*fn_vp;
	LIST_ENTRY(f2fs_node) fn_link;
	int		fn_listed;
	int		fn_ctx_loaded;
	int		fn_opaque;
	int		fn_enc;
	int		fn_pinned;
	daddr_t		fn_ra_end;
	uint32_t	fn_linklen;
	struct fscrypt_ctx fn_ctx;
	int		fn_ckey;
	crypto_session_t fn_sid;
	int		fn_nkey;
	uint8_t		fn_namekey[FSCRYPT_CTS_KEY];
	struct f2fs_inode fn_ip;
};

#define	VFSTOF2FS(mp)	((struct f2fs_mount *)((mp)->mnt_data))
#define	VTOFN(vp)	((struct f2fs_node *)((vp)->v_data))

extern struct vop_vector f2fs_vnodeops;
extern struct vop_vector f2fs_fifoops;

int	f2fs_vget(struct mount *mp, ino_t ino, int flags, struct vnode **vpp);
int	f2fs_node_attach(struct mount *mp, struct f2fs_node *fn, int flags,
	    struct vnode **vpp);
void	f2fs_ctx_load(struct f2fs_mount *fm, struct f2fs_node *fn);
struct f2fs_mkey *f2fs_key_find(struct f2fs_mount *fm, const uint8_t *id);
struct bio *f2fs_bio_get(struct f2fs_mount *fm);
int	f2fs_cache_copy(struct f2fs_mount *fm, uint64_t off, void *dst);
void	f2fs_cache_forget(struct f2fs_mount *fm, uint64_t off);
uint32_t	f2fs_cache_clear_run(struct f2fs_mount *fm, uint64_t off, uint32_t n);
void	f2fs_plug_add(struct f2fs_mount *fm, uint32_t blk, const void *src);

#endif
