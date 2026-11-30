/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * F2FS vnode operations.  Regular file data goes through the buffer cache, so
 * read, write and mmap stay coherent; a block reaches the log in VOP_STRATEGY,
 * encrypted there when the file has a policy.  fm_lock covers the on-disk
 * structures and every struct f2fs_inode field.  It nests inside vnode locks.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/buf.h>
#include <sys/dirent.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/lockf.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/resourcevar.h>
#include <sys/rwlock.h>
#include <sys/sf_buf.h>
#include <sys/smr.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>
#include <sys/endian.h>

#include <crypto/sha2/sha512.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_page.h>
#include <vm/vm_object.h>
#include <vm/vm_pager.h>
#include <vm/vnode_pager.h>

#include <machine/vmparam.h>

#include <geom/geom.h>

#include <opencrypto/xform_enc.h>

#include <fs/f2fs/f2fs.h>
#include <fs/f2fs/f2fs_ioctl.h>

VFS_SMR_DECLARE;

#define	FM_OF(vp)	VFSTOF2FS((vp)->v_mount)
#define	F2FS_XATTR_USER	1
#define	F2FS_XATTR_TRUST 4
#define	F2FS_NOKEY	EACCES

static int
xts_session(struct f2fs_node *fn, const uint8_t *key)
{
	struct crypto_session_params csp;

	memset(&csp, 0, sizeof(csp));
	csp.csp_mode = CSP_MODE_CIPHER;
	csp.csp_cipher_alg = CRYPTO_AES_XTS;
	csp.csp_ivlen = AES_XTS_IV_LEN;
	csp.csp_cipher_key = key;
	csp.csp_cipher_klen = FSCRYPT_XTS_KEY;
	return (crypto_newsession(&fn->fn_sid, &csp,
	    CRYPTOCAP_F_SOFTWARE | CRYPTOCAP_F_HARDWARE));
}

static int
crypto_done_cb(struct cryptop *crp)
{
	if (crp->crp_etype == EAGAIN) {
		crp->crp_etype = 0;
		return (crypto_dispatch(crp));
	}
	atomic_store_rel_int(crp->crp_opaque, 1);
	wakeup(crp->crp_opaque);
	return (0);
}

static int
crypt_run(crypto_session_t sid, const uint8_t *iv, uint32_t ivlen, const void *in,
    void *out, size_t len, int enc)
{
	struct cryptop *crp;
	volatile u_int done = 0;
	int error;

	if (in != out)
		memcpy(out, in, len);
	crp = crypto_getreq(sid, M_WAITOK);
	crp->crp_op = enc ? CRYPTO_OP_ENCRYPT : CRYPTO_OP_DECRYPT;
	crp->crp_flags = CRYPTO_F_CBIFSYNC | CRYPTO_F_IV_SEPARATE;
	crp->crp_payload_start = 0;
	crp->crp_payload_length = len;
	memcpy(crp->crp_iv, iv, ivlen);
	crp->crp_callback = crypto_done_cb;
	crp->crp_opaque = __DEVOLATILE(u_int *, &done);
	crypto_use_buf(crp, out, len);
	error = crypto_dispatch(crp);
	if (error == 0) {
		while (atomic_load_acq_int(&done) == 0)
			tsleep(__DEVOLATILE(u_int *, &done), PRIBIO, "f2fscr",
			    hz / 100 + 1);
		error = crp->crp_etype;
	}
	crypto_freereq(crp);
	return (error);
}

void
fscrypt_sha512(const void *a, size_t al, const void *b, size_t bl,
    uint8_t out[64])
{
	SHA512_CTX c;

	SHA512_Init(&c);
	SHA512_Update(&c, a, al);
	if (bl != 0)
		SHA512_Update(&c, b, bl);
	SHA512_Final(out, &c);
}

int
fscrypt_cbc(const uint8_t key[FSCRYPT_CTS_KEY], const uint8_t iv[16],
    const void *in, void *out, size_t len, int enc)
{
	struct crypto_session_params csp;
	crypto_session_t sid;
	int error;

	memset(&csp, 0, sizeof(csp));
	csp.csp_mode = CSP_MODE_CIPHER;
	csp.csp_cipher_alg = CRYPTO_AES_CBC;
	csp.csp_ivlen = 16;
	csp.csp_cipher_key = key;
	csp.csp_cipher_klen = FSCRYPT_CTS_KEY;
	error = crypto_newsession(&sid, &csp,
	    CRYPTOCAP_F_SOFTWARE | CRYPTOCAP_F_HARDWARE);
	if (error != 0)
		return (error);
	error = crypt_run(sid, iv, 16, in, out, len, enc);
	crypto_freesession(sid);
	return (error);
}

struct f2fs_mkey *
f2fs_key_find(struct f2fs_mount *fm, const uint8_t *id)
{
	struct f2fs_mkey *k;

	LIST_FOREACH(k, &fm->fm_keys, mk_link)
		if (memcmp(k->mk_id, id, FSCRYPT_KEY_ID) == 0)
			return (k);
	return (NULL);
}

void
f2fs_ctx_load(struct f2fs_mount *fm, struct f2fs_node *fn)
{
	uint8_t raw[FSCRYPT_CTX_SIZE];
	uint32_t len;

	if (fn->fn_ctx_loaded)
		return;
	fn->fn_ctx_loaded = 1;
	fn->fn_enc = 0;
	if (!(fn->fn_ip.advise & F2FS_ADV_ENCRYPT))
		return;
	fn->fn_enc = 1;
	if (f2fs_xattr_get(&fm->fm_sb, &fn->fn_ip, F2FS_XATTR_ENCRYPTION, "c",
	    raw, sizeof(raw), &len) != 0 ||
	    fscrypt_ctx_parse(raw, len, &fn->fn_ctx) != 0)
		fn->fn_enc = 2;
}

static int
content_key(struct f2fs_mount *fm, struct f2fs_node *fn)
{
	struct f2fs_mkey *k;
	uint8_t key[FSCRYPT_XTS_KEY];
	int error;

	if (fn->fn_ckey)
		return (0);
	if (fn->fn_enc != 1)
		return (EIO);
	if ((k = f2fs_key_find(fm, fn->fn_ctx.key_id)) == NULL)
		return (F2FS_NOKEY);
	fscrypt_derive(k->mk_raw, k->mk_len, fn->fn_ctx.nonce, key, sizeof(key));
	error = xts_session(fn, key);
	explicit_bzero(key, sizeof(key));
	if (error == 0)
		fn->fn_ckey = 1;
	return (error);
}

static int
name_key(struct f2fs_mount *fm, struct f2fs_node *fn)
{
	struct f2fs_mkey *k;

	if (fn->fn_nkey)
		return (0);
	if (fn->fn_enc != 1)
		return (EIO);
	if ((k = f2fs_key_find(fm, fn->fn_ctx.key_id)) == NULL)
		return (F2FS_NOKEY);
	fscrypt_derive(k->mk_raw, k->mk_len, fn->fn_ctx.nonce, fn->fn_namekey,
	    sizeof(fn->fn_namekey));
	fn->fn_nkey = 1;
	return (0);
}

/* The on-disk form of a name in dvp.  fm_lock held. */
static int
disk_name(struct f2fs_mount *fm, struct f2fs_node *dn, const char *name,
    uint32_t len, uint8_t *out, uint32_t *outlen)
{
	int error;

	f2fs_ctx_load(fm, dn);
	if (!dn->fn_enc ||
	    (len == 1 && name[0] == '.') ||
	    (len == 2 && name[0] == '.' && name[1] == '.')) {
		memcpy(out, name, len);
		*outlen = len;
		return (0);
	}
	if ((error = name_key(fm, dn)) != 0)
		return (error);
	return (fscrypt_name_enc(dn->fn_namekey, dn->fn_ctx.flags,
	    (const uint8_t *)name, len, out, outlen));
}

static void
ip_touch(struct f2fs_inode *ip, int mod)
{
	struct timespec ts;

	vfs_timestamp(&ts);
	ip->ctime = ts.tv_sec;
	ip->ctime_ns = ts.tv_nsec;
	if (mod) {
		ip->mtime = ts.tv_sec;
		ip->mtime_ns = ts.tv_nsec;
	}
}

/*
 * A whiteout is stored the way Linux overlayfs stores one: a character device
 * numbered 0:0.  An opaque directory carries user.overlay.opaque, as written
 * under the userxattr mount option, so the same data reads back under Linux.
 */
#define	F2FS_FT_CHRDEV		3
#define	F2FS_OPAQUE_XATTR	"overlay.opaque"

static int
wh_check(struct f2fs_sb *sb, const struct f2fs_dirent *de,
    struct f2fs_inode *ip)
{
	uint32_t rdev;

	if (de->type != F2FS_FT_CHRDEV)
		return (0);
	if (f2fs_inode_read(sb, de->ino, ip) != 0 || !S_ISCHR(ip->mode))
		return (0);
	memcpy(&rdev, ip->raw + 360 + ip->extra_words * 4, sizeof(rdev));
	return (rdev == 0);
}

static int
wh_drop(struct f2fs_mount *fm, struct f2fs_inode *dip, const uint8_t *name,
    uint32_t len)
{
	struct f2fs_dirent *de;
	struct f2fs_inode *ip;
	int error;

	de = malloc(sizeof(*de), M_F2FS, M_WAITOK);
	ip = malloc(sizeof(*ip), M_F2FS, M_WAITOK);
	error = f2fs_dir_find(&fm->fm_sb, dip, name, len, de);
	if (error == 0 && !wh_check(&fm->fm_sb, de, ip))
		error = EEXIST;
	if (error == 0)
		error = f2fs_dir_remove(&fm->fm_sb, dip, name, len);
	if (error == 0)
		error = f2fs_inode_free(&fm->fm_sb, ip);
	if (error == 0) {
		ip_touch(dip, 1);
		error = f2fs_inode_flush(&fm->fm_sb, dip);
	}
	free(ip, M_F2FS);
	free(de, M_F2FS);
	return (error);
}

static int
wh_make(struct f2fs_mount *fm, struct f2fs_node *dn, struct componentname *cnp)
{
	struct f2fs_inode *ip;
	uint8_t *dname;
	uint32_t dlen;
	int error;

	dname = malloc(256, M_F2FS, M_WAITOK);
	ip = malloc(sizeof(*ip), M_F2FS, M_WAITOK);
	error = disk_name(fm, dn, cnp->cn_nameptr, cnp->cn_namelen, dname, &dlen);
	if (error == 0)
		error = f2fs_create(&fm->fm_sb, &dn->fn_ip, dname, dlen, S_IFCHR,
		    cnp->cn_cred->cr_uid, cnp->cn_cred->cr_gid, 0, ip);
	if (error == 0)
		error = f2fs_inode_flush(&fm->fm_sb, ip);
	if (error == 0) {
		ip_touch(&dn->fn_ip, 1);
		error = f2fs_inode_flush(&fm->fm_sb, &dn->fn_ip);
	}
	free(ip, M_F2FS);
	free(dname, M_F2FS);
	return (error);
}

/* Entries other than whiteouts keep a directory from being removed. */
static int
wh_only(struct f2fs_mount *fm, const struct f2fs_inode *dip)
{
	struct f2fs_dirent *de;
	struct f2fs_inode *ip;
	uint64_t pos = 0;
	int only = 1;

	de = malloc(sizeof(*de), M_F2FS, M_WAITOK);
	ip = malloc(sizeof(*ip), M_F2FS, M_WAITOK);
	while (f2fs_dir_next(&fm->fm_sb, dip, &pos, de) == 0) {
		if ((de->namelen == 1 && de->name[0] == '.') ||
		    (de->namelen == 2 && de->name[0] == '.' &&
		    de->name[1] == '.'))
			continue;
		if (!wh_check(&fm->fm_sb, de, ip)) {
			only = 0;
			break;
		}
	}
	free(ip, M_F2FS);
	free(de, M_F2FS);
	return (only);
}

static int
wh_clear(struct f2fs_mount *fm, struct f2fs_inode *dip)
{
	struct f2fs_dirent *de;
	uint64_t pos;
	int error, found;

	de = malloc(sizeof(*de), M_F2FS, M_WAITOK);
	error = 0;
	do {
		found = 0;
		pos = 0;
		while (f2fs_dir_next(&fm->fm_sb, dip, &pos, de) == 0) {
			if ((de->namelen == 1 && de->name[0] == '.') ||
			    (de->namelen == 2 && de->name[0] == '.' &&
			    de->name[1] == '.'))
				continue;
			error = wh_drop(fm, dip, de->name, de->namelen);
			found = 1;
			break;
		}
	} while (found && error == 0);
	free(de, M_F2FS);
	return (error);
}

static int
f2fs_lookup(struct vop_cachedlookup_args *ap)
{
	struct vnode *dvp = ap->a_dvp, **vpp = ap->a_vpp;
	struct componentname *cnp = ap->a_cnp;
	struct f2fs_mount *fm = FM_OF(dvp);
	struct f2fs_node *dn = VTOFN(dvp);
	struct f2fs_dirent *de;
	uint8_t *dname;
	uint32_t dlen, nid = 0;
	int error, last = cnp->cn_flags & ISLASTCN;

	*vpp = NULL;
	if (last && (dvp->v_mount->mnt_flag & MNT_RDONLY) &&
	    (cnp->cn_nameiop == DELETE || cnp->cn_nameiop == RENAME))
		return (EROFS);
	if ((cnp->cn_flags & ISDOTDOT) == 0 && cnp->cn_namelen == 1 &&
	    cnp->cn_nameptr[0] == '.') {
		VREF(dvp);
		*vpp = dvp;
		return (0);
	}
	de = malloc(sizeof(*de) + 256, M_F2FS, M_WAITOK);
	dname = (uint8_t *)(de + 1);
	sx_xlock(&fm->fm_lock);
	if (cnp->cn_flags & ISDOTDOT) {
		if (dvp->v_vflag & VV_ROOT) {
			sx_xunlock(&fm->fm_lock);
			free(de, M_F2FS);
			return (ENOENT);
		}
		nid = dn->fn_ip.pino;
		error = 0;
	} else {
		error = disk_name(fm, dn, cnp->cn_nameptr, cnp->cn_namelen, dname,
		    &dlen);
		if (error == 0)
			error = f2fs_dir_find(&fm->fm_sb, &dn->fn_ip, dname, dlen,
			    de);
		if (error == 0 && de->type == F2FS_FT_CHRDEV) {
			struct f2fs_inode *wip;

			wip = malloc(sizeof(*wip), M_F2FS, M_WAITOK);
			if (wh_check(&fm->fm_sb, de, wip)) {
				cnp->cn_flags |= ISWHITEOUT;
				error = ENOENT;
			}
			free(wip, M_F2FS);
		}
		if (error == 0)
			nid = de->ino;
	}
	sx_xunlock(&fm->fm_lock);
	free(de, M_F2FS);
	if (error == F2FS_NOKEY)
		return (cnp->cn_nameiop == CREATE ? EACCES : ENOENT);
	if (error == ENOENT) {
		if (last && (cnp->cn_nameiop == CREATE ||
		    cnp->cn_nameiop == RENAME ||
		    (cnp->cn_nameiop == DELETE &&
		    (cnp->cn_flags & DOWHITEOUT) != 0 &&
		    (cnp->cn_flags & ISWHITEOUT) != 0))) {
			if (dvp->v_mount->mnt_flag & MNT_RDONLY)
				return (EROFS);
			error = VOP_ACCESS(dvp, VWRITE, cnp->cn_cred, curthread);
			if (error != 0)
				return (error);
			return (EJUSTRETURN);
		}
		if (cnp->cn_flags & MAKEENTRY)
			cache_enter(dvp, NULL, cnp);
		return (ENOENT);
	}
	if (error != 0)
		return (error);
	if (last && (cnp->cn_nameiop == DELETE || cnp->cn_nameiop == RENAME)) {
		error = VOP_ACCESS(dvp, VWRITE, cnp->cn_cred, curthread);
		if (error != 0)
			return (error);
	}
	if (cnp->cn_flags & ISDOTDOT) {
		error = vn_vget_ino(dvp, nid, cnp->cn_lkflags, vpp);
		if (error != 0)
			return (error);
	} else {
		error = f2fs_vget(dvp->v_mount, nid, cnp->cn_lkflags, vpp);
		if (error != 0)
			return (error);
	}
	if (cnp->cn_flags & MAKEENTRY)
		cache_enter(dvp, *vpp, cnp);
	return (0);
}

static int
new_inode(struct vnode *dvp, struct vnode **vpp, struct componentname *cnp,
    uint16_t mode, const char *target, uint32_t tlen)
{
	struct f2fs_mount *fm = FM_OF(dvp);
	struct f2fs_node *dn = VTOFN(dvp), *fn;
	struct f2fs_inode *dip = &dn->fn_ip, *ip;
	uint8_t *dname, ctxraw[FSCRYPT_CTX_SIZE];
	uint32_t dlen;
	uint32_t gid;
	int error, enc, opaque;

	gid = dip->gid;
	if (dip->mode & S_ISGID) {
		if (S_ISDIR(mode))
			mode |= S_ISGID;
	} else {
		gid = cnp->cn_cred->cr_gid;
	}
	fn = f2fs_node_alloc();
	dname = malloc(256, M_F2FS, M_WAITOK);
	ip = &fn->fn_ip;
	sx_xlock(&fm->fm_lock);
	if ((error = f2fs_reserve(&fm->fm_sb)) != 0)
		goto out;
	error = disk_name(fm, dn, cnp->cn_nameptr, cnp->cn_namelen, dname, &dlen);
	if (error != 0)
		goto out;
	enc = dn->fn_enc;
	if (enc && (error = name_key(fm, dn)) != 0)
		goto out;
	opaque = S_ISDIR(mode) && (cnp->cn_flags & ISWHITEOUT) != 0;
	if ((cnp->cn_flags & ISWHITEOUT) != 0) {
		error = wh_drop(fm, dip, dname, dlen);
		if (error != 0 && error != ENOENT)
			goto out;
	}
	error = f2fs_create(&fm->fm_sb, dip, dname, dlen, mode,
	    cnp->cn_cred->cr_uid, gid, !enc && S_ISREG(mode), ip);
	if (error != 0)
		goto out;
	ip_touch(dip, 1);
	f2fs_inode_flush(&fm->fm_sb, dip);
	fn->fn_ctx_loaded = 1;
	if (enc) {
		fn->fn_ctx = dn->fn_ctx;
		arc4rand(fn->fn_ctx.nonce, FSCRYPT_NONCE, 0);
		fn->fn_enc = 1;
		fscrypt_ctx_pack(&fn->fn_ctx, ctxraw);
		ip->advise |= F2FS_ADV_ENCRYPT | F2FS_ADV_ENC_NAME;
		error = f2fs_xattr_set(&fm->fm_sb, ip, F2FS_XATTR_ENCRYPTION, "c",
		    ctxraw, sizeof(ctxraw));
		if (error != 0)
			goto out;
	}
	if (target != NULL) {
		if (enc) {
			uint8_t *e = malloc(F2FS_BLKSIZE, M_F2FS, M_WAITOK | M_ZERO);
			uint32_t elen;

			if ((error = name_key(fm, fn)) == 0)
				error = fscrypt_name_enc(fn->fn_namekey,
				    fn->fn_ctx.flags, (const uint8_t *)target,
				    tlen, e + 2, &elen);
			if (error == 0) {
				e[0] = elen;
				e[1] = elen >> 8;
				error = f2fs_file_write(&fm->fm_sb, ip, 0,
				    elen + 3, e);
			}
			free(e, M_F2FS);
		} else {
			error = f2fs_file_write(&fm->fm_sb, ip, 0, tlen, target);
		}
		if (error != 0)
			goto out;
	}
	if (opaque) {
		error = f2fs_xattr_set(&fm->fm_sb, ip, F2FS_XATTR_USER,
		    F2FS_OPAQUE_XATTR, "y", 1);
		if (error != 0)
			goto out;
		fn->fn_opaque = 2;
	}
	LIST_INSERT_HEAD(&fm->fm_ino[ip->ino % F2FS_INO_HASH], fn, fn_link);
	fn->fn_listed = 1;
out:
	sx_xunlock(&fm->fm_lock);
	free(dname, M_F2FS);
	if (error != 0) {
		f2fs_node_free(fn);
		return (error);
	}
	error = f2fs_node_attach(dvp->v_mount, fn, LK_EXCLUSIVE, vpp);
	if (error == 0 && (cnp->cn_flags & MAKEENTRY))
		cache_enter(dvp, *vpp, cnp);
	return (error);
}

static uint16_t
mode_of(struct vattr *vap)
{
	uint16_t t;

	switch (vap->va_type) {
	case VDIR:
		t = S_IFDIR;
		break;
	case VLNK:
		t = S_IFLNK;
		break;
	case VFIFO:
		t = S_IFIFO;
		break;
	case VSOCK:
		t = S_IFSOCK;
		break;
	case VCHR:
		t = S_IFCHR;
		break;
	case VBLK:
		t = S_IFBLK;
		break;
	default:
		t = S_IFREG;
		break;
	}
	return (t | (vap->va_mode & ALLPERMS));
}

static int
f2fs_vcreate(struct vop_create_args *ap)
{
	return (new_inode(ap->a_dvp, ap->a_vpp, ap->a_cnp, mode_of(ap->a_vap),
	    NULL, 0));
}

static int
f2fs_mknod(struct vop_mknod_args *ap)
{
	if (ap->a_vap->va_type != VFIFO && ap->a_vap->va_type != VSOCK)
		return (EOPNOTSUPP);
	return (new_inode(ap->a_dvp, ap->a_vpp, ap->a_cnp, mode_of(ap->a_vap),
	    NULL, 0));
}

static int
f2fs_mkdir(struct vop_mkdir_args *ap)
{
	return (new_inode(ap->a_dvp, ap->a_vpp, ap->a_cnp, mode_of(ap->a_vap),
	    NULL, 0));
}

static int
f2fs_symlink(struct vop_symlink_args *ap)
{
	size_t l = strlen(ap->a_target);

	if (l == 0 || l > 1024)
		return (ENAMETOOLONG);
	return (new_inode(ap->a_dvp, ap->a_vpp, ap->a_cnp,
	    S_IFLNK | (ap->a_vap->va_mode & ALLPERMS), ap->a_target,
	    (uint32_t)l));
}

static int
dirent_of(struct f2fs_mount *fm, struct f2fs_node *dn, struct vnode *vp,
    struct componentname *cnp, int isdir)
{
	struct f2fs_inode *ip = &VTOFN(vp)->fn_ip;
	struct f2fs_inode *dip = &dn->fn_ip;
	uint8_t dname[256];
	uint32_t dlen;
	int error;

	error = disk_name(fm, dn, cnp->cn_nameptr, cnp->cn_namelen, dname, &dlen);
	if (error != 0)
		return (error);
	if ((error = f2fs_dir_remove(&fm->fm_sb, dip, dname, dlen)) != 0)
		return (error);
	ip_touch(dip, 1);
	if (isdir) {
		dip->nlink--;
		ip->nlink = 0;
	} else if (ip->nlink > 0) {
		ip->nlink--;
	}
	ip_touch(ip, 0);
	if (ip->nlink == 0)
		f2fs_orphan_add(&fm->fm_sb, ip->ino);
	error = f2fs_inode_flush(&fm->fm_sb, dip);
	if (error == 0 && ip->nlink != 0)
		error = f2fs_inode_flush(&fm->fm_sb, ip);
	return (error);
}

static int
f2fs_remove(struct vop_remove_args *ap)
{
	struct f2fs_mount *fm = FM_OF(ap->a_dvp);
	int error;

	if (ap->a_vp->v_type == VDIR)
		return (EISDIR);
	sx_xlock(&fm->fm_lock);
	error = f2fs_reserve(&fm->fm_sb);
	if (error == 0 || error == ENOSPC)
		error = dirent_of(fm, VTOFN(ap->a_dvp), ap->a_vp, ap->a_cnp, 0);
	if (error == 0 && (ap->a_cnp->cn_flags & DOWHITEOUT) != 0)
		error = wh_make(fm, VTOFN(ap->a_dvp), ap->a_cnp);
	sx_xunlock(&fm->fm_lock);
	return (error);
}

static int
f2fs_rmdir(struct vop_rmdir_args *ap)
{
	struct f2fs_mount *fm = FM_OF(ap->a_dvp);
	int error;

	sx_xlock(&fm->fm_lock);
	if (!wh_only(fm, &VTOFN(ap->a_vp)->fn_ip))
		error = ENOTEMPTY;
	else {
		error = f2fs_reserve(&fm->fm_sb);
		if (error == 0 || error == ENOSPC)
			error = wh_clear(fm, &VTOFN(ap->a_vp)->fn_ip);
		if (error == 0)
			error = dirent_of(fm, VTOFN(ap->a_dvp), ap->a_vp,
			    ap->a_cnp, 1);
	}
	if (error == 0 && (ap->a_cnp->cn_flags & DOWHITEOUT) != 0)
		error = wh_make(fm, VTOFN(ap->a_dvp), ap->a_cnp);
	sx_xunlock(&fm->fm_lock);
	if (error == 0)
		cache_purge(ap->a_vp);
	return (error);
}

static int
f2fs_link(struct vop_link_args *ap)
{
	struct f2fs_mount *fm = FM_OF(ap->a_tdvp);
	struct f2fs_node *dn = VTOFN(ap->a_tdvp), *fn = VTOFN(ap->a_vp);
	uint8_t dname[256];
	uint32_t dlen;
	int error;

	if (ap->a_vp->v_type == VDIR)
		return (EPERM);
	sx_xlock(&fm->fm_lock);
	f2fs_ctx_load(fm, dn);
	f2fs_ctx_load(fm, fn);
	if (dn->fn_enc && (!fn->fn_enc || memcmp(dn->fn_ctx.key_id,
	    fn->fn_ctx.key_id, FSCRYPT_KEY_ID) != 0)) {
		error = EXDEV;
		goto out;
	}
	if ((error = f2fs_reserve(&fm->fm_sb)) != 0)
		goto out;
	error = disk_name(fm, dn, ap->a_cnp->cn_nameptr, ap->a_cnp->cn_namelen,
	    dname, &dlen);
	if (error == 0 && (ap->a_cnp->cn_flags & ISWHITEOUT) != 0) {
		error = wh_drop(fm, &dn->fn_ip, dname, dlen);
		if (error == ENOENT)
			error = 0;
	}
	if (error == 0)
		error = f2fs_dir_add(&fm->fm_sb, &dn->fn_ip, dname, dlen,
		    fn->fn_ip.ino, fn->fn_ip.mode);
	if (error == 0) {
		fn->fn_ip.nlink++;
		ip_touch(&fn->fn_ip, 0);
		ip_touch(&dn->fn_ip, 1);
		f2fs_inode_flush(&fm->fm_sb, &dn->fn_ip);
		error = f2fs_inode_flush(&fm->fm_sb, &fn->fn_ip);
	}
out:
	sx_xunlock(&fm->fm_lock);
	return (error);
}

/* True if dir is ancestor or equal: walking .. from td reaches fino.  */
static int
is_under(struct f2fs_mount *fm, uint32_t td, uint32_t fino)
{
	struct f2fs_inode *ip;
	uint32_t cur = td;
	int error, n, hit = 0;

	ip = malloc(sizeof(*ip), M_F2FS, M_WAITOK);
	for (n = 0; n < 4096; n++) {
		if (cur == fino) {
			hit = 1;
			break;
		}
		if (cur == fm->fm_sb.root_ino)
			break;
		if ((error = f2fs_inode_read(&fm->fm_sb, cur, ip)) != 0)
			break;
		cur = ip->pino;
	}
	free(ip, M_F2FS);
	return (hit);
}

static int
f2fs_rename(struct vop_rename_args *ap)
{
	struct vnode *tvp = ap->a_tvp, *tdvp = ap->a_tdvp;
	struct vnode *fvp = ap->a_fvp, *fdvp = ap->a_fdvp;
	struct componentname *fcnp = ap->a_fcnp, *tcnp = ap->a_tcnp;
	struct f2fs_mount *fm = FM_OF(tdvp);
	struct f2fs_node *fdn = VTOFN(fdvp), *tdn = VTOFN(tdvp);
	struct f2fs_node *fn = VTOFN(fvp), *tn = tvp ? VTOFN(tvp) : NULL;
	uint8_t *fname, *tname;
	uint32_t flen, tlen;
	int error, isdir;
	bool seqc;

	seqc = false;
	if (fvp->v_mount != tdvp->v_mount ||
	    (tvp != NULL && fvp->v_mount != tvp->v_mount)) {
		error = EXDEV;
		goto release;
	}
	isdir = fvp->v_type == VDIR;
	fname = malloc(512, M_F2FS, M_WAITOK);
	tname = fname + 256;
	sx_xlock(&fm->fm_lock);
	f2fs_ctx_load(fm, tdn);
	f2fs_ctx_load(fm, fn);
	if (tdn->fn_enc && (!fn->fn_enc || memcmp(tdn->fn_ctx.key_id,
	    fn->fn_ctx.key_id, FSCRYPT_KEY_ID) != 0)) {
		error = EXDEV;
		goto out;
	}
	if ((error = f2fs_reserve(&fm->fm_sb)) != 0)
		goto out;
	if (tn == fn) {
		error = 0;
		goto out;
	}
	if (isdir && tdn != fdn && is_under(fm, tdn->fn_ip.ino, fn->fn_ip.ino)) {
		error = EINVAL;
		goto out;
	}
	if (tn != NULL) {
		if (isdir && tvp->v_type != VDIR) {
			error = ENOTDIR;
			goto out;
		}
		if (!isdir && tvp->v_type == VDIR) {
			error = EISDIR;
			goto out;
		}
		if (isdir && !wh_only(fm, &tn->fn_ip)) {
			error = ENOTEMPTY;
			goto out;
		}
		if (isdir && (error = wh_clear(fm, &tn->fn_ip)) != 0)
			goto out;
	}
	error = disk_name(fm, fdn, fcnp->cn_nameptr, fcnp->cn_namelen, fname,
	    &flen);
	if (error == 0)
		error = disk_name(fm, tdn, tcnp->cn_nameptr, tcnp->cn_namelen,
		    tname, &tlen);
	if (error != 0)
		goto out;
	{
		struct f2fs_dirent *de = malloc(sizeof(*de), M_F2FS, M_WAITOK);

		error = f2fs_dir_find(&fm->fm_sb, &fdn->fn_ip, fname, flen, de);
		if (error == 0 && de->ino != fn->fn_ip.ino)
			error = ENOENT;
		free(de, M_F2FS);
		if (error != 0)
			goto out;
	}
	if (tvp != NULL)
		vn_seqc_write_begin(tvp);
	vn_seqc_write_begin(tdvp);
	vn_seqc_write_begin(fvp);
	vn_seqc_write_begin(fdvp);
	seqc = true;
	if (tn != NULL) {
		error = f2fs_dir_retarget(&fm->fm_sb, &tdn->fn_ip, tname, tlen,
		    fn->fn_ip.ino, fn->fn_ip.mode);
		if (error != 0)
			goto out;
		if (isdir) {
			tn->fn_ip.nlink = 0;
			tdn->fn_ip.nlink--;
		} else if (tn->fn_ip.nlink > 0) {
			tn->fn_ip.nlink--;
		}
		ip_touch(&tn->fn_ip, 0);
		if (tn->fn_ip.nlink == 0)
			f2fs_orphan_add(&fm->fm_sb, tn->fn_ip.ino);
		f2fs_inode_flush(&fm->fm_sb, &tn->fn_ip);
	} else {
		if ((tcnp->cn_flags & ISWHITEOUT) != 0) {
			error = wh_drop(fm, &tdn->fn_ip, tname, tlen);
			if (error != 0 && error != ENOENT)
				goto out;
		}
		error = f2fs_dir_add(&fm->fm_sb, &tdn->fn_ip, tname, tlen,
		    fn->fn_ip.ino, fn->fn_ip.mode);
		if (error != 0)
			goto out;
	}
	error = f2fs_dir_remove(&fm->fm_sb, &fdn->fn_ip, fname, flen);
	if (error != 0)
		goto out;
	if ((fcnp->cn_flags & DOWHITEOUT) != 0) {
		error = wh_make(fm, fdn, fcnp);
		if (error != 0)
			goto out;
	}
	if (isdir && tdn != fdn) {
		error = f2fs_dir_retarget(&fm->fm_sb, &fn->fn_ip,
		    (const uint8_t *)"..", 2, tdn->fn_ip.ino, S_IFDIR);
		if (error != 0 && error != ENOENT)
			goto out;
		fdn->fn_ip.nlink--;
		if (tn == NULL)
			tdn->fn_ip.nlink++;
	}
	fn->fn_ip.pino = tdn->fn_ip.ino;
	ip_touch(&fn->fn_ip, 0);
	ip_touch(&fdn->fn_ip, 1);
	ip_touch(&tdn->fn_ip, 1);
	f2fs_inode_flush(&fm->fm_sb, &fn->fn_ip);
	f2fs_inode_flush(&fm->fm_sb, &fdn->fn_ip);
	error = f2fs_inode_flush(&fm->fm_sb, &tdn->fn_ip);
	cache_purge(fvp);
	cache_purge(fdvp);
	cache_purge(tdvp);
	if (tvp != NULL)
		cache_purge(tvp);
out:
	if (seqc) {
		if (tvp != NULL)
			vn_seqc_write_end(tvp);
		vn_seqc_write_end(tdvp);
		vn_seqc_write_end(fvp);
		vn_seqc_write_end(fdvp);
	}
	sx_xunlock(&fm->fm_lock);
	free(fname, M_F2FS);
release:
	if (tvp != NULL) {
		if (tvp == tdvp)
			vrele(tdvp);
		else
			vput(tdvp);
		vput(tvp);
	} else {
		vput(tdvp);
	}
	vrele(fdvp);
	vrele(fvp);
	return (error);
}

static int
f2fs_open(struct vop_open_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);
	int error = 0;

	if (vp->v_type == VCHR || vp->v_type == VBLK)
		return (ENXIO);
	sx_xlock(&fm->fm_lock);
	f2fs_ctx_load(fm, fn);
	if (fn->fn_enc && vp->v_type == VREG)
		error = content_key(fm, fn);
	else if (fn->fn_enc == 2)
		error = EIO;
	sx_xunlock(&fm->fm_lock);
	if (error != 0)
		return (error);
	if (vp->v_type == VREG)
		vnode_create_vobject(vp, fn->fn_ip.size, ap->a_td);
	return (0);
}

static int
f2fs_access(struct vop_access_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_inode *ip = &VTOFN(vp)->fn_ip;

	if ((ap->a_accmode & VWRITE) && (vp->v_mount->mnt_flag & MNT_RDONLY) &&
	    (vp->v_type == VDIR || vp->v_type == VLNK || vp->v_type == VREG))
		return (EROFS);
	return (vaccess(vp->v_type, ip->mode & ALLPERMS, ip->uid, ip->gid,
	    ap->a_accmode, ap->a_cred));
}

static int
f2fs_fplookup_vexec(struct vop_fplookup_vexec_args *ap)
{
	struct f2fs_node *fn;
	mode_t all_x, mode;

	fn = VTOFN_SMR(ap->a_vp);
	if (__predict_false(fn == NULL))
		return (EAGAIN);
	if ((atomic_load_8(&fn->fn_ip.advise) & F2FS_ADV_ENCRYPT) != 0)
		return (EAGAIN);
	all_x = S_IXUSR | S_IXGRP | S_IXOTH;
	mode = atomic_load_16(&fn->fn_ip.mode) & ALLPERMS;
	if (__predict_true((mode & all_x) == all_x))
		return (0);
	return (vaccess_vexec_smr(mode, atomic_load_32(&fn->fn_ip.uid),
	    atomic_load_32(&fn->fn_ip.gid), ap->a_cred));
}

static uint64_t f2fs_link_size(struct vnode *);

static int
dir_opaque(struct vnode *vp)
{
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);
	char val[2];
	uint32_t len;

	if (fn->fn_opaque == 0) {
		sx_xlock(&fm->fm_lock);
		fn->fn_opaque = f2fs_xattr_get(&fm->fm_sb, &fn->fn_ip,
		    F2FS_XATTR_USER, F2FS_OPAQUE_XATTR, val, sizeof(val),
		    &len) == 0 ? 2 : 1;
		sx_xunlock(&fm->fm_lock);
	}
	return (fn->fn_opaque == 2);
}

static int
f2fs_getattr(struct vop_getattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct vattr *vap = ap->a_vap;
	struct f2fs_inode *ip = &VTOFN(vp)->fn_ip;

	vap->va_type = vp->v_type;
	vap->va_mode = ip->mode & ALLPERMS;
	vap->va_nlink = ip->nlink;
	vap->va_uid = ip->uid;
	vap->va_gid = ip->gid;
	vap->va_fsid = vp->v_mount->mnt_stat.f_fsid.val[0];
	vap->va_fileid = ip->ino;
	vap->va_size = vp->v_type == VLNK ? f2fs_link_size(vp) : ip->size;
	vap->va_blocksize = F2FS_BLKSIZE;
	vap->va_mtime.tv_sec = ip->mtime;
	vap->va_mtime.tv_nsec = ip->mtime_ns;
	vap->va_atime.tv_sec = ip->atime;
	vap->va_atime.tv_nsec = ip->atime_ns;
	vap->va_ctime.tv_sec = ip->ctime;
	vap->va_ctime.tv_nsec = ip->ctime_ns;
	vap->va_birthtime = vap->va_ctime;
	vap->va_gen = ip->gen;
	vap->va_flags = 0;
	if (vp->v_type == VDIR && dir_opaque(vp))
		vap->va_flags |= OPAQUE;
	vap->va_rdev = NODEV;
	vap->va_bytes = ip->blocks > 0 ? (ip->blocks - 1) * F2FS_BLKSIZE : 0;
	vap->va_filerev = 0;
	return (0);
}

/* An inode must never reach a checkpoint inline with a size that cannot be. */
static int
inline_fit(struct f2fs_mount *fm, struct f2fs_inode *ip, uint64_t size)
{
	int error;

	if (!(ip->inl & F2FS_INL_DATA) || size <= (ip->addrs - 1) * 4)
		return (0);
	sx_xlock(&fm->fm_lock);
	error = 0;
	if (ip->inl & F2FS_INL_DATA) {
		error = f2fs_reserve(&fm->fm_sb);
		if (error == 0)
			error = f2fs_inline_convert(&fm->fm_sb, ip);
		if (error == 0)
			error = f2fs_inode_flush(&fm->fm_sb, ip);
	}
	sx_xunlock(&fm->fm_lock);
	return (error);
}

static int
set_size(struct vnode *vp, uint64_t size, struct ucred *cred)
{
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);
	struct f2fs_inode *ip = &fn->fn_ip;
	struct buf *bp;
	uint32_t in;
	int error;

	if (size < ip->size && (in = size & (F2FS_BLKSIZE - 1)) != 0) {
		error = bread(vp, size >> F2FS_BLKBITS, F2FS_BLKSIZE, cred, &bp);
		if (error != 0)
			return (error);
		memset((char *)bp->b_data + in, 0, F2FS_BLKSIZE - in);
		if ((error = bwrite(bp)) != 0)
			return (error);
	}
	if ((error = inline_fit(fm, ip, size)) != 0)
		return (error);
	error = vtruncbuf(vp, size, F2FS_BLKSIZE);
	if (error != 0)
		return (error);
	vnode_pager_setsize(vp, size);
	sx_xlock(&fm->fm_lock);
	if ((error = f2fs_reserve(&fm->fm_sb)) == 0)
		error = f2fs_truncate_raw(&fm->fm_sb, ip, size);
	ip_touch(ip, 1);
	if (error == 0)
		error = f2fs_inode_flush(&fm->fm_sb, ip);
	sx_xunlock(&fm->fm_lock);
	return (error);
}

static int
f2fs_setattr(struct vop_setattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct vattr *vap = ap->a_vap;
	struct ucred *cred = ap->a_cred;
	struct thread *td = curthread;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_inode *ip = &VTOFN(vp)->fn_ip;
	uid_t uid;
	gid_t gid;
	int error;

	if (vap->va_type != VNON || vap->va_nlink != (nlink_t)VNOVAL ||
	    vap->va_fsid != (dev_t)VNOVAL || vap->va_fileid != VNOVAL ||
	    vap->va_blocksize != VNOVAL || vap->va_rdev != (dev_t)VNOVAL ||
	    vap->va_bytes != (u_quad_t)VNOVAL || vap->va_gen != (u_long)VNOVAL)
		return (EINVAL);
	if (vp->v_mount->mnt_flag & MNT_RDONLY)
		return (EROFS);
	if (vap->va_flags != (u_long)VNOVAL && vap->va_flags != 0)
		return (EOPNOTSUPP);
	if (vap->va_size != (u_quad_t)VNOVAL) {
		if (vp->v_type == VDIR)
			return (EISDIR);
		if (vp->v_type == VREG) {
			error = set_size(vp, vap->va_size, cred);
			if (error != 0)
				return (error);
		}
	}
	if (vap->va_mode != (mode_t)VNOVAL) {
		if ((error = VOP_ACCESS(vp, VADMIN, cred, td)) != 0)
			return (error);
		if (vp->v_type != VDIR && (vap->va_mode & S_ISTXT) &&
		    priv_check_cred(cred, PRIV_VFS_STICKYFILE))
			return (EFTYPE);
		if (!groupmember(ip->gid, cred) && (vap->va_mode & S_ISGID) &&
		    priv_check_cred(cred, PRIV_VFS_SETGID))
			return (EPERM);
		sx_xlock(&fm->fm_lock);
		ip->mode = (ip->mode & S_IFMT) | (vap->va_mode & ALLPERMS);
		ip_touch(ip, 0);
		f2fs_inode_flush(&fm->fm_sb, ip);
		sx_xunlock(&fm->fm_lock);
	}
	if (vap->va_uid != (uid_t)VNOVAL || vap->va_gid != (gid_t)VNOVAL) {
		uid = vap->va_uid == (uid_t)VNOVAL ? ip->uid : vap->va_uid;
		gid = vap->va_gid == (gid_t)VNOVAL ? ip->gid : vap->va_gid;
		if ((error = VOP_ACCESS(vp, VADMIN, cred, td)) != 0)
			return (error);
		if ((uid != ip->uid || !groupmember(gid, cred)) &&
		    (gid != ip->gid || uid != ip->uid) &&
		    (error = priv_check_cred(cred, PRIV_VFS_CHOWN)) != 0)
			return (error);
		sx_xlock(&fm->fm_lock);
		ip->uid = uid;
		ip->gid = gid;
		if (priv_check_cred(cred, PRIV_VFS_RETAINSUGID))
			ip->mode &= ~(S_ISUID | S_ISGID);
		ip_touch(ip, 0);
		f2fs_inode_flush(&fm->fm_sb, ip);
		sx_xunlock(&fm->fm_lock);
	}
	if (vap->va_atime.tv_sec != VNOVAL || vap->va_mtime.tv_sec != VNOVAL) {
		if ((error = vn_utimes_perm(vp, vap, cred, td)) != 0)
			return (error);
		sx_xlock(&fm->fm_lock);
		if (vap->va_atime.tv_sec != VNOVAL) {
			ip->atime = vap->va_atime.tv_sec;
			ip->atime_ns = vap->va_atime.tv_nsec;
		}
		if (vap->va_mtime.tv_sec != VNOVAL) {
			ip->mtime = vap->va_mtime.tv_sec;
			ip->mtime_ns = vap->va_mtime.tv_nsec;
		}
		ip_touch(ip, 0);
		f2fs_inode_flush(&fm->fm_sb, ip);
		sx_xunlock(&fm->fm_lock);
	}
	return (0);
}

static daddr_t batch_read(struct f2fs_mount *, struct f2fs_node *,
    struct vnode *, daddr_t, daddr_t);

/* Copies a resident block without mapping a buffer for it. */
static int
read_cached(struct vnode *vp, struct uio *uio, daddr_t lbn, uint32_t in,
    uint32_t n)
{
	vm_object_t obj = vp->v_object;
	vm_page_t m;
	int error;

	if (obj == NULL)
		return (EJUSTRETURN);
	m = vm_page_grab_unlocked(obj, lbn, VM_ALLOC_NOCREAT | VM_ALLOC_SBUSY |
	    VM_ALLOC_IGN_SBUSY);
	if (m == NULL)
		return (EJUSTRETURN);
	if (!vm_page_all_valid(m)) {
		vm_page_sunbusy(m);
		return (EJUSTRETURN);
	}
	error = uiomove_fromphys(&m, in, n, uio);
	vm_page_sunbusy(m);
	return (error);
}

static int
f2fs_read(struct vop_read_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct uio *uio = ap->a_uio;
	struct f2fs_node *fn = VTOFN(vp);
	struct f2fs_inode *ip = &fn->fn_ip;
	struct buf *bp;
	daddr_t lbn, start, end;
	off_t left;
	uint32_t in, n;
	int error = 0, seq;
	bool direct;

	if (vp->v_type == VDIR)
		return (EISDIR);
	if (vp->v_type != VREG)
		return (EOPNOTSUPP);
	if (uio->uio_offset < 0)
		return (EINVAL);
	direct = (ap->a_ioflag & IO_DIRECT) != 0;
	while (uio->uio_resid > 0) {
		left = (off_t)ip->size - uio->uio_offset;
		if (left <= 0)
			break;
		in = uio->uio_offset & (F2FS_BLKSIZE - 1);
		n = MIN(F2FS_BLKSIZE - in, MIN(uio->uio_resid, left));
		lbn = uio->uio_offset >> F2FS_BLKBITS;
		if (!direct) {
			seq = ap->a_ioflag >> IO_SEQSHIFT;
			if (seq <= 1 || lbn > fn->fn_ra_end) {
				fn->fn_ra_end = seq > 1 ? lbn : 0;
			}
			if (seq > 1 && lbn + F2FS_RA_WIN / 2 >= fn->fn_ra_end) {
				start = MAX(lbn, fn->fn_ra_end);
				end = MIN(lbn + MIN(seq * 32, F2FS_RA_WIN),
				    (daddr_t)((ip->size - 1) >> F2FS_BLKBITS) + 1);
				if (end > start)
					fn->fn_ra_end = batch_read(FM_OF(vp), fn, vp,
					    start, end);
			}
			error = read_cached(vp, uio, lbn, in, n);
			if (error == 0)
				continue;
			if (error != EJUSTRETURN)
				break;
		}
		error = bread(vp, lbn, F2FS_BLKSIZE, NOCRED, &bp);
		if (error != 0)
			break;
		error = uiomove((char *)bp->b_data + in, n, uio);
		if ((ap->a_ioflag & IO_VMIO) != 0 || direct)
			bp->b_flags |= B_RELBUF;
		brelse(bp);
		if (error != 0)
			break;
	}
	return (error);
}

static int
f2fs_write(struct vop_write_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct uio *uio = ap->a_uio;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);
	struct f2fs_inode *ip = &fn->fn_ip;
	struct f2fs_sb *sb = &fm->fm_sb;
	struct buf *bp;
	off_t osize;
	uint64_t blocks, limit, used;
	uint32_t in, n;
	int error = 0, full;

	if (vp->v_type != VREG)
		return (EOPNOTSUPP);
	if (fn->fn_pinned)
		return (EPERM);
	if (ap->a_ioflag & IO_APPEND)
		uio->uio_offset = ip->size;
	if (uio->uio_offset < 0)
		return (EINVAL);
	if (uio->uio_resid == 0)
		return (0);
	if ((error = vn_rlimit_fsize(vp, uio, uio->uio_td)) != 0)
		return (error);
	in = uio->uio_offset & (F2FS_BLKSIZE - 1);
	blocks = howmany((uint64_t)uio->uio_resid + in, F2FS_BLKSIZE);
	sx_xlock(&fm->fm_lock);
	/* Keep writeback headroom without consuming a small volume. */
	limit = sb->user_blocks - MIN(32768, sb->user_blocks / 8);
	used = sb->valid_blocks + atomic_load_int(&fm->fm_delwri);
	sx_xunlock(&fm->fm_lock);
	if (used >= limit || blocks > limit - used)
		return (ENOSPC);
	error = inline_fit(fm, ip, uio->uio_offset + uio->uio_resid);
	if (error != 0)
		return (error);
	osize = ip->size;
	while (uio->uio_resid > 0) {
		daddr_t lbn = uio->uio_offset >> F2FS_BLKBITS;

		in = uio->uio_offset & (F2FS_BLKSIZE - 1);
		n = MIN(F2FS_BLKSIZE - in, uio->uio_resid);
		full = n == F2FS_BLKSIZE;
		if (uio->uio_offset + n > (off_t)ip->size)
			vnode_pager_setsize(vp, uio->uio_offset + n);
		if (full || ((uint64_t)lbn << F2FS_BLKBITS) >= ip->size) {
			bp = getblk(vp, lbn, F2FS_BLKSIZE, PCATCH, 0,
			    full ? GB_UNMAPPED : 0);
			if (bp == NULL) {
				error = EINTR;
				break;
			}
			if (!full)
				vfs_bio_clrbuf(bp);
		} else if ((error = bread(vp, lbn, F2FS_BLKSIZE, NOCRED,
		    &bp)) != 0) {
			break;
		}
		if (buf_mapped(bp))
			error = uiomove((char *)bp->b_data + in, n, uio);
		else
			error = uiomove_fromphys(bp->b_pages, in, n, uio);
		if (error != 0) {
			if (bp->b_bufsize == 0 || (bp->b_flags & B_DELWRI) == 0)
				bp->b_flags |= B_INVAL | B_RELBUF;
			brelse(bp);
			break;
		}
		sx_xlock(&fm->fm_lock);
		if ((uint64_t)uio->uio_offset > ip->size) {
			if (!ip->ordered) {
				ip->dsize = ip->size;
				ip->ordered = 1;
			}
			ip->size = uio->uio_offset;
		}
		sx_xunlock(&fm->fm_lock);
		if ((bp->b_flags & B_DELWRI) == 0 && bp->b_fsprivate1 == NULL) {
			struct g_io_tag tag;

			/* Attribute a delayed buffer to its first dirtier. */
			if (g_disk_sched_enabled() || g_disk_sched_weighted()) {
				g_io_capture(&tag, BIO_WRITE,
				    (ap->a_ioflag & IO_SYNC) != 0);
				g_io_buf_tag(bp, &tag);
			}
			bp->b_fsprivate1 = fm;
			atomic_add_int(&fm->fm_delwri, 1);
		}
		if (ap->a_ioflag & IO_SYNC)
			error = bwrite(bp);
		else if (buf_dirty_count_severe() ||
		    (ap->a_ioflag & IO_ASYNC))
			bawrite(bp);
		else
			bdwrite(bp);
		if (error != 0)
			break;
	}
	sx_xlock(&fm->fm_lock);
	if (error != 0 && (uint64_t)osize < ip->size && uio->uio_resid > 0)
		vnode_pager_setsize(vp, ip->size);
	ip_touch(ip, 1);
	if (ap->a_cred != NULL && ap->a_cred != NOCRED &&
	    (ip->mode & (S_ISUID | S_ISGID)) &&
	    priv_check_cred(ap->a_cred, PRIV_VFS_RETAINSUGID))
		ip->mode &= ~(S_ISUID | S_ISGID);
	f2fs_inode_flush(&fm->fm_sb, ip);
	if (error == 0 && (ap->a_ioflag & IO_SYNC)) {
		ip->ordered = 0;
		f2fs_inode_flush(&fm->fm_sb, ip);
		error = f2fs_checkpoint(&fm->fm_sb);
	}
	sx_xunlock(&fm->fm_lock);
	return (error);
}

static struct f2fs_dio *
dio_get(struct f2fs_mount *fm, struct f2fs_node *fn, struct buf *bp)
{
	struct f2fs_dio *di;

	mtx_lock(&fm->fm_cmtx);
	while ((di = SLIST_FIRST(&fm->fm_dfree)) == NULL)
		msleep(&fm->fm_dfree, &fm->fm_cmtx, PRIBIO, "f2fsdi", 0);
	SLIST_REMOVE_HEAD(&fm->fm_dfree, di_link);
	mtx_unlock(&fm->fm_cmtx);
	di->di_fm = fm;
	di->di_fn = fn;
	di->di_bp = bp;
	return (di);
}

static void
dio_put(struct f2fs_dio *di)
{
	struct f2fs_mount *fm = di->di_fm;

	mtx_lock(&fm->fm_cmtx);
	SLIST_INSERT_HEAD(&fm->fm_dfree, di, di_link);
	wakeup(&fm->fm_dfree);
	mtx_unlock(&fm->fm_cmtx);
}

static void
io_finish(struct f2fs_mount *fm, struct buf *bp, int error, int counted)
{
	if (error != 0) {
		bp->b_error = error;
		bp->b_ioflags |= BIO_ERROR;
		/* A rewrite cannot succeed; keeping it dirty stalls every writer. */
		if (error == ENOSPC && bp->b_iocmd == BIO_WRITE)
			bp->b_flags |= B_INVAL | B_RELBUF;
	} else {
		bp->b_resid = 0;
	}
	bufdone(bp);
	if (counted) {
		mtx_lock(&fm->fm_cmtx);
		if (--fm->fm_dio == 0)
			wakeup(&fm->fm_cwrites);
		mtx_unlock(&fm->fm_cmtx);
	}
}

static void
read_decrypt(void *arg, int pending __unused)
{
	struct f2fs_dio *di = arg;
	struct buf *bp = di->di_bp;
	struct f2fs_mount *fm = di->di_fm;
	uint8_t iv[AES_XTS_IV_LEN];
	int error;

	le64enc(iv, bp->b_lblkno);
	error = crypt_run(di->di_fn->fn_sid, iv, sizeof(iv), bp->b_data,
	    bp->b_data, F2FS_BLKSIZE, 0);
	dio_put(di);
	io_finish(fm, bp, error, 1);
}

static void
batch_task(void *arg, int pending __unused)
{
	struct f2fs_rb *rb = arg;
	struct f2fs_mount *fm = rb->rb_fm;
	struct buf *bp;
	uint8_t iv[AES_XTS_IV_LEN];
	uint32_t i;
	int error;

	for (i = 0; i < rb->rb_count; i++) {
		bp = rb->rb_bufs[i];
		error = rb->rb_error;
		if (error == 0 && rb->rb_data != NULL) {
			if (buf_mapped(bp))
				memcpy(bp->b_data, rb->rb_data +
				    i * F2FS_BLKSIZE, F2FS_BLKSIZE);
			else
				physcopyin(rb->rb_data + i * F2FS_BLKSIZE,
				    VM_PAGE_TO_PHYS(bp->b_pages[0]),
				    F2FS_BLKSIZE);
		}
		if (error == 0) {
			if (rb->rb_fn->fn_enc) {
				le64enc(iv, bp->b_lblkno);
				error = crypt_run(rb->rb_fn->fn_sid, iv,
				    sizeof(iv), bp->b_data, bp->b_data,
				    F2FS_BLKSIZE, 0);
			}
		}
		io_finish(fm, bp, error, 0);
	}
	mtx_lock(&fm->fm_cmtx);
	rb->rb_busy = 0;
	if (--fm->fm_dio == 0)
		wakeup(&fm->fm_cwrites);
	mtx_unlock(&fm->fm_cmtx);
}

static void
batch_done(struct bio *bio)
{
	struct f2fs_rb *rb = bio->bio_caller2;
	struct f2fs_mount *fm = rb->rb_fm;

	rb->rb_error = bio->bio_error;
	g_destroy_bio(bio);
	if (rb->rb_data == NULL && !rb->rb_fn->fn_enc) {
		batch_task(rb, 0);
		return;
	}
	TASK_INIT(&rb->rb_task, 0, batch_task, rb);
	taskqueue_enqueue(fm->fm_tq, &rb->rb_task);
}

/*
 * Reads uncached blocks of a contiguous run with a single device request.
 * Returns how many blocks were queued, or -1 when every request slot is busy.
 */
static int
batch_run(struct f2fs_mount *fm, struct f2fs_node *fn, struct vnode *vp,
    daddr_t lbn, uint32_t addr, uint32_t n)
{
	struct f2fs_rb *rb = NULL;
	struct bio *bio;
	struct buf *bp;
	uint32_t i, k = 0;
	int j;

	bio = f2fs_bio_get(fm);
	mtx_lock(&fm->fm_cmtx);
	n = f2fs_cache_clear_run(fm, (uint64_t)addr << F2FS_BLKBITS, n);
	for (j = 0; j < F2FS_RB && n != 0; j++) {
		if (!fm->fm_rbs[j].rb_busy) {
			rb = &fm->fm_rbs[j];
			rb->rb_busy = 1;
			fm->fm_dio++;
			break;
		}
	}
	mtx_unlock(&fm->fm_cmtx);
	if (rb == NULL) {
		g_destroy_bio(bio);
		return (n == 0 ? 0 : -1);
	}
	for (i = 0; i < n; i++) {
		bp = getblk(vp, lbn + i, F2FS_BLKSIZE, 0, 0, GB_LOCK_NOWAIT |
		    (fn->fn_enc ? 0 : GB_UNMAPPED));
		if (bp == NULL)
			break;
		if (bp->b_flags & (B_CACHE | B_DELWRI)) {
			bqrelse(bp);
			break;
		}
		bp->b_iocmd = BIO_READ;
		bp->b_flags |= B_ASYNC;
		bp->b_flags &= ~B_INVAL;
		bp->b_ioflags &= ~BIO_ERROR;
		bp->b_iooffset = 0;
		vfs_busy_pages(bp, 0);
		BUF_KERNPROC(bp);
		rb->rb_bufs[k++] = bp;
	}
	if (k == 0) {
		mtx_lock(&fm->fm_cmtx);
		rb->rb_busy = 0;
		if (--fm->fm_dio == 0)
			wakeup(&fm->fm_cwrites);
		mtx_unlock(&fm->fm_cmtx);
		g_destroy_bio(bio);
		return (0);
	}
	rb->rb_fn = fn;
	rb->rb_count = k;
	rb->rb_error = 0;
	bio->bio_cmd = BIO_READ;
	bio->bio_offset = (uint64_t)addr << F2FS_BLKBITS;
	bio->bio_length = (off_t)k * F2FS_BLKSIZE;
	if (rb->rb_data == NULL) {
		for (i = 0; i < k; i++)
			rb->rb_ma[i] = rb->rb_bufs[i]->b_pages[0];
		bio->bio_ma = rb->rb_ma;
		bio->bio_ma_n = k;
		bio->bio_ma_offset = 0;
		bio->bio_data = unmapped_buf;
		bio->bio_flags |= BIO_UNMAPPED;
	} else
		bio->bio_data = rb->rb_data;
	bio->bio_done = batch_done;
	bio->bio_caller2 = rb;
	g_io_request(bio, fm->fm_cp);
	return (k);
}

/*
 * A read-ahead request that fills the pages of the file's VM object directly,
 * without a buffer for each block.
 */
struct f2fs_pr {
	struct task	pr_task;
	struct f2fs_mount *pr_fm;
	struct f2fs_node *pr_fn;
	vm_object_t	pr_obj;
	daddr_t		pr_lbn;
	int		pr_n;
	int		pr_error;
	vm_page_t	pr_ma[F2FS_RA_MAX];
};

static void
page_finish(struct f2fs_pr *pr)
{
	struct f2fs_mount *fm = pr->pr_fm;
	vm_object_t obj = pr->pr_obj;
	vm_ooffset_t size, off;
	vm_page_t m;
	int i;

	if (pr->pr_error != 0) {
		VM_OBJECT_WLOCK(obj);
		for (i = 0; i < pr->pr_n; i++)
			vm_page_free_invalid(pr->pr_ma[i]);
		VM_OBJECT_WUNLOCK(obj);
	} else {
		VM_OBJECT_RLOCK(obj);
		size = obj->un_pager.vnp.vnp_size;
		for (i = 0; i < pr->pr_n; i++) {
			m = pr->pr_ma[i];
			off = IDX_TO_OFF(m->pindex);
			if (off >= size)
				pmap_zero_page(m);
			else if (off + PAGE_SIZE > size)
				pmap_zero_page_area(m, size - off,
				    PAGE_SIZE - (size - off));
			vm_page_valid(m);
			vm_page_readahead_finish(m);
		}
		VM_OBJECT_RUNLOCK(obj);
	}
	vm_object_pip_wakeupn(obj, pr->pr_n);
	free(pr, M_F2FS);
	mtx_lock(&fm->fm_cmtx);
	if (--fm->fm_dio == 0)
		wakeup(&fm->fm_cwrites);
	mtx_unlock(&fm->fm_cmtx);
}

static void
page_task(void *arg, int pending __unused)
{
	struct f2fs_pr *pr = arg;
	uint8_t iv[AES_XTS_IV_LEN];
	struct sf_buf *sf;
	int i;

	for (i = 0; pr->pr_error == 0 && pr->pr_fn->fn_enc && i < pr->pr_n;
	    i++) {
		sf = sf_buf_alloc(pr->pr_ma[i], 0);
		le64enc(iv, pr->pr_lbn + i);
		pr->pr_error = crypt_run(pr->pr_fn->fn_sid, iv, sizeof(iv),
		    (void *)sf_buf_kva(sf), (void *)sf_buf_kva(sf),
		    F2FS_BLKSIZE, 0);
		sf_buf_free(sf);
	}
	page_finish(pr);
}

static void
page_done(struct bio *bio)
{
	struct f2fs_pr *pr = bio->bio_caller2;

	pr->pr_error = bio->bio_error;
	g_destroy_bio(bio);
	if (pr->pr_error == 0 && !pr->pr_fn->fn_enc) {
		page_finish(pr);
		return;
	}
	TASK_INIT(&pr->pr_task, 0, page_task, pr);
	taskqueue_enqueue(pr->pr_fm->fm_tq, &pr->pr_task);
}

/*
 * Reads the absent pages at the start of a contiguous run with one unmapped
 * device request.  A page that is already valid or busy ends the run, so the
 * buffer cache and pages being written keep their contents.  Returns how many
 * pages were queued, or -1 when no request could be allocated.
 */
static int
page_run(struct f2fs_mount *fm, struct f2fs_node *fn, struct vnode *vp,
    daddr_t lbn, uint32_t addr, uint32_t n)
{
	vm_object_t obj = vp->v_object;
	struct f2fs_pr *pr;
	struct bio *bio;
	vm_page_t m;
	uint32_t k;

	if (obj == NULL)
		return (0);
	pr = malloc(sizeof(*pr), M_F2FS, M_NOWAIT);
	if (pr == NULL)
		return (-1);
	mtx_lock(&fm->fm_cmtx);
	n = f2fs_cache_clear_run(fm, (uint64_t)addr << F2FS_BLKBITS, n);
	if (n != 0)
		fm->fm_dio++;
	mtx_unlock(&fm->fm_cmtx);
	for (k = 0; k < n; k++) {
		m = vm_page_grab_unlocked(obj, lbn + k, VM_ALLOC_NORMAL |
		    VM_ALLOC_NOWAIT);
		if (m == NULL)
			break;
		if (!vm_page_none_valid(m)) {
			vm_page_xunbusy(m);
			break;
		}
		pr->pr_ma[k] = m;
	}
	if (k == 0) {
		free(pr, M_F2FS);
		if (n != 0) {
			mtx_lock(&fm->fm_cmtx);
			if (--fm->fm_dio == 0)
				wakeup(&fm->fm_cwrites);
			mtx_unlock(&fm->fm_cmtx);
		}
		return (0);
	}
	vm_object_pip_add(obj, k);
	pr->pr_fm = fm;
	pr->pr_fn = fn;
	pr->pr_obj = obj;
	pr->pr_lbn = lbn;
	pr->pr_n = k;
	pr->pr_error = 0;
	bio = f2fs_bio_get(fm);
	bio->bio_cmd = BIO_READ;
	bio->bio_offset = (uint64_t)addr << F2FS_BLKBITS;
	bio->bio_length = (off_t)k * F2FS_BLKSIZE;
	bio->bio_ma = pr->pr_ma;
	bio->bio_ma_n = k;
	bio->bio_ma_offset = 0;
	bio->bio_data = unmapped_buf;
	bio->bio_flags |= BIO_UNMAPPED;
	bio->bio_done = page_done;
	bio->bio_caller2 = pr;
	g_io_request(bio, fm->fm_cp);
	return (k);
}

/*
 * A block is in memory when its buffer or its whole page is.  Both lookups are
 * lockless: the answer only steers read-ahead, which rechecks what it takes.
 */
static bool
blk_resident(struct bufobj *bo, vm_object_t obj, daddr_t lbn)
{
	vm_page_t m;

	if (gbincore_unlocked(bo, lbn) != NULL)
		return (true);
	if (obj == NULL)
		return (false);
	m = vm_page_lookup_unlocked(obj, lbn);
	return (m != NULL && vm_page_all_valid(m));
}

/*
 * Starts reading [lbn, end) in the background, skipping what is in memory.
 * Returns where it stopped: end, or the first block it had no request slot for.
 */
static daddr_t
batch_read(struct f2fs_mount *fm, struct f2fs_node *fn, struct vnode *vp,
    daddr_t lbn, daddr_t end)
{
	struct f2fs_inode *ip = &fn->fn_ip;
	struct bufobj *bo = &vp->v_bufobj;
	uint32_t addr, run, n;
	int error, got, have;

	if (!fn->fn_ctx_loaded || (fn->fn_enc && !fn->fn_ckey) ||
	    (ip->inl & F2FS_INL_DATA))
		return (end);
	while (lbn < end) {
		if (blk_resident(bo, vp->v_object, lbn)) {
			lbn++;
			continue;
		}
		sx_slock(&fm->fm_lock);
		error = f2fs_bmap_run(&fm->fm_sb, ip, lbn, &addr, &run);
		sx_sunlock(&fm->fm_lock);
		if (error != 0)
			return (end);
		if (addr == F2FS_NULL_ADDR || addr == F2FS_NEW_ADDR) {
			lbn += run;
			continue;
		}
		n = MIN(run, MIN(end - lbn, F2FS_RA_MAX));
		for (have = 0; have < (int)n; have++) {
			if (blk_resident(bo, vp->v_object, lbn + have))
				break;
		}
		if (have > 0 && fm->fm_unmapped) {
			got = page_run(fm, fn, vp, lbn, addr, have);
			if (got < 0)
				return (lbn);
			lbn += MAX(got, 1);
			continue;
		}
		if (have > 0 && batch_run(fm, fn, vp, lbn, addr, have) < 0)
			return (lbn);
		lbn += MAX(have, 1);
	}
	return (end);
}

static void
read_done(struct bio *bio)
{
	struct f2fs_mount *fm = bio->bio_caller1;
	struct buf *bp = bio->bio_caller2;
	int error = bio->bio_error;

	g_destroy_bio(bio);
	io_finish(fm, bp, error, 1);
}

static void
read_done_enc(struct bio *bio)
{
	struct f2fs_dio *di = bio->bio_caller2;
	struct f2fs_mount *fm = bio->bio_caller1;
	int error = bio->bio_error;

	g_destroy_bio(bio);
	if (error != 0) {
		struct buf *bp = di->di_bp;

		dio_put(di);
		io_finish(fm, bp, error, 1);
		return;
	}
	TASK_INIT(&di->di_task, 0, read_decrypt, di);
	taskqueue_enqueue(fm->fm_tq, &di->di_task);
}

/* Takes fm_cmtx; on a hit the block is counted as in flight. */
static int
ext_hit(struct f2fs_mount *fm, struct f2fs_inode *ip, uint64_t lbn,
    uint32_t *addr)
{
	struct f2fs_ext *e;
	int i;

	mtx_lock(&fm->fm_cmtx);
	for (i = 0; i < F2FS_NEXT; i++) {
		e = &ip->ext[i];
		if (e->len != 0 && lbn >= e->lbn && lbn - e->lbn < e->len) {
			*addr = e->addr + (uint32_t)(lbn - e->lbn);
			fm->fm_dio++;
			mtx_unlock(&fm->fm_cmtx);
			return (1);
		}
	}
	mtx_unlock(&fm->fm_cmtx);
	return (0);
}

/* The caller holds fm_lock, so the mapping cannot change under the insert. */
static void
ext_add(struct f2fs_mount *fm, struct f2fs_inode *ip, uint64_t lbn,
    uint32_t addr, uint32_t run)
{
	struct f2fs_ext *e;

	mtx_lock(&fm->fm_cmtx);
	e = &ip->ext[ip->ext_next++ % F2FS_NEXT];
	e->lbn = lbn;
	e->addr = addr;
	e->len = run;
	fm->fm_dio++;
	mtx_unlock(&fm->fm_cmtx);
}

static void
size_commit(struct vnode *vp, struct f2fs_inode *ip, uint64_t lbn)
{
	uint64_t end = (lbn + 1) << F2FS_BLKBITS;

	if (!ip->ordered)
		return;
	if ((lbn << F2FS_BLKBITS) <= ip->dsize && end > ip->dsize)
		ip->dsize = MIN(end, ip->size);
	if (ip->dsize >= ip->size || vp->v_bufobj.bo_dirty.bv_cnt == 0)
		ip->ordered = 0;
}

static void
strategy_read(struct f2fs_mount *fm, struct f2fs_node *fn, struct buf *bp)
{
	struct f2fs_inode *ip = &fn->fn_ip;
	struct f2fs_dio *di = NULL;
	struct bio *bio;
	uint64_t lbn = bp->b_lblkno;
	uint32_t addr, max, run;
	int error = 0, excl, hit;

	bio = f2fs_bio_get(fm);
	hit = ext_hit(fm, ip, lbn, &addr);
	if (!hit) {
		excl = !fn->fn_ctx_loaded || (fn->fn_enc && !fn->fn_ckey);
		if (excl) {
			sx_xlock(&fm->fm_lock);
			f2fs_ctx_load(fm, fn);
		} else {
			sx_slock(&fm->fm_lock);
		}
		if (ip->inl & F2FS_INL_DATA) {
			memset(bp->b_data, 0, F2FS_BLKSIZE);
			max = (ip->addrs - 1) * 4;
			if (lbn == 0)
				error = f2fs_file_read(&fm->fm_sb, ip, 0,
				    MIN(max, (uint32_t)ip->size), bp->b_data);
		} else {
			error = f2fs_bmap_run(&fm->fm_sb, ip, lbn, &addr, &run);
			if (error == 0 && (addr == F2FS_NULL_ADDR ||
			    addr == F2FS_NEW_ADDR)) {
				memset(bp->b_data, 0, F2FS_BLKSIZE);
			} else if (error == 0 && fn->fn_enc &&
			    (error = content_key(fm, fn)) == 0) {
				hit = 1;
			} else if (error == 0) {
				hit = 1;
			}
			if (hit)
				ext_add(fm, ip, lbn, addr, run);
		}
		if (excl)
			sx_xunlock(&fm->fm_lock);
		else
			sx_sunlock(&fm->fm_lock);
		if (!hit) {
			g_destroy_bio(bio);
			io_finish(fm, bp, error, 0);
			return;
		}
	}
	if (fn->fn_enc)
		di = dio_get(fm, fn, bp);
	if (f2fs_cache_copy(fm, (uint64_t)addr << F2FS_BLKBITS, bp->b_data)) {
		g_destroy_bio(bio);
		if (di != NULL) {
			read_decrypt(di, 0);
			return;
		}
		io_finish(fm, bp, 0, 1);
		return;
	}
	bio->bio_cmd = BIO_READ;
	bio->bio_offset = (uint64_t)addr << F2FS_BLKBITS;
	bio->bio_length = F2FS_BLKSIZE;
	bio->bio_data = bp->b_data;
	bio->bio_done = di != NULL ? read_done_enc : read_done;
	bio->bio_caller2 = di != NULL ? (void *)di : (void *)bp;
	g_io_request(bio, fm->fm_cp);
}

static void
strategy_write(struct f2fs_mount *fm, struct f2fs_node *fn, struct vnode *vp,
    struct buf *bp)
{
	struct f2fs_inode *ip = &fn->fn_ip;
	struct f2fs_dio *di = NULL;
	const void *src = buf_mapped(bp) ? bp->b_data :
	    (void *)PHYS_TO_DMAP(VM_PAGE_TO_PHYS(bp->b_pages[0]));
	uint64_t lbn = bp->b_lblkno;
	uint8_t iv[AES_XTS_IV_LEN];
	struct g_io_tag tag;
	uintptr_t attribution;
	uint32_t blk, max;
	int error = 0;

	if (bp->b_fsprivate1 != NULL) {
		bp->b_fsprivate1 = NULL;
		atomic_subtract_int(&fm->fm_delwri, 1);
	}
	if (!fn->fn_ctx_loaded || (fn->fn_enc && !fn->fn_ckey)) {
		sx_xlock(&fm->fm_lock);
		f2fs_ctx_load(fm, fn);
		if (fn->fn_enc)
			error = content_key(fm, fn);
		sx_xunlock(&fm->fm_lock);
	}
	if (error == 0 && fn->fn_enc) {
		di = dio_get(fm, fn, bp);
		le64enc(iv, lbn);
		error = crypt_run(fn->fn_sid, iv, sizeof(iv), src, di->di_tmp,
		    F2FS_BLKSIZE, 1);
		src = di->di_tmp;
	}
	if (error != 0)
		goto fail;
	sx_xlock(&fm->fm_lock);
	error = f2fs_reserve(&fm->fm_sb);
	if (error == 0 && (ip->inl & F2FS_INL_DATA)) {
		max = (ip->addrs - 1) * 4;
		if (lbn == 0 && ip->size <= max) {
			error = f2fs_file_write(&fm->fm_sb, ip, 0,
			    (uint32_t)ip->size, src);
			size_commit(vp, ip, lbn);
			if (error == 0)
				error = f2fs_inode_flush(&fm->fm_sb, ip);
			sx_xunlock(&fm->fm_lock);
			goto fail;
		} else {
			uint64_t keep = ip->size;

			ip->size = MIN(keep, max);
			error = f2fs_inline_convert(&fm->fm_sb, ip);
			ip->size = keep;
		}
	}
	if (error == 0)
		error = f2fs_data_alloc(&fm->fm_sb, ip, lbn, &blk);
	if (error == 0) {
		attribution = (uintptr_t)bp->b_fsprivate3;
		tag.group = bp->b_fsprivate2;
		tag.weight = (uint16_t)attribution;
		tag.ioclass = (uint8_t)(attribution >> 16);
		tag.priority = (uint8_t)(attribution >> 24);
		f2fs_plug_add(fm, blk, src, &tag);
		size_commit(vp, ip, lbn);
		error = f2fs_inode_flush(&fm->fm_sb, ip);
	}
	sx_xunlock(&fm->fm_lock);
fail:
	if (error == 0)
		g_io_buf_untag(bp);
	if (di != NULL)
		dio_put(di);
	io_finish(fm, bp, error, 0);
}

static int
f2fs_strategy(struct vop_strategy_args *ap)
{
	struct buf *bp = ap->a_bp;
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);

	if (bp->b_bcount != F2FS_BLKSIZE) {
		bp->b_error = EIO;
		bp->b_ioflags |= BIO_ERROR;
		bufdone(bp);
		return (0);
	}
	if (bp->b_iocmd == BIO_READ)
		strategy_read(fm, fn, bp);
	else
		strategy_write(fm, fn, vp, bp);
	return (0);
}

static daddr_t
gp_blkno(struct vnode *vp, vm_ooffset_t off)
{
	return (off >> F2FS_BLKBITS);
}

static int
gp_blksz(struct vnode *vp, daddr_t lbn, long *sz)
{
	*sz = F2FS_BLKSIZE;
	return (0);
}

static int
f2fs_getpages(struct vop_getpages_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_node *fn = VTOFN(vp);
	struct f2fs_inode *ip = &fn->fn_ip;
	daddr_t after, last;
	int rv;

	rv = vfs_bio_getpages(vp, ap->a_m, ap->a_count, ap->a_rbehind,
	    ap->a_rahead, gp_blkno, gp_blksz);
	if (rv == VM_PAGER_OK && ap->a_rahead != NULL && *ap->a_rahead > 0 &&
	    ip->size > 0) {
		after = ap->a_m[ap->a_count - 1]->pindex + *ap->a_rahead + 1;
		last = (daddr_t)((ip->size - 1) >> F2FS_BLKBITS) + 1;
		if (after < last)
			batch_read(FM_OF(vp), fn, vp, after,
			    MIN(after + F2FS_RA_STEP, last));
	}
	return (rv);
}

/*
 * There is no block map to give out.  The run lengths are cleared anyway: the
 * VM reads them after a failed bmap to size its read-ahead.
 */
static int
f2fs_vbmap(struct vop_bmap_args *ap)
{
	if (ap->a_runp != NULL)
		*ap->a_runp = 0;
	if (ap->a_runb != NULL)
		*ap->a_runb = 0;
	return (EOPNOTSUPP);
}

static int
f2fs_fsync(struct vop_fsync_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_inode *ip = &VTOFN(vp)->fn_ip;
	int error;

	vop_stdfsync(ap);
	if (!fm->fm_rw)
		return (0);
	sx_xlock(&fm->fm_lock);
	error = 0;
	if (ip->ordered && vp->v_bufobj.bo_dirty.bv_cnt == 0) {
		ip->ordered = 0;
		error = f2fs_inode_flush(&fm->fm_sb, ip);
	}
	/*
	 * A checkpoint newer than the last change already holds this file, so
	 * callers queued behind one share it.
	 */
	if (error == 0 && ap->a_waitfor == MNT_WAIT &&
	    (vp->v_type != VREG || ip->mod_ver >= fm->fm_sb.cp_ver)) {
		error = EAGAIN;
		if (vp->v_type == VREG && !ip->ordered)
			error = f2fs_fsync_nodes(&fm->fm_sb, ip);
		if (error == EAGAIN)
			error = f2fs_checkpoint(&fm->fm_sb);
	}
	sx_xunlock(&fm->fm_lock);
	return (error);
}

/* Reads a symlink into a buffer of two blocks, in the clear. */
static int
f2fs_link_read(struct f2fs_mount *fm, struct f2fs_node *fn, uint8_t *buf,
    uint32_t *len)
{
	struct f2fs_inode *ip = &fn->fn_ip;
	uint32_t l, ol;
	int error;

	f2fs_ctx_load(fm, fn);
	error = f2fs_file_read(&fm->fm_sb, ip, 0, (uint32_t)ip->size, buf);
	ol = (uint32_t)ip->size;
	if (error == 0 && fn->fn_enc) {
		l = buf[0] | (uint32_t)buf[1] << 8;
		if (l + 2 > ip->size || l > FSCRYPT_NAME_MAX)
			error = EIO;
		if (error == 0)
			error = name_key(fm, fn);
		if (error == 0)
			error = fscrypt_name_dec(fn->fn_namekey, buf + 2, l,
			    buf + F2FS_BLKSIZE, &ol);
		if (error == 0)
			memmove(buf, buf + F2FS_BLKSIZE, ol);
	}
	if (error == 0)
		*len = ol;
	return (error);
}

static int
f2fs_readlink(struct vop_readlink_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);
	uint8_t *buf;
	uint32_t ol;
	int error;

	if (fn->fn_ip.size > F2FS_BLKSIZE)
		return (EIO);
	buf = malloc(F2FS_BLKSIZE * 2, M_F2FS, M_WAITOK | M_ZERO);
	sx_xlock(&fm->fm_lock);
	error = f2fs_link_read(fm, fn, buf, &ol);
	sx_xunlock(&fm->fm_lock);
	if (error == 0)
		error = uiomove(buf, ol, ap->a_uio);
	free(buf, M_F2FS);
	return (error);
}

/*
 * An encrypted symlink stores more bytes than its target has, and stat has to
 * answer with the target.  Without the key only the stored size is known.
 */
static uint64_t
f2fs_link_size(struct vnode *vp)
{
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);
	uint8_t *buf;
	uint32_t ol;

	if (fn->fn_linklen != 0)
		return (fn->fn_linklen);
	if (fn->fn_ip.size > F2FS_BLKSIZE)
		return (fn->fn_ip.size);
	buf = malloc(F2FS_BLKSIZE * 2, M_F2FS, M_WAITOK | M_ZERO);
	sx_xlock(&fm->fm_lock);
	if (f2fs_link_read(fm, fn, buf, &ol) == 0)
		fn->fn_linklen = ol;
	sx_xunlock(&fm->fm_lock);
	free(buf, M_F2FS);
	return (fn->fn_linklen != 0 ? fn->fn_linklen : fn->fn_ip.size);
}

static uint8_t
dt_of(uint8_t t)
{
	static const uint8_t m[8] = { DT_UNKNOWN, DT_REG, DT_DIR, DT_CHR, DT_BLK,
	    DT_FIFO, DT_SOCK, DT_LNK };

	return (t < 8 ? m[t] : DT_UNKNOWN);
}

static int
f2fs_readdir(struct vop_readdir_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct uio *uio = ap->a_uio;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);
	struct f2fs_dirent *de;
	struct dirent *d;
	uint64_t pos, next;
	uint32_t nl;
	int error = 0, enc, plain;

	if (vp->v_type != VDIR)
		return (ENOTDIR);
	if (uio->uio_offset < 0)
		return (EINVAL);
	if (ap->a_ncookies != NULL) {
		*ap->a_ncookies = 0;
		*ap->a_cookies = NULL;
	}
	de = malloc(sizeof(*de), M_F2FS, M_WAITOK);
	d = malloc(sizeof(*d), M_F2FS, M_WAITOK);
	pos = uio->uio_offset;
	for (;;) {
		next = pos;
		sx_xlock(&fm->fm_lock);
		f2fs_ctx_load(fm, fn);
		enc = fn->fn_enc == 1 && name_key(fm, fn) == 0;
		error = f2fs_dir_next(&fm->fm_sb, &fn->fn_ip, &next, de);
		plain = de->namelen <= 2 && de->name[0] == '.' &&
		    (de->namelen == 1 || de->name[1] == '.');
		memset(d, 0, sizeof(*d));
		nl = de->namelen;
		if (error == 0 && !plain) {
			if (enc) {
				if (fscrypt_name_dec(fn->fn_namekey, de->name,
				    de->namelen, (uint8_t *)d->d_name, &nl) != 0)
					error = EIO;
			} else if (fn->fn_enc) {
				nl = 0;
			}
		}
		if (error == 0 && (plain || (!enc && !fn->fn_enc)))
			memcpy(d->d_name, de->name, de->namelen);
		sx_xunlock(&fm->fm_lock);
		if (error == ENOENT) {
			error = 0;
			if (ap->a_eofflag != NULL)
				*ap->a_eofflag = 1;
			break;
		}
		if (error != 0)
			break;
		if (nl == 0) {
			pos = next;
			continue;
		}
		d->d_fileno = de->ino;
		d->d_off = next;
		d->d_namlen = nl;
		d->d_type = dt_of(de->type);
		if (de->type == F2FS_FT_CHRDEV) {
			struct f2fs_inode *wip;

			wip = malloc(sizeof(*wip), M_F2FS, M_WAITOK);
			sx_xlock(&fm->fm_lock);
			if (wh_check(&fm->fm_sb, de, wip))
				d->d_type = DT_WHT;
			sx_xunlock(&fm->fm_lock);
			free(wip, M_F2FS);
		}
		d->d_reclen = GENERIC_DIRSIZ(d);
		dirent_terminate(d);
		if (d->d_reclen > uio->uio_resid)
			break;
		if ((error = uiomove(d, d->d_reclen, uio)) != 0)
			break;
		pos = next;
	}
	free(de, M_F2FS);
	free(d, M_F2FS);
	uio->uio_offset = pos;
	return (error);
}

static int
f2fs_whiteout(struct vop_whiteout_args *ap)
{
	struct f2fs_mount *fm = FM_OF(ap->a_dvp);
	struct f2fs_node *dn = VTOFN(ap->a_dvp);
	struct componentname *cnp = ap->a_cnp;
	uint8_t *dname;
	uint32_t dlen;
	int error;

	if (ap->a_flags == LOOKUP)
		return (0);
	if (ap->a_flags != CREATE && ap->a_flags != DELETE)
		return (EINVAL);
	sx_xlock(&fm->fm_lock);
	error = f2fs_reserve(&fm->fm_sb);
	if (error == 0 && ap->a_flags == CREATE) {
		error = wh_make(fm, dn, cnp);
	} else if (error == 0) {
		dname = malloc(256, M_F2FS, M_WAITOK);
		error = disk_name(fm, dn, cnp->cn_nameptr, cnp->cn_namelen,
		    dname, &dlen);
		if (error == 0)
			error = wh_drop(fm, &dn->fn_ip, dname, dlen);
		free(dname, M_F2FS);
	}
	sx_xunlock(&fm->fm_lock);
	cache_purge_negative(ap->a_dvp);
	return (error);
}

static int
f2fs_pathconf(struct vop_pathconf_args *ap)
{
	switch (ap->a_name) {
	case _PC_LINK_MAX:
		*ap->a_retval = 65000;
		return (0);
	case _PC_NAME_MAX:
		*ap->a_retval = NAME_MAX;
		return (0);
	case _PC_NO_TRUNC:
		*ap->a_retval = 1;
		return (0);
	case _PC_PIPE_BUF:
		if (ap->a_vp->v_type == VDIR || ap->a_vp->v_type == VFIFO) {
			*ap->a_retval = PIPE_BUF;
			return (0);
		}
		return (EINVAL);
	default:
		return (vop_stdpathconf(ap));
	}
}

static int
xattr_index(int ns)
{
	return (ns == EXTATTR_NAMESPACE_USER ? F2FS_XATTR_USER : F2FS_XATTR_TRUST);
}

static int
f2fs_getextattr(struct vop_getextattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	uint8_t *buf;
	uint32_t len = 0;
	int error;

	buf = malloc(F2FS_BLKSIZE, M_F2FS, M_WAITOK);
	sx_xlock(&fm->fm_lock);
	error = f2fs_xattr_get(&fm->fm_sb, &VTOFN(vp)->fn_ip,
	    xattr_index(ap->a_attrnamespace), ap->a_name, buf, F2FS_BLKSIZE, &len);
	sx_xunlock(&fm->fm_lock);
	if (error == ENOENT)
		error = ENOATTR;
	if (error == 0) {
		if (ap->a_size != NULL)
			*ap->a_size = len;
		if (ap->a_uio != NULL)
			error = uiomove(buf, MIN(len, ap->a_uio->uio_resid),
			    ap->a_uio);
	}
	free(buf, M_F2FS);
	return (error);
}

static int
f2fs_setextattr(struct vop_setextattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_inode *ip = &VTOFN(vp)->fn_ip;
	struct uio *uio = ap->a_uio;
	uint8_t *buf;
	size_t l;
	int error;

	if (vp->v_mount->mnt_flag & MNT_RDONLY)
		return (EROFS);
	if ((error = VOP_ACCESS(vp, VWRITE, ap->a_cred, ap->a_td)) != 0)
		return (error);
	l = uio->uio_resid;
	if (l > 3000 || strlen(ap->a_name) > 255)
		return (ENOSPC);
	buf = malloc(F2FS_BLKSIZE, M_F2FS, M_WAITOK);
	if ((error = uiomove(buf, l, uio)) == 0) {
		sx_xlock(&fm->fm_lock);
		if ((error = f2fs_reserve(&fm->fm_sb)) == 0)
			error = f2fs_xattr_set(&fm->fm_sb, ip,
			    xattr_index(ap->a_attrnamespace), ap->a_name, buf, l);
		sx_xunlock(&fm->fm_lock);
	}
	free(buf, M_F2FS);
	return (error);
}

static int
f2fs_deleteextattr(struct vop_deleteextattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	int error;

	if (vp->v_mount->mnt_flag & MNT_RDONLY)
		return (EROFS);
	if ((error = VOP_ACCESS(vp, VWRITE, ap->a_cred, ap->a_td)) != 0)
		return (error);
	sx_xlock(&fm->fm_lock);
	if ((error = f2fs_reserve(&fm->fm_sb)) == 0)
		error = f2fs_xattr_set(&fm->fm_sb, &VTOFN(vp)->fn_ip,
		    xattr_index(ap->a_attrnamespace), ap->a_name, NULL, 0);
	sx_xunlock(&fm->fm_lock);
	return (error);
}

static int
f2fs_ioctl(struct vop_ioctl_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn;
	struct f2fs_mkey *k;
	int error = 0;

	if (vn_lock(vp, LK_SHARED) != 0)
		return (EBADF);
	fn = VTOFN(vp);
	sx_xlock(&fm->fm_lock);
	switch (ap->a_command) {
	case F2FSIO_ADD_KEY: {
		struct f2fs_add_key *a = ap->a_data;

		if (a->len == 0 || a->len > FSCRYPT_MASTER_MAX) {
			error = EINVAL;
			break;
		}
		fscrypt_key_id(a->raw, a->len, a->id);
		if (f2fs_key_find(fm, a->id) == NULL) {
			k = malloc(sizeof(*k), M_F2FS, M_WAITOK | M_ZERO);
			memcpy(k->mk_id, a->id, FSCRYPT_KEY_ID);
			memcpy(k->mk_raw, a->raw, a->len);
			k->mk_len = a->len;
			LIST_INSERT_HEAD(&fm->fm_keys, k, mk_link);
		}
		explicit_bzero(a->raw, sizeof(a->raw));
		break;
	}
	case F2FSIO_REMOVE_KEY: {
		struct f2fs_key_id *a = ap->a_data;

		if ((k = f2fs_key_find(fm, a->id)) == NULL) {
			error = ENOENT;
			break;
		}
		LIST_REMOVE(k, mk_link);
		zfree(k, M_F2FS);
		break;
	}
	case F2FSIO_KEY_STATUS: {
		struct f2fs_key_id *a = ap->a_data;

		a->status = f2fs_key_find(fm, a->id) != NULL;
		break;
	}
	case F2FSIO_SET_POLICY: {
		struct f2fs_policy *a = ap->a_data;
		struct fscrypt_ctx c;
		uint8_t raw[FSCRYPT_CTX_SIZE];

		f2fs_ctx_load(fm, fn);
		if (fn->fn_enc) {
			if (memcmp(fn->fn_ctx.key_id, a->id, FSCRYPT_KEY_ID) != 0 ||
			    fn->fn_ctx.contents != a->contents ||
			    fn->fn_ctx.filenames != a->filenames ||
			    fn->fn_ctx.flags != a->flags)
				error = EEXIST;
			break;
		}
		if (vp->v_type != VDIR) {
			error = ENOTDIR;
			break;
		}
		if (!f2fs_dir_empty(&fm->fm_sb, &fn->fn_ip)) {
			error = ENOTEMPTY;
			break;
		}
		if (a->contents != FSCRYPT_MODE_XTS ||
		    a->filenames != FSCRYPT_MODE_CTS || (a->flags & ~3u) != 0) {
			error = EINVAL;
			break;
		}
		if (f2fs_key_find(fm, a->id) == NULL) {
			error = ENOATTR;
			break;
		}
		memset(&c, 0, sizeof(c));
		c.contents = a->contents;
		c.filenames = a->filenames;
		c.flags = a->flags;
		memcpy(c.key_id, a->id, FSCRYPT_KEY_ID);
		arc4rand(c.nonce, FSCRYPT_NONCE, 0);
		fscrypt_ctx_pack(&c, raw);
		fn->fn_ip.advise |= F2FS_ADV_ENCRYPT;
		error = f2fs_xattr_set(&fm->fm_sb, &fn->fn_ip,
		    F2FS_XATTR_ENCRYPTION, "c", raw, sizeof(raw));
		fn->fn_ctx = c;
		fn->fn_enc = 1;
		fn->fn_ctx_loaded = 1;
		break;
	}
	case F2FSIO_GET_POLICY: {
		struct f2fs_policy *a = ap->a_data;

		f2fs_ctx_load(fm, fn);
		if (!fn->fn_enc) {
			error = ENOATTR;
			break;
		}
		a->contents = fn->fn_ctx.contents;
		a->filenames = fn->fn_ctx.filenames;
		a->flags = fn->fn_ctx.flags;
		memcpy(a->id, fn->fn_ctx.key_id, FSCRYPT_KEY_ID);
		break;
	}
	case F2FSIO_TIER_MAP: {
		struct f2fs_tier_map *m = ap->a_data;
		uint64_t i;
		uint32_t addr;

		if (ap->a_fflag != 0) {
			error = EPERM;
			break;
		}
		f2fs_ctx_load(fm, fn);
		if (fn->fn_enc || !fm->fm_rw ||
		    m->nblocks > (fn->fn_ip.size >> F2FS_BLKBITS)) {
			error = EOPNOTSUPP;
			break;
		}
		for (i = 0; i < m->nblocks; i++) {
			error = f2fs_bmap(&fm->fm_sb, &fn->fn_ip, i, &addr);
			if (error != 0)
				break;
			if (addr == F2FS_NULL_ADDR || addr == F2FS_NEW_ADDR) {
				error = EIO;
				break;
			}
			m->blocks[i] = addr;
		}
		if (error != 0)
			break;
		for (i = 0; i < m->nblocks; i++)
			f2fs_seg_pin(&fm->fm_sb, m->blocks[i], 1);
		fn->fn_pinned = 1;
		m->consumer = fm->fm_cp;
		break;
	}
	case F2FSIO_TIER_UNMAP: {
		struct f2fs_tier_map *m = ap->a_data;
		uint64_t i;

		if (ap->a_fflag != 0) {
			error = EPERM;
			break;
		}
		for (i = 0; i < m->nblocks; i++)
			f2fs_seg_pin(&fm->fm_sb, m->blocks[i], 0);
		fn->fn_pinned = 0;
		break;
	}
	default:
		error = ENOTTY;
		break;
	}
	sx_xunlock(&fm->fm_lock);
	VOP_UNLOCK(vp);
	return (error);
}

static int
f2fs_inactive(struct vop_inactive_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);

	if (fn->fn_ip.nlink != 0 || !fm->fm_rw)
		return (0);
	vinvalbuf(vp, 0, 0, 0);
	vnode_pager_setsize(vp, 0);
	sx_xlock(&fm->fm_lock);
	if (fn->fn_listed) {
		LIST_REMOVE(fn, fn_link);
		fn->fn_listed = 0;
	}
	(void)f2fs_inode_free(&fm->fm_sb, &fn->fn_ip);
	fn->fn_ip.mode = 0;
	sx_xunlock(&fm->fm_lock);
	vrecycle(vp);
	return (0);
}

static int
f2fs_reclaim(struct vop_reclaim_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct f2fs_mount *fm = FM_OF(vp);
	struct f2fs_node *fn = VTOFN(vp);

	vfs_hash_remove(vp);
	sx_xlock(&fm->fm_lock);
	if (fn->fn_listed) {
		if (fm->fm_rw && vp->v_type == VDIR)
			(void)f2fs_dir_flush(&fm->fm_sb, fn->fn_ip.ino);
		fn->fn_ip.ordered = 0;
		if (fn->fn_ip.mode != 0 && fm->fm_rw)
			(void)f2fs_inode_flush(&fm->fm_sb, &fn->fn_ip);
		LIST_REMOVE(fn, fn_link);
		fn->fn_listed = 0;
	}
	sx_xunlock(&fm->fm_lock);
	if (fn->fn_ckey)
		crypto_freesession(fn->fn_sid);
	explicit_bzero(fn->fn_namekey, sizeof(fn->fn_namekey));
	atomic_store_ptr(&vp->v_data, NULL);
	f2fs_node_free(fn);
	return (0);
}

struct vop_vector f2fs_vnodeops = {
	.vop_default =		&default_vnodeops,
	.vop_access =		f2fs_access,
	.vop_advlock =		vop_stdadvlock,
	.vop_advlockasync =	vop_stdadvlockasync,
	.vop_advlockpurge =	vop_stdadvlockpurge,
	.vop_bmap =		f2fs_vbmap,
	.vop_cachedlookup =	f2fs_lookup,
	.vop_fplookup_vexec =	f2fs_fplookup_vexec,
	.vop_fplookup_symlink =	VOP_EAGAIN,
	.vop_create =		f2fs_vcreate,
	.vop_deleteextattr =	f2fs_deleteextattr,
	.vop_fsync =		f2fs_fsync,
	.vop_getattr =		f2fs_getattr,
	.vop_getextattr =	f2fs_getextattr,
	.vop_getpages =		f2fs_getpages,
	.vop_inactive =		f2fs_inactive,
	.vop_ioctl =		f2fs_ioctl,
	.vop_link =		f2fs_link,
	.vop_lookup =		vfs_cache_lookup,
	.vop_mkdir =		f2fs_mkdir,
	.vop_mknod =		f2fs_mknod,
	.vop_open =		f2fs_open,
	.vop_pathconf =		f2fs_pathconf,
	.vop_read =		f2fs_read,
	.vop_readdir =		f2fs_readdir,
	.vop_readlink =		f2fs_readlink,
	.vop_reclaim =		f2fs_reclaim,
	.vop_remove =		f2fs_remove,
	.vop_rename =		f2fs_rename,
	.vop_rmdir =		f2fs_rmdir,
	.vop_setattr =		f2fs_setattr,
	.vop_setextattr =	f2fs_setextattr,
	.vop_strategy =		f2fs_strategy,
	.vop_symlink =		f2fs_symlink,
	.vop_whiteout =		f2fs_whiteout,
	.vop_write =		f2fs_write,
};
VFS_VOP_VECTOR_REGISTER(f2fs_vnodeops);

struct vop_vector f2fs_fifoops = {
	.vop_default =		&fifo_specops,
	.vop_access =		f2fs_access,
	.vop_fplookup_vexec =	VOP_EAGAIN,
	.vop_fplookup_symlink =	VOP_EAGAIN,
	.vop_getattr =		f2fs_getattr,
	.vop_inactive =		f2fs_inactive,
	.vop_pathconf =		f2fs_pathconf,
	.vop_read =		VOP_PANIC,
	.vop_reclaim =		f2fs_reclaim,
	.vop_setattr =		f2fs_setattr,
	.vop_write =		VOP_PANIC,
};
VFS_VOP_VECTOR_REGISTER(f2fs_fifoops);
