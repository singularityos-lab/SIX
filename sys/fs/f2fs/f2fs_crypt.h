/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * fscrypt v2, the policy Sinty sets: AES-256-XTS contents, AES-256-CTS names.
 */

#ifndef _FS_F2FS_CRYPT_H_
#define	_FS_F2FS_CRYPT_H_

#include <sys/types.h>

#define	FSCRYPT_CTX_SIZE	40
#define	FSCRYPT_KEY_ID		16
#define	FSCRYPT_NONCE		16
#define	FSCRYPT_MASTER_MAX	64
#define	FSCRYPT_XTS_KEY		64
#define	FSCRYPT_CTS_KEY		32
#define	FSCRYPT_MODE_XTS	1
#define	FSCRYPT_MODE_CTS	4
#define	FSCRYPT_NAME_MAX	255

struct fscrypt_ctx {
	uint8_t		contents;
	uint8_t		filenames;
	uint8_t		flags;
	uint8_t		key_id[FSCRYPT_KEY_ID];
	uint8_t		nonce[FSCRYPT_NONCE];
};

/* Primitives, implemented by the kernel glue and by the test tool. */
void	fscrypt_sha512(const void *a, size_t al, const void *b, size_t bl,
	    uint8_t out[64]);
int	fscrypt_xts(const uint8_t key[FSCRYPT_XTS_KEY], uint64_t lblk,
	    const void *in, void *out, int enc);
int	fscrypt_cbc(const uint8_t key[FSCRYPT_CTS_KEY], const uint8_t iv[16],
	    const void *in, void *out, size_t len, int enc);

int	fscrypt_ctx_parse(const void *raw, uint32_t len, struct fscrypt_ctx *c);
void	fscrypt_ctx_pack(const struct fscrypt_ctx *c, void *raw);
void	fscrypt_key_id(const uint8_t *master, uint32_t len,
	    uint8_t id[FSCRYPT_KEY_ID]);
void	fscrypt_derive(const uint8_t *master, uint32_t len,
	    const uint8_t nonce[FSCRYPT_NONCE], uint8_t *out, uint32_t outlen);
int	fscrypt_name_enc(const uint8_t key[FSCRYPT_CTS_KEY], uint8_t flags,
	    const uint8_t *name, uint32_t len, uint8_t *out, uint32_t *outlen);
int	fscrypt_name_dec(const uint8_t key[FSCRYPT_CTS_KEY], const uint8_t *in,
	    uint32_t len, uint8_t *out, uint32_t *outlen);

#endif
