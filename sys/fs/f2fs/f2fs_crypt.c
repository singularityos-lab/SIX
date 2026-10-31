/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * fscrypt v2 key derivation and filename encryption.
 */

#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#else
#include <errno.h>
#include <stdint.h>
#include <string.h>
#endif

#include "f2fs_crypt.h"

#define	HKDF_CTX_KEY_ID		1
#define	HKDF_CTX_PER_FILE	2
#define	SHA512_BLOCK		128
#define	SHA512_LEN		64

static void
hmac(const uint8_t *key, size_t kl, const uint8_t *a, size_t al,
    const uint8_t *b, size_t bl, uint8_t out[SHA512_LEN])
{
	uint8_t pad[SHA512_BLOCK + SHA512_LEN + SHA512_BLOCK];
	uint8_t inner[SHA512_LEN];
	uint8_t k[SHA512_BLOCK];
	size_t i;

	memset(k, 0, sizeof(k));
	memcpy(k, key, kl);
	for (i = 0; i < SHA512_BLOCK; i++)
		pad[i] = k[i] ^ 0x36;
	memcpy(pad + SHA512_BLOCK, a, al);
	fscrypt_sha512(pad, SHA512_BLOCK + al, b, bl, inner);
	for (i = 0; i < SHA512_BLOCK; i++)
		pad[i] = k[i] ^ 0x5c;
	memcpy(pad + SHA512_BLOCK, inner, SHA512_LEN);
	fscrypt_sha512(pad, SHA512_BLOCK + SHA512_LEN, NULL, 0, out);
}

static void
hkdf(const uint8_t *master, uint32_t len, uint8_t ctx,
    const uint8_t *extra, uint32_t el, uint8_t *out, uint32_t outlen)
{
	static const char label[8] = "fscrypt";
	uint8_t prk[SHA512_LEN], t[SHA512_LEN], m[SHA512_LEN + 8 + 1 + 16 + 1];
	uint8_t zero[SHA512_LEN];
	uint32_t got = 0, n, tl = 0;
	uint8_t i = 1;

	memset(zero, 0, sizeof(zero));
	hmac(zero, sizeof(zero), master, len, NULL, 0, prk);
	while (got < outlen) {
		n = tl;
		memcpy(m, t, tl);
		memcpy(m + n, label, 8);
		n += 8;
		m[n++] = ctx;
		if (el != 0)
			memcpy(m + n, extra, el);
		n += el;
		m[n++] = i++;
		hmac(prk, SHA512_LEN, m, n, NULL, 0, t);
		tl = SHA512_LEN;
		n = outlen - got < SHA512_LEN ? outlen - got : SHA512_LEN;
		memcpy(out + got, t, n);
		got += n;
	}
}

void
fscrypt_key_id(const uint8_t *master, uint32_t len, uint8_t id[FSCRYPT_KEY_ID])
{
	hkdf(master, len, HKDF_CTX_KEY_ID, NULL, 0, id, FSCRYPT_KEY_ID);
}

void
fscrypt_derive(const uint8_t *master, uint32_t len,
    const uint8_t nonce[FSCRYPT_NONCE], uint8_t *out, uint32_t outlen)
{
	hkdf(master, len, HKDF_CTX_PER_FILE, nonce, FSCRYPT_NONCE, out, outlen);
}

int
fscrypt_ctx_parse(const void *raw, uint32_t len, struct fscrypt_ctx *c)
{
	const uint8_t *r = raw;

	if (len != FSCRYPT_CTX_SIZE || r[0] != 2)
		return (EINVAL);
	c->contents = r[1];
	c->filenames = r[2];
	c->flags = r[3];
	if (c->contents != FSCRYPT_MODE_XTS || c->filenames != FSCRYPT_MODE_CTS ||
	    (c->flags & ~3u) != 0 || r[4] != 0)
		return (EOPNOTSUPP);
	memcpy(c->key_id, r + 8, FSCRYPT_KEY_ID);
	memcpy(c->nonce, r + 24, FSCRYPT_NONCE);
	return (0);
}

void
fscrypt_ctx_pack(const struct fscrypt_ctx *c, void *raw)
{
	uint8_t *r = raw;

	memset(r, 0, FSCRYPT_CTX_SIZE);
	r[0] = 2;
	r[1] = c->contents;
	r[2] = c->filenames;
	r[3] = c->flags;
	memcpy(r + 8, c->key_id, FSCRYPT_KEY_ID);
	memcpy(r + 24, c->nonce, FSCRYPT_NONCE);
}

int
fscrypt_name_enc(const uint8_t key[FSCRYPT_CTS_KEY], uint8_t flags,
    const uint8_t *name, uint32_t len, uint8_t *out, uint32_t *outlen)
{
	uint8_t buf[FSCRYPT_NAME_MAX + 16], iv[16], last[32];
	uint32_t pad = 4u << (flags & 3), n, tail;
	int error;

	if (len == 0 || len > FSCRYPT_NAME_MAX)
		return (ENAMETOOLONG);
	n = (len + pad - 1) & ~(pad - 1);
	if (n < 16)
		n = 16;
	if (n > FSCRYPT_NAME_MAX)
		n = FSCRYPT_NAME_MAX;
	memset(buf, 0, sizeof(buf));
	memcpy(buf, name, len);
	memset(iv, 0, sizeof(iv));
	*outlen = n;
	if (n == 16)
		return (fscrypt_cbc(key, iv, buf, out, 16, 1));
	tail = n % 16;
	if (tail == 0)
		tail = 16;
	if (n > 16 + tail) {
		error = fscrypt_cbc(key, iv, buf, out, n - 16 - tail, 1);
		if (error != 0)
			return (error);
		memcpy(iv, out + n - 16 - tail - 16, 16);
	}
	memset(last, 0, sizeof(last));
	memcpy(last, buf + n - 16 - tail, 16 + tail);
	if ((error = fscrypt_cbc(key, iv, last, last, 32, 1)) != 0)
		return (error);
	memcpy(out + n - 16 - tail, last + 16, 16);
	memcpy(out + n - tail, last, tail);
	return (0);
}

int
fscrypt_name_dec(const uint8_t key[FSCRYPT_CTS_KEY], const uint8_t *in,
    uint32_t len, uint8_t *out, uint32_t *outlen)
{
	uint8_t iv[16], c[32], d[16], x[16];
	uint32_t tail, i;
	int error;

	if (len < 16 || len > FSCRYPT_NAME_MAX)
		return (EINVAL);
	memset(iv, 0, sizeof(iv));
	if (len == 16) {
		if ((error = fscrypt_cbc(key, iv, in, out, 16, 0)) != 0)
			return (error);
	} else {
		tail = len % 16;
		if (tail == 0)
			tail = 16;
		if (len > 16 + tail) {
			error = fscrypt_cbc(key, iv, in, out, len - 16 - tail, 0);
			if (error != 0)
				return (error);
			memcpy(iv, in + len - 16 - tail - 16, 16);
		}
		memset(x, 0, sizeof(x));
		if ((error = fscrypt_cbc(key, x, in + len - 16 - tail, d, 16,
		    0)) != 0)
			return (error);
		memcpy(c, in + len - tail, tail);
		memcpy(c + tail, d + tail, 16 - tail);
		memcpy(c + 16, in + len - 16 - tail, 16);
		if ((error = fscrypt_cbc(key, iv, c, c, 16, 0)) != 0)
			return (error);
		memcpy(out + len - 16 - tail, c, 16);
		memcpy(x, in + len - tail, tail);
		memset(x + tail, 0, 16 - tail);
		for (i = 0; i < tail; i++)
			out[len - tail + i] = d[i] ^ x[i];
	}
	i = len;
	while (i > 0 && out[i - 1] == 0)
		i--;
	*outlen = i;
	return (0);
}
