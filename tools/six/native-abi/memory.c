/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <stddef.h>

void *memset(void *, int, size_t);

void *
memset(void *buffer, int value, size_t size)
{
	volatile unsigned char *p;

	p = buffer;
	while (size-- != 0)
		*p++ = (unsigned char)value;
	return (buffer);
}
