/* SPDX-License-Identifier: MPL-2.0 */

#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/soundcard.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char buf[19200];
	int fmt = AFMT_S16_LE, ch = 2, rate = 48000, frag = (8 << 16) | 12;
	int fd = open(argc > 1 ? argv[1] : "/dev/dsp", O_WRONLY);

	if (fd < 0) {
		perror("open dsp");
		return 1;
	}
	ioctl(fd, SNDCTL_DSP_SETFRAGMENT, &frag);
	if (ioctl(fd, SNDCTL_DSP_SETFMT, &fmt) < 0 ||
	    ioctl(fd, SNDCTL_DSP_CHANNELS, &ch) < 0 ||
	    ioctl(fd, SNDCTL_DSP_SPEED, &rate) < 0) {
		perror("configure dsp");
		return 1;
	}
	fprintf(stderr, "six-audio: fmt=%d ch=%d rate=%d\n", fmt, ch, rate);
	for (;;) {
		ssize_t n = read(0, buf, sizeof(buf)), off = 0;

		if (n <= 0)
			return 0;
		while (off < n) {
			ssize_t w = write(fd, buf + off, n - off);

			if (w <= 0) {
				perror("write dsp");
				return 1;
			}
			off += w;
		}
	}
}
