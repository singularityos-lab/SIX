/* SPDX-License-Identifier: MPL-2.0 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/soundcard.h>
#include <time.h>
#include <unistd.h>

static int
capture(const char *path, int rate, int channels)
{
	struct timespec start, now;
	struct pollfd pfd;
	uint8_t buf[4096];
	uint32_t sample = 0, count[4] = {0}, peak[4] = {0}, magnitude;
	unsigned int bytes = 0, shift = 0, channel = 0, i, target;
	int fd, fmt = AFMT_S32_LE, ch = channels, hz = rate;
	int trigger = PCM_ENABLE_INPUT, timeout, result = 1;
	ssize_t n;

	fd = open(path, O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		perror("open capture device");
		return (1);
	}
	if (ioctl(fd, SNDCTL_DSP_SETFMT, &fmt) < 0 ||
	    ioctl(fd, SNDCTL_DSP_CHANNELS, &ch) < 0 ||
	    ioctl(fd, SNDCTL_DSP_SPEED, &hz) < 0) {
		perror("configure capture device");
		goto out;
	}
	if (fmt != AFMT_S32_LE || ch != channels || hz != rate) {
		fprintf(stderr, "Unexpected capture format: fmt=%d ch=%d rate=%d\n",
		    fmt, ch, hz);
		goto out;
	}
	if (ioctl(fd, SNDCTL_DSP_SETTRIGGER, &trigger) < 0) {
		perror("start capture");
		goto out;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &start) < 0) {
		perror("capture clock");
		goto out;
	}
	target = (unsigned int)rate * channels * sizeof(sample);
	pfd = (struct pollfd){.fd = fd, .events = POLLIN};
	while (bytes < target) {
		if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
			perror("capture clock");
			goto out;
		}
		timeout = 5000 - (now.tv_sec - start.tv_sec) * 1000 -
		    (now.tv_nsec - start.tv_nsec) / 1000000;
		if (timeout <= 0 || (n = poll(&pfd, 1, timeout)) == 0) {
			fprintf(stderr, "%s: capture timed out after %u bytes\n",
			    path, bytes);
			goto out;
		}
		if (n < 0) {
			if (errno == EINTR)
				continue;
			perror("poll capture device");
			goto out;
		}
		if ((pfd.revents & POLLIN) == 0) {
			fprintf(stderr, "%s: capture device stopped (events %#x)\n",
			    path, (unsigned int)pfd.revents);
			goto out;
		}
		n = read(fd, buf, target - bytes < sizeof(buf) ?
		    target - bytes : sizeof(buf));
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			continue;
		if (n <= 0) {
			if (n == 0)
				fprintf(stderr, "%s: capture ended early\n", path);
			else
				perror("read capture device");
			goto out;
		}
		bytes += n;
		for (i = 0; i < (unsigned int)n; i++) {
			sample |= (uint32_t)buf[i] << shift;
			shift += 8;
			if (shift != 32)
				continue;
			magnitude = sample & UINT32_C(0x80000000) ?
			    0 - sample : sample;
			if (magnitude > peak[channel])
				peak[channel] = magnitude;
			count[channel] += magnitude != 0;
			channel = (channel + 1) % channels;
			sample = shift = 0;
		}
	}
	printf("%s: %d Hz, %d channels, %u frames\n", path, rate, channels,
	    bytes / (unsigned int)(channels * sizeof(sample)));
	result = 0;
	for (i = 0; i < (unsigned int)channels; i++) {
		printf("channel %u: nonzero=%u peak=%u\n", i + 1, count[i],
		    peak[i]);
		if (count[i] == 0)
			result = 1;
	}
out:
	if (close(fd) < 0) {
		perror("close capture device");
		result = 1;
	}
	return (result);
}

int main(int argc, char **argv)
{
	char buf[19200];
	int fmt = AFMT_S16_LE, ch = 2, rate = 48000, frag = (8 << 16) | 12;
	int fd;

	if (argc > 1 && strcmp(argv[1], "--capture") == 0) {
		if (argc != 5 ||
		    (strcmp(argv[3], "48000") != 0 &&
		     strcmp(argv[3], "16000") != 0) ||
		    (strcmp(argv[4], "2") != 0 && strcmp(argv[4], "4") != 0)) {
			fprintf(stderr,
			    "usage: six-audio --capture device 48000|16000 2|4\n");
			return (2);
		}
		return (capture(argv[2], argv[3][0] == '4' ? 48000 : 16000,
		    argv[4][0] - '0'));
	}
	fd = open(argc > 1 ? argv[1] : "/dev/dsp", O_WRONLY);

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
