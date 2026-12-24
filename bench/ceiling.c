// The most that an upload through shared memory can reach on a computer: no VM,
// no network card, no protocol, only the copies. A thread in place of the guest
// copies its data to shared memory, a second one writes that to a TCP socket,
// and a third reads it. "direct" leaves out the first copy, as loopback does.
// "ceiling batch=2 piece=65468 nodelay=1 nonblock=1 window=16 work=20" makes it
// more like a real one: smaller writes, uneven pieces, and so on; offset is
// where pieces begin in a page, and first a small write before all; work is what the
// guest does besides copying, in microseconds for each piece.
//   gcc -O2 -pthread -o ceiling ceiling.c && ./ceiling
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

enum { ROOM = 68 << 10, CHUNK = 128 << 10 };
static int batch = 8, PIECE = 64 << 10, PIECES = 32, nodelay, nonblock, work, touch, offset, first; // 2 MB, like a window
static atomic_long writes, full, waits;
struct conn { int out, in; char *mem; _Atomic unsigned long made, sent; atomic_long got; pthread_t t[3]; };
static atomic_int stop;
static int direct;

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void pause_(int *n) { if (++*n < 2000) __builtin_ia32_pause(); else { sched_yield(); *n = 0; } }

static void *guest(void *p) {
	struct conn *c = p;
	pthread_setname_np(pthread_self(), "c-guest");
	char *app = aligned_alloc(4096, CHUNK);
	int n = 0;
	memset(app, 1, CHUNK);
	for (unsigned long i = 0; !direct && !stop;) {
		if (i - c->sent >= PIECES) { pause_(&n); continue; }
		memcpy(c->mem + i % PIECES * ROOM + offset, app + i % 2 * (64 << 10), PIECE);
		if (work) for (double t = now() + work / 1e6; now() < t;) __builtin_ia32_pause();
		c->made = ++i;
	}
	return 0;
}

static void *relay(void *p) {
	struct conn *c = p;
	int n = 0;
	pthread_setname_np(pthread_self(), "c-relay");
	if (first && write(c->out, c->mem, first) < 0) return 0;
	for (unsigned long i = 0; !stop;) {
		unsigned long k = direct ? 2 : c->made - i;
		if (!k) { waits++; pause_(&n); continue; }
		struct iovec v[64];
		if (k > batch) k = batch;
		for (unsigned long j = 0; j < k; j++) v[j] = (struct iovec){c->mem + (direct ? j : (i + j) % PIECES) * ROOM + offset, PIECE};
		struct iovec *w = v, *end = v + k;
		// One load for each cache line gets the data here before the kernel's copy.
		if (touch) for (struct iovec *x = v; x < end; x++) for (size_t at = 0; at < x->iov_len; at += 64) (void)*((volatile char *)x->iov_base + at);
		while (w < end) {
			ssize_t r = writev(c->out, w, end - w);
			writes++;
			if (r < 0 && errno == EAGAIN) { full++; for (int j = 0; j < 50; j++) __builtin_ia32_pause(); continue; }
			if (r <= 0) return 0;
			for (; w < end && r >= (ssize_t)w->iov_len; w++) r -= w->iov_len;
			if (w < end) w->iov_base = (char *)w->iov_base + r, w->iov_len -= r;
		}
		i += k;
		c->sent = i;
	}
	shutdown(c->out, SHUT_WR);
	return 0;
}

static void *reader(void *p) {
	struct conn *c = p;
	pthread_setname_np(pthread_self(), "c-reader");
	char *b = aligned_alloc(4096, CHUNK);
	for (ssize_t r; (r = read(c->in, b, CHUNK)) > 0;) c->got += r;
	return 0;
}

static double run(int conns, int d) {
	struct conn c[8] = {0};
	void *(*f[])(void *) = {guest, relay, reader};
	stop = 0; direct = d;
	for (int i = 0; i < conns; i++) {
		struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		socklen_t n = sizeof a;
		int l = socket(AF_INET, SOCK_STREAM, 0);
		if (bind(l, (void *)&a, n) || listen(l, 1) || getsockname(l, (void *)&a, &n)) perror("listen"), exit(1);
		c[i].out = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(c[i].out, (void *)&a, n)) perror("connect"), exit(1);
		c[i].in = accept(l, 0, 0);
		close(l);
		setsockopt(c[i].out, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
		if (nonblock) fcntl(c[i].out, F_SETFL, O_NONBLOCK);
		c[i].mem = mmap(0, PIECES * ROOM, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		memset(c[i].mem, 1, PIECES * ROOM);
		for (int j = 0; j < 3; j++) pthread_create(&c[i].t[j], 0, f[j], &c[i]);
	}
	usleep(300000);
	long a = 0, b = 0;
	double t = now();
	for (int i = 0; i < conns; i++) a += c[i].got;
	usleep(1000000);
	for (int i = 0; i < conns; i++) b += c[i].got;
	t = now() - t;
	stop = 1;
	for (int i = 0; i < conns; i++) for (int j = 0; j < 3; j++) pthread_join(c[i].t[j], 0);
	for (int i = 0; i < conns; i++) close(c[i].in), close(c[i].out), munmap(c[i].mem, PIECES * ROOM);
	return (b - a) * 8 / t / 1e9;
}

int main(int argc, char **argv) {
	int only = argc > 1;
	for (int i = 1; i < argc; i++)
		if (sscanf(argv[i], "batch=%d", &batch) + sscanf(argv[i], "piece=%d", &PIECE) + sscanf(argv[i], "window=%d", &PIECES) + sscanf(argv[i], "nodelay=%d", &nodelay)
			+ sscanf(argv[i], "nonblock=%d", &nonblock) + sscanf(argv[i], "touch=%d", &touch) + sscanf(argv[i], "offset=%d", &offset) + sscanf(argv[i], "first=%d", &first) + sscanf(argv[i], "work=%d", &work) < -8) return 1;
	for (int k = 1; k <= (only ? 1 : 4); k += 3) {
		double r[2][5] = {0};
		for (int i = 0; i < 5; i++) for (int d = 0; d < 2; d++) if (!d || !only) r[d][i] = run(k, d);
		if (only) printf("%ld writes/s, %ld full, %ld waits: ", (long)(writes / 6.5), (long)(full / 6.5), (long)(waits / 6.5));
		for (int d = 0; d < 2; d++) for (int i = 0; i < 5; i++) for (int j = i + 1; j < 5; j++) if (r[d][j] < r[d][i]) { double x = r[d][i]; r[d][i] = r[d][j]; r[d][j] = x; }
		if (only) { for (int i = 1; i < argc; i++) printf("%s ", argv[i]); printf("%.1f Gbit/s (%.1f to %.1f)\n", r[0][2], r[0][0], r[0][4]); break; }
		printf("ceiling, %d connection%s: direct %.1f Gbit/s, through shared memory %.1f (%.0f %%; %.1f to %.1f)\n", k, k > 1 ? "s" : "", r[1][2], r[0][2], 100 * r[0][2] / r[1][2], r[0][0], r[0][4]);
	}
}
