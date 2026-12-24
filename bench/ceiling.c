// The most that an upload through shared memory can reach on a computer: no VM,
// no network card, no protocol, only the copies. A thread in place of the guest
// copies its data to shared memory, a second one writes that to a TCP socket,
// and a third reads it. "direct" leaves out the first copy, as loopback does.
//   gcc -O2 -pthread -o ceiling ceiling.c && ./ceiling
#define _GNU_SOURCE
#include <arpa/inet.h>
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

enum { PIECE = 64 << 10, PIECES = 32, CHUNK = 128 << 10 }; // 2 MB, like a window
struct conn { int out, in; char *mem; _Atomic unsigned long made, sent; atomic_long got; pthread_t t[3]; };
static atomic_int stop;
static int direct;

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void pause_(int *n) { if (++*n < 2000) __builtin_ia32_pause(); else { sched_yield(); *n = 0; } }

static void *guest(void *p) {
	struct conn *c = p;
	char *app = aligned_alloc(4096, CHUNK);
	int n = 0;
	memset(app, 1, CHUNK);
	for (unsigned long i = 0; !direct && !stop;) {
		if (i - c->sent >= PIECES) { pause_(&n); continue; }
		memcpy(c->mem + i % PIECES * PIECE, app + i % 2 * PIECE, PIECE);
		c->made = ++i;
	}
	return 0;
}

static void *relay(void *p) {
	struct conn *c = p;
	int n = 0;
	for (unsigned long i = 0; !stop;) {
		unsigned long k = direct ? 2 : c->made - i;
		if (!k) { pause_(&n); continue; }
		struct iovec v[8];
		if (k > 8) k = 8;
		for (unsigned long j = 0; j < k; j++) v[j] = (struct iovec){c->mem + (direct ? j : (i + j) % PIECES) * PIECE, PIECE};
		for (size_t left = k * PIECE, at = 0; left;) { // a blocking socket: short only at the end
			ssize_t r = writev(c->out, v + at / PIECE, k - at / PIECE);
			if (r <= 0) return 0;
			if (r % PIECE) return fprintf(stderr, "short write\n"), (void *)0;
			left -= r; at += r;
		}
		i += k;
		c->sent = i;
	}
	shutdown(c->out, SHUT_WR);
	return 0;
}

static void *reader(void *p) {
	struct conn *c = p;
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
		c[i].mem = mmap(0, PIECES * PIECE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		memset(c[i].mem, 1, PIECES * PIECE);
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
	for (int i = 0; i < conns; i++) close(c[i].in), close(c[i].out), munmap(c[i].mem, PIECES * PIECE);
	return (b - a) * 8 / t / 1e9;
}

int main(void) {
	for (int k = 1; k <= 4; k += 3) {
		double r[2][5];
		for (int i = 0; i < 5; i++) for (int d = 0; d < 2; d++) r[d][i] = run(k, d);
		for (int d = 0; d < 2; d++) for (int i = 0; i < 5; i++) for (int j = i + 1; j < 5; j++) if (r[d][j] < r[d][i]) { double x = r[d][i]; r[d][i] = r[d][j]; r[d][j] = x; }
		printf("ceiling, %d connection%s: direct %.1f Gbit/s, through shared memory %.1f (%.0f %%; %.1f to %.1f)\n", k, k > 1 ? "s" : "", r[1][2], r[0][2], 100 * r[0][2] / r[1][2], r[0][0], r[0][4]);
	}
}
