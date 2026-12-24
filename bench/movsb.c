// Speed of rep movsb, with which Linux copies on processors with FSRM, by the
// place of source and destination within a page. gcc -O2 movsb.c && ./a.out
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static double speed(char *d0, char *s0, size_t n, int avx) {
	double t = now();
	long k = 0;
	for (; k % 16 || now() - t < 0.008; k++) {
		void *d = d0, *s = s0;
		size_t c = n;
		if (avx) { memcpy(d, s, c); __asm__ volatile("" ::: "memory"); }
		else __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
	}
	return (double)k * n / (now() - t) / 1e9;
}

int main(void) {
	int off[] = {0, 1, 16, 32, 37, 64, 66, 100, 128, 1000, 2048, 2050, 4000, 4080}, N = sizeof off / sizeof *off;
	char *a = aligned_alloc(1 << 21, 1 << 21), *b = aligned_alloc(1 << 21, 1 << 21);
	memset(a, 1, 1 << 21); memset(b, 1, 1 << 21);
	for (int size = 4096; size <= 32768; size *= 8) {
		printf("movsb GB/s, %d bytes; memcpy %.0f, unaligned %.0f\nmovsb  src\\dst", size, speed(b, a, size, 1), speed(b + 37, a + 66, size, 1));
		for (int j = 0; j < N; j++) printf("%5d", off[j]);
		for (int i = 0; i < N; i++) {
			printf("\nmovsb  %7d", off[i]);
			for (int j = 0; j < N; j++) printf("%5.0f", speed(b + off[j], a + off[i], size, 0));
		}
		puts("");
	}
}
