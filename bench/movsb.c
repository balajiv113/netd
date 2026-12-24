// Speed of rep movsb, with which Linux copies on processors with FSRM, by the
// distance of destination and source within a page. gcc -O2 movsb.c && ./a.out
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(void) {
	int n = 32768, at[] = {0, 1, 8, 16, 32, 37, 48, 63, 64, 65, 128, 512, 2048, 4000, 4064, 4095};
	char *a = aligned_alloc(1 << 21, 1 << 21), *b = aligned_alloc(1 << 21, 1 << 21);
	memset(a, 1, 1 << 21); memset(b, 1, 1 << 21);
	printf("rep movsb, GB/s by (destination - source) %% 4096:");
	for (unsigned i = 0; i < sizeof at / sizeof *at; i++) {
		double t = now();
		int k = 0;
		for (; k % 64 || now() - t < 0.05; k++) {
			void *d = b + at[i], *s = a;
			size_t c = n;
			asm volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
		}
		printf(" %d:%.0f", at[i], (double)k * n / (now() - t) / 1e9);
	}
	puts("");
}
