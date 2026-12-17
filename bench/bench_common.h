/* Khung đo thời gian dùng chung: hiệu chỉnh số vòng lặp, đo nhiều lần, lấy trung vị. */
#ifndef BENCH_COMMON_H
#define BENCH_COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TRIALS 15
#define TARGET_BATCH_NS 20e6 /* mỗi lần đo ~20 ms */

static inline double now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static int cmp_double(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

/* Đo fn(arg): trả về trung vị và min của ns/lần gọi qua TRIALS lần đo. */
static void measure(void (*fn)(void *), void *arg, double *median_ns, double *min_ns) {
  for (int i = 0; i < 50; i++) fn(arg); /* khởi động */
  long iters = 1;
  for (;;) {
    double t0 = now_ns();
    for (long i = 0; i < iters; i++) fn(arg);
    if (now_ns() - t0 >= TARGET_BATCH_NS / 4 || iters >= (1L << 26)) break;
    iters *= 2;
  }
  iters = iters * 4 > 0 ? iters * 4 : 1;
  double r[TRIALS];
  for (int t = 0; t < TRIALS; t++) {
    double t0 = now_ns();
    for (long i = 0; i < iters; i++) fn(arg);
    r[t] = (now_ns() - t0) / iters;
  }
  qsort(r, TRIALS, sizeof(double), cmp_double);
  *median_ns = r[TRIALS / 2];
  *min_ns = r[0];
}
#endif