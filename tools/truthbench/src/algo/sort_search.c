/* truthbench: sorting and searching (Apache-2.0, Sopitive / ReverseMe). */
#include <stdlib.h>
#include <string.h>
#include "tb.h"

void tb_insertion_sort(int *a, size_t n)
{
    for (size_t i = 1; i < n; i++) {
        int v = a[i];
        size_t j = i;
        while (j > 0 && a[j - 1] > v) {
            a[j] = a[j - 1];
            j--;
        }
        a[j] = v;
    }
}

static int partition(int *a, int lo, int hi)
{
    int pivot = a[(lo + hi) / 2];
    int i = lo - 1, j = hi + 1;
    for (;;) {
        do i++; while (a[i] < pivot);
        do j--; while (a[j] > pivot);
        if (i >= j)
            return j;
        int t = a[i]; a[i] = a[j]; a[j] = t;
    }
}

void tb_quick_sort(int *a, int lo, int hi)
{
    while (lo < hi) {
        if (hi - lo < 12) {
            tb_insertion_sort(a + lo, (size_t)(hi - lo + 1));
            return;
        }
        int p = partition(a, lo, hi);
        if (p - lo < hi - p) {
            tb_quick_sort(a, lo, p);
            lo = p + 1;
        } else {
            tb_quick_sort(a, p + 1, hi);
            hi = p;
        }
    }
}

static void sift_down(int *a, size_t start, size_t end)
{
    size_t root = start;
    while (2 * root + 1 <= end) {
        size_t child = 2 * root + 1, sw = root;
        if (a[sw] < a[child]) sw = child;
        if (child + 1 <= end && a[sw] < a[child + 1]) sw = child + 1;
        if (sw == root) return;
        int t = a[root]; a[root] = a[sw]; a[sw] = t;
        root = sw;
    }
}

void tb_heap_sort(int *a, size_t n)
{
    if (n < 2) return;
    for (size_t s = (n - 2) / 2 + 1; s-- > 0;)
        sift_down(a, s, n - 1);
    for (size_t end = n - 1; end > 0; end--) {
        int t = a[end]; a[end] = a[0]; a[0] = t;
        sift_down(a, 0, end - 1);
    }
}

void tb_merge_sort(int *a, int *tmp, size_t n)
{
    if (n < 2) return;
    size_t mid = n / 2;
    tb_merge_sort(a, tmp, mid);
    tb_merge_sort(a + mid, tmp, n - mid);
    size_t i = 0, j = mid, k = 0;
    while (i < mid && j < n)
        tmp[k++] = a[i] <= a[j] ? a[i++] : a[j++];
    while (i < mid) tmp[k++] = a[i++];
    while (j < n) tmp[k++] = a[j++];
    memcpy(a, tmp, n * sizeof(int));
}

static void swap_bytes(unsigned char *x, unsigned char *y, size_t sz)
{
    while (sz--) {
        unsigned char t = *x; *x++ = *y; *y++ = t;
    }
}

void tb_qsort_generic(void *base, size_t n, size_t sz, tb_cmp_fn cmp)
{
    unsigned char *b = (unsigned char *)base;
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j > 0 && cmp(b + (j - 1) * sz, b + j * sz) > 0; j--)
            swap_bytes(b + (j - 1) * sz, b + j * sz, sz);
}

long tb_binary_search(const int *a, size_t n, int key)
{
    long lo = 0, hi = (long)n - 1;
    while (lo <= hi) {
        long mid = lo + (hi - lo) / 2;
        if (a[mid] == key) return mid;
        if (a[mid] < key) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

size_t tb_lower_bound(const int *a, size_t n, int key)
{
    size_t lo = 0;
    while (n > 0) {
        size_t half = n / 2;
        if (a[lo + half] < key) {
            lo += half + 1;
            n -= half + 1;
        } else {
            n = half;
        }
    }
    return lo;
}

int tb_cmp_int(const void *a, const void *b)
{
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

int tb_cmp_int_desc(const void *a, const void *b)
{
    return tb_cmp_int(b, a);
}

int tb_is_sorted(const int *a, size_t n, tb_cmp_fn cmp)
{
    for (size_t i = 1; i < n; i++)
        if (cmp(&a[i - 1], &a[i]) > 0)
            return 0;
    return 1;
}

void tb_reverse(int *a, size_t n)
{
    if (n < 2) return;
    for (size_t i = 0, j = n - 1; i < j; i++, j--) {
        int t = a[i]; a[i] = a[j]; a[j] = t;
    }
}

int tb_rotate_left(int *a, size_t n, size_t k)
{
    if (n == 0) return -1;
    k %= n;
    if (k == 0) return 0;
    tb_reverse(a, k);
    tb_reverse(a + k, n - k);
    tb_reverse(a, n);
    return (int)k;
}

int tb_kth_smallest(int *a, size_t n, size_t k)
{
    int lo = 0, hi = (int)n - 1;
    while (lo < hi) {
        int p = partition(a, lo, hi);
        if ((int)k <= p) hi = p;
        else lo = p + 1;
    }
    return a[k];
}

size_t tb_dedupe_sorted(int *a, size_t n)
{
    if (n == 0) return 0;
    size_t w = 1;
    for (size_t r = 1; r < n; r++)
        if (a[r] != a[w - 1])
            a[w++] = a[r];
    return w;
}
