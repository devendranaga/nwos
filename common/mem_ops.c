#include <stdint.h>
#include "mem_ops.h"

uint32_t netos_memcmp_opt(volatile const uint8_t *src,
                          volatile const uint8_t *dst,
                          uint32_t src_len)
{
    uint32_t count = src_len / 8;
    uint64_t diff = 0;
    uint32_t i;
    uint32_t mod_len;

    if (!src || !dst || (src_len == 0)) {
        return 0;
    }

    if (count == 0) {
        for (i = 0; i < src_len; i ++) {
            diff |= src[i] ^ dst[i];
        }

        return (diff == 0);
    }

    volatile const uint64_t *src_64 = (volatile const uint64_t *)src;
    volatile const uint64_t *dst_64 = (volatile const uint64_t *)dst;

    for (i = 0; i < count; i ++) {
        diff |= src_64[i] ^ dst_64[i];
    }

    mod_len = count * 8;

    for (i = mod_len; i < src_len; i ++) {
        diff |= src[i] ^ dst[i];
    }

    __asm__ volatile ("" : "+r"(diff) : : "memory");

    return (diff == 0);
}

uint32_t netos_memcpy_opt(uint8_t *dst, const uint8_t *src, uint32_t len)
{
    uint32_t count = len / 8;
    uint32_t i;
    uint32_t mod_len;

    if (!src || !dst || (len == 0)) {
        return 0;
    }

    if (count == 0) {
        for (i = 0; i < len; i ++) {
            dst[i] = src[i];
        }
        return len;
    }

    const uint64_t *src_64 = (const uint64_t *)src;
    uint64_t *dst_64 = (uint64_t *)dst;

    for (i = 0; i < count; i ++) {
        dst_64[i] = src_64[i];
    }

    mod_len = count * 8;

    for (i = mod_len; i < len; i ++) {
        dst[i] = src[i];
    }

    return len;
}

#if 0
#include <stdio.h>

int main()
{
    uint8_t a[] = {
        1, 2, 3, 4, 5, 6, 7 , 8, 9, 10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
    };
    uint8_t b[32];

    netos_memcpy_opt(a, b, sizeof(a));

    uint32_t i;

    for (i = 0; i < sizeof(a); i ++) {
        printf("a[%d] = %d, b[%d]=%d\n", i, a[i], i, b[i]);
    }

    printf("%d\n", netos_memcmp_opt(a, b, sizeof(a)));

    return 0;
}
#endif

