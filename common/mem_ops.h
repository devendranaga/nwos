#ifndef NETOS_MEM_OPS_H
#define NETOS_MEM_OPS_H

#include <stdint.h>

uint32_t netos_memcmp_opt(volatile const uint8_t *src,
                          volatile const uint8_t *dst,
                          uint32_t src_len);

uint32_t netos_memcpy_opt(uint8_t *dst, const uint8_t *src, uint32_t len);

#endif

