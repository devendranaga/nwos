#ifndef NETOS_FNV_HASH_H
#define NETOS_FNV_HASH_H

#include <stdint.h>

/**
 * @brief - most probable hash collision avoiding hash.
 *
 * Most useful in hash tables.
 *
 * @param [in] buf - input buffer.
 * @param [in] len - input buffer length.
 *
 * @return returns the hash value.
 */
uint32_t netos_hash_fnv1a(uint8_t *buf, uint32_t len);

#endif

