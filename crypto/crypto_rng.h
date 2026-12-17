#ifndef NETOS_CRYPTO_RNG_H
#define NETOS_CRYPTO_RNG_H

/**
 * @brief - Initialize Crypto RNG interface.
 *
 * @return returns crypto rng context on success and NULL pointer on failure.
 */
void *netos_crypto_rng_init(void);

/**
 * @brief - Read RNG.
 *
 * @param [in] ptr - crypto rng context.
 * @param [inout] data - data pointer.
 * @parama [in] data_len - data length.
 *
 * @return length bytes read on success and -1 or 0 on failure.
 */
int netos_crypto_rng_read(void *ptr, uint8_t *data, uint32_t data_len);

/**
 * @brief - Deinitialize RNG.
 *
 * @param [in] ptr - crypto RNG pointer.
 */
void netos_crypto_rng_deinit(void *ptr);

#endif
