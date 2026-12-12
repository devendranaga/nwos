#ifndef NETOS_CRYPTO_RNG_H
#define NETOS_CRYPTO_RNG_H

void *netos_crypto_rng_init(void);

int netos_crypto_rng_read(void *ptr, uint8_t *data, uint32_t data_len);

void netos_crypto_rng_deinit(void *ptr);

#endif
