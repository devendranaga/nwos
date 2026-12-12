#ifndef NETOS_CRYPTO_RNG_LINUX_H
#define NETOS_CRYPTO_RNG_LINUX_H

void *netos_crypto_rng_linux_init(void);

int netos_crypto_rng_linux_read(void *ptr, uint8_t *data, uint32_t data_len);

void netos_crypto_rng_linux_deinit(void *ptr);

#endif
