#include <stdint.h>
#include "crypto_rng.h"
#include "crypto_rng_linux.h"

void *netos_crypto_rng_init(void)
{
    return netos_crypto_rng_linux_init();
}

int netos_crypto_rng_read(void *ptr, uint8_t *data, uint32_t data_len)
{
    return netos_crypto_rng_linux_read(ptr, data, data_len);
}

void netos_crypto_rng_deinit(void *ptr)
{
    netos_crypto_rng_linux_deinit(ptr);
}
