#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include "crypto_rng.h"
#include "crypto_rng_linux.h"

#define NETOS_DEV_URANDOM "/dev/urandom"

struct netos_crypto_linux {
    int fd;
};

void *netos_crypto_rng_linux_init(void)
{
    struct netos_crypto_linux *nc;

    nc = calloc(1, sizeof(struct netos_crypto_linux));
    if (!nc) {
        return NULL;
    }

    nc->fd = open(NETOS_DEV_URANDOM, O_RDONLY);
    if (nc->fd < 0) {
        goto err;
    }

    return nc;

err:
    if (nc) {
        free(nc);
    }

    return NULL;
}

int netos_crypto_rng_linux_read(void *ptr, uint8_t *data, uint32_t data_len)
{
    struct netos_crypto_linux *nc = ptr;

    if (data_len == 0) { return -1; }

    return read(nc->fd, data, data_len);
}

void netos_crypto_rng_linux_deinit(void *ptr)
{
    struct netos_crypto_linux *nc = ptr;

    if (nc) {
        if (nc->fd >= 0) {
            close(nc->fd);
        }
        free(nc);
    }
}

