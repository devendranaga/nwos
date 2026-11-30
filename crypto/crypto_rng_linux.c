#include <stdlib.h>
#include "crypto_rng.h"
#include "crypto_rng_linux.h"

#define NETOS_DEV_URANDOM "/dev/urandom"

struct netos_crypto_linux {
    int fd;
};

void *netos_crypto_rng_linux_init()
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
