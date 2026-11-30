#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "crypto_rng.h"
#include "netos_status.h"

#define NETOS_LMS_I_LEN             16u
#define NETOS_LMS_SEED_LEN          32u

struct lms_priv_key {
    uint32_t levels;
    uint32_t lms_type;
    uint32_t lmots_type;
    uint8_t I[NETOS_LMS_I_LEN];
    uint32_t q;
    uint8_t seed[NETOS_LMS_SEED_LEN];
};

struct lms_context {
    void *rng;
    struct lms_priv_key priv_key;
};

void *netos_lms_init_context()
{
    struct lms_context *ctx;

    ctx = calloc(1, sizeof(struct lms_context));
    if (!ctx) {
        return NULL;
    }

    ctx->rng = netos_crypto_rng_init();
    if (!ctx->rng) {
        goto err;
    }

    return ctx;

err:
    if (ctx) {
        free(ctx);
    }

    return NULL;
}

netos_status_t lms_generate_priv_key(void *ptr, uint8_t *I, uint32_t lms_type, uint32_t lmots_type, struct lms_priv_key *priv_key)
{
    struct lms_context *ctx = ptr;

    ctx->priv_key.levels = 0;
    ctx->priv_key.lms_type = lms_type;
    ctx->priv_key.lmots_type = lmots_type;

    memcpy(ctx->priv_key.I, I, NETOS_LMS_I_LEN);
    ctx->priv_key.q = 0;

    netos_crypto_rng_read(ctx->rng, ctx->priv_key.seed, sizeof(ctx->priv_key.seed));

    memcpy(priv_key, &ctx->priv_key, sizeof(ctx->priv_key));

    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_set_priv_key(void *ptr, struct lms_priv_key *priv_key)
{
    struct lms_context *ctx = ptr;

    if (!ctx) {
        return NETOS_STATUS_CRYPTO_LMS_INVAL_CTX;
    }

    memcpy(&ctx->priv_key, priv_key, sizeof(struct lms_priv_key));

    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_generate_pub_key()
{
    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_generate_signature()
{
    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_verify_signature()
{
    return NETOS_STATUS_SUCCESS;
}

