#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "crypto_rng.h"
#include "crypto_ctx.h"
#include "netos_status.h"
#include "lms.h"

static const struct {
    uint32_t typecode;
    uint32_t n;
    uint32_t w;
    uint32_t p;
    uint32_t ls;
} lmots_typecodes[] = {
    { NETOS_LMOTS_SHA256_N32_W1, 32, 1, 265, 7 },
    { NETOS_LMOTS_SHA256_N32_W2, 32, 2, 133, 6 },
    { NETOS_LMOTS_SHA256_N32_W4, 32, 4, 67,  4 },
    { NETOS_LMOTS_SHA256_N32_W8, 32, 8, 34,  0 },
};

#if 0
static const struct {
    uint32_t typecode;
    uint32_t m;
    uint32_t h;
} lms_typecodes[] = {
    { NETOS_LMS_SHA256_M32_H5,  32,  5 },
    { NETOS_LMS_SHA256_M32_H10, 32, 10 },
    { NETOS_LMS_SHA256_M32_H15, 32, 15 },
    { NETOS_LMS_SHA256_M32_H20, 32, 20 },
    { NETOS_LMS_SHA256_M32_H25, 32, 25 },
};
#endif

struct lms_context {
    void *crypto_ctx;
    void *rng;
    struct lms_priv_key priv_key;
    uint8_t *x;
};

static void lms_hexdump(const char *msg, uint8_t *buf, uint32_t buf_len)
{
    uint32_t i;

    fprintf(stderr, "<%s>: ", msg);
    for (i = 0; i < buf_len; i ++) {
        fprintf(stderr, "%02x", buf[i]);
    }
    fprintf(stderr, "\n");
}

void *netos_lms_init_context()
{
    struct lms_context *ctx;

    ctx = calloc(1, sizeof(struct lms_context));
    if (!ctx) {
        return NULL;
    }

    ctx->crypto_ctx = netos_crypto_ctx_initialize();
    if (!ctx->crypto_ctx) {
        goto err;
    }

    ctx->rng = netos_crypto_rng_init();
    if (!ctx->rng) {
        goto err;
    }

    return ctx;

err:
    if (ctx) {
        if (ctx->crypto_ctx) {
            netos_crypto_ctx_deinitialize(ctx->crypto_ctx);
        }
        free(ctx);
    }

    return NULL;
}

netos_status_t lms_generate_priv_key(void *ptr,
                                     uint8_t *I,
                                     uint32_t lms_type,
                                     uint32_t lmots_type,
                                     struct lms_priv_key *priv_key)
{
    struct lms_context *ctx = ptr;
    uint32_t p = lmots_typecodes[lmots_type - 1].p;

    ctx->priv_key.levels = 0;
    ctx->priv_key.lms_type = lms_type;
    ctx->priv_key.lmots_type = lmots_type;

    memcpy(ctx->priv_key.I, I, NETOS_LMS_I_LEN);
    ctx->priv_key.q = 0;

    netos_crypto_rng_read(ctx->rng, ctx->priv_key.seed, sizeof(ctx->priv_key.seed));

    memcpy(priv_key, &ctx->priv_key, sizeof(ctx->priv_key));

    ctx->x = calloc(1, p * NETOS_LMS_HASH_LEN);
    if (!ctx->x) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_set_priv_key(void *ptr, struct lms_priv_key *priv_key)
{
    struct lms_context *ctx = ptr;
    uint32_t p = lmots_typecodes[priv_key->lmots_type - 1].p;

    if (!ctx) {
        return NETOS_STATUS_CRYPTO_LMS_INVAL_CTX;
    }

    memcpy(&ctx->priv_key, priv_key, sizeof(struct lms_priv_key));

    if (!ctx->x) {
        ctx->x = calloc(1, p * NETOS_LMS_HASH_LEN);
        if (!ctx->x) {
            return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t lms_generate_priv_key_x_values(void *ptr, struct lms_priv_key *priv_key)
{
    struct lms_context *ctx;
    uint8_t hash_buf[256];
    uint32_t p;
    uint32_t off = 0;
    uint16_t i;
    netos_status_t ret;

    ctx = ptr;
    p = lmots_typecodes[priv_key->lmots_type - 1].p;

    memcpy(hash_buf, priv_key->I, NETOS_LMS_I_LEN);
    off = NETOS_LMS_I_LEN;

    hash_buf[off] = (priv_key->q & 0xFF000000U) >> 24U;
    hash_buf[off + 1] = (priv_key->q & 0x00FF0000U) >> 16U;
    hash_buf[off + 2] = (priv_key->q & 0x0000FF00U) >> 8U;
    hash_buf[off + 3] = (priv_key->q & 0x000000FFU);
    off += 4;

    off += 2; // skip bytes (fill i below)
    hash_buf[off] = 0xFFU;
    off ++;

    memcpy(hash_buf + off, priv_key->seed, NETOS_LMS_SEED_LEN);
    off += NETOS_LMS_SEED_LEN;

    // x[i] = H(I || u32str(q) || u16str(i) || u8str(0xFF) || seed)
    for (i = 0; i < p; i ++) {
        hash_buf[20U] = (i >> 8);
        hash_buf[21U] = (i & 0xFFU);

        ret = netos_crypto_sha256_sum(ctx->crypto_ctx, hash_buf, off, &ctx->x[i * NETOS_LMS_HASH_LEN]);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }

        lms_hexdump("x[i]", &ctx->x[i * NETOS_LMS_HASH_LEN], NETOS_LMS_HASH_LEN);
    }
    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_generate_pub_key(void *ptr, struct lms_priv_key *priv_key)
{
    return lms_generate_priv_key_x_values(ptr, priv_key);
}

netos_status_t lms_generate_signature()
{
    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_verify_signature()
{
    return NETOS_STATUS_SUCCESS;
}

