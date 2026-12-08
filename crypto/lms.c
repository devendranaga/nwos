#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "crypto_rng.h"
#include "crypto_ctx.h"
#include "netos_status.h"
#include "lms.h"

// protocol constants
#define LMS_D_PBLC  0x8080U
#define LMS_D_MESG  0x8181U
#define LMS_D_LEAF  0x8282U
#define LMS_D_INTR  0x8383U

/**
 * @brief - Defines LMOTS typecodes.
 */
static const struct {
    uint32_t typecode;
    uint32_t n;
    uint32_t w;
    uint32_t p;
    uint32_t ls;
} lmots_typecodes[] = {
    { NETOS_LMOTS_SHA256_N32_W1, 32U, 1U, 265U, 7U },
    { NETOS_LMOTS_SHA256_N32_W2, 32U, 2U, 133U, 6U },
    { NETOS_LMOTS_SHA256_N32_W4, 32U, 4U, 67U,  4U },
    { NETOS_LMOTS_SHA256_N32_W8, 32U, 8U, 34U,  0U },
};

/**
 * @brief - Defines LMS typecodes.
 */
static const struct {
    uint32_t typecode;
    uint32_t m;
    uint32_t h;
} lms_typecodes[] = {
    { NETOS_LMS_SHA256_M32_H5,  32U,  5U },
    { NETOS_LMS_SHA256_M32_H10, 32U, 10U },
    { NETOS_LMS_SHA256_M32_H15, 32U, 15U },
    { NETOS_LMS_SHA256_M32_H20, 32U, 20U },
    { NETOS_LMS_SHA256_M32_H25, 32U, 25U },
};

/**
 * @brief - Defines a hash context.
 */
struct lms_hash_context {
    uint8_t t[NETOS_LMS_HASH_LEN];
};

/**
 * @brief - Defines the Lms context.
 */
struct lms_context {
    void                    *crypto_ctx;
    void                    *rng;
    struct lms_priv_key     priv_key;
    struct lms_hash_context *x;
    struct lms_hash_context *y;
    struct lms_hash_context *T;
};

static uint8_t lms_coef(const uint8_t *s, uint16_t i, uint8_t w)
{
    uint8_t shift = 8 - (w * (i % (8 / w)) + w);
    uint8_t mask = (1 << w) - 1;
    return (s[(i * w) / 8] >> shift) & mask;
}

static uint16_t checksum(const uint8_t *Q, uint8_t w, uint8_t ls)
{
    uint16_t sum = 0;
    uint16_t max_val = (1 << w) - 1;
    uint16_t count = (NETOS_LMS_HASH_LEN * 8) / w;
    uint16_t i;

    for (i = 0; i < count; i ++) {
        sum += (max_val - lms_coef(Q, i, w));
    }
    return (uint16_t)(sum << ls);
}

#if 0
static void lms_hexdump(const char *msg, uint8_t *buf, uint32_t buf_len)
{
    uint32_t i;

    fprintf(stderr, "<%s>: ", msg);
    for (i = 0; i < buf_len; i ++) {
        fprintf(stderr, "%02x", buf[i]);
    }
    fprintf(stderr, "\n");
}
#else
static void lms_hexdump(const char *msg, uint8_t *buf, uint32_t buf_len)
{

}
#endif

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

void netos_lms_deinit_context(void *ptr)
{
    struct lms_context *lms = ptr;

    if (lms) {
        memset(&lms->priv_key, 0, sizeof(lms->priv_key));
        if (lms->T) {
            free(lms->T);
            lms->T = NULL;
        }
        if (lms->y) {
            free(lms->y);
            lms->y = NULL;
        }
        if (lms->x) {
            free(lms->x);
            lms->x = NULL;
        }
        if (lms->rng) {
            netos_crypto_rng_deinit(lms->rng);
            lms->rng = NULL;
        }
        if (lms->crypto_ctx) {
            netos_crypto_ctx_deinitialize(lms->crypto_ctx);
            lms->crypto_ctx = NULL;
        }
        free(lms);
        lms = NULL;
    }
}

netos_status_t lms_generate_priv_key(void *ptr,
                                     const uint8_t *I,
                                     uint32_t lms_type,
                                     uint32_t lmots_type,
                                     struct lms_priv_key *priv_key,
                                     const char *filename)
{
    struct lms_context *ctx = ptr;
    uint32_t p = lmots_typecodes[lmots_type - 1].p;
    FILE *fp;
    netos_status_t ret = NETOS_STATUS_SUCCESS;
    uint8_t pkey_buf[64] = {0};
    int rng_bytes;

    ctx->priv_key.levels = 0;
    ctx->priv_key.lms_type = lms_type;
    ctx->priv_key.lmots_type = lmots_type;

    memcpy(ctx->priv_key.I, I, NETOS_LMS_I_LEN);
    ctx->priv_key.q = 0;

    rng_bytes = netos_crypto_rng_read(ctx->rng,
                                      ctx->priv_key.seed,
                                      sizeof(ctx->priv_key.seed));
    if (rng_bytes != sizeof(ctx->priv_key.seed)) {
        return NETOS_STATUS_CRYPTO_NOT_ENOUGH_RNG;
    }

    memcpy(priv_key, &ctx->priv_key, sizeof(ctx->priv_key));

    ctx->x = calloc(1, p * sizeof(struct lms_hash_context));
    if (!ctx->x) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    if (filename) {
        pkey_buf[4] = (lms_type >> 24);
        pkey_buf[5] = (lms_type >> 16);
        pkey_buf[6] = (lms_type >> 8);
        pkey_buf[7] = (lms_type & 0xFF);

        pkey_buf[8] = (lmots_type >> 24);
        pkey_buf[9] = (lmots_type >> 16);
        pkey_buf[10] = (lmots_type >> 8);
        pkey_buf[11] = (lmots_type & 0xFF);

        memcpy(pkey_buf + 12, I, NETOS_LMS_I_LEN);

        memcpy(pkey_buf + 12 + NETOS_LMS_I_LEN + 4,
               ctx->priv_key.seed,
               sizeof(ctx->priv_key.seed));

        fp = fopen(filename, "wb");
        if (!fp) {
            ret = NETOS_STATUS_CRYPTO_FILE_OPEN_FAILURE;
            goto err;
        }
        fwrite(pkey_buf, 64, 1, fp);
        fflush(fp);
        fclose(fp);
    }

    return NETOS_STATUS_SUCCESS;

err:
    if (ctx->x) {
        free(ctx->x);
    }
    return ret;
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
        ctx->x = calloc(1, p * sizeof(struct lms_hash_context));
        if (!ctx->x) {
            return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
        }
    }

    return NETOS_STATUS_SUCCESS;
}

/**
 * @brief - Generate a key hash buffer.
 *
 * (I | u32str(q) | u16str(i) | 0xFF | seed)
 */
static uint32_t lms_setup_priv_key_hash(uint8_t *hash_buf,
                                        uint8_t *I,
                                        uint32_t q,
                                        uint16_t i,
                                        uint8_t *seed)
{
    uint32_t off = 0;

    memcpy(hash_buf, I, NETOS_LMS_I_LEN);
    off = 16;

    hash_buf[off]       = (q & 0xFF000000) >> 24;
    hash_buf[off + 1]   = (q & 0x00FF0000) >> 16;
    hash_buf[off + 2]   = (q & 0x0000FF00) >> 8;
    hash_buf[off + 3]   = (q & 0x000000FF);
    off += 4;

    hash_buf[off]       = (i >> 8);
    hash_buf[off + 1]   = (i & 0xFF);
    off += 2;

    hash_buf[off] = 0xFF;
    off ++;

    memcpy(hash_buf + off, seed, NETOS_LMS_SEED_LEN);
    off += NETOS_LMS_SEED_LEN;

    return off;
}

static netos_status_t lms_generate_y(uint8_t *x_i,
                                     uint8_t *y_i,
                                     uint32_t q,
                                     uint32_t i,
                                     struct lms_priv_key *priv_key,
                                     struct lms_context *lms)
{
    uint32_t w;
    uint32_t j;
    uint32_t W;
    uint8_t tmp[256];
    uint8_t t[NETOS_LMS_HASH_LEN];
    uint32_t off;
    netos_status_t ret;

    w = lmots_typecodes[priv_key->lmots_type - 1].w;
    W = (1 << w) - 1;

    memcpy(tmp, priv_key->I, NETOS_LMS_I_LEN);
    off = 16;

    tmp[off]        = (q & 0xFF000000) >> 24;
    tmp[off + 1]    = (q & 0x00FF0000) >> 16;
    tmp[off + 2]    = (q & 0x0000FF00) >> 8;
    tmp[off + 3]    = (q & 0x000000FF);
    off += 4;

    tmp[off] = (i >> 8);
    tmp[off + 1] = (i & 0xFF);
    off += 2;

    memcpy(t, x_i, NETOS_LMS_HASH_LEN);

    for (j = 0; j < W; j ++) {
        off = 22;

        tmp[off] = j;
        off ++;

        memcpy(tmp + off, t, NETOS_LMS_HASH_LEN);
        off += NETOS_LMS_HASH_LEN;

        ret = netos_crypto_sha256_sum(lms->crypto_ctx, tmp, off, t);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }
    }

    memcpy(y_i, t, NETOS_LMS_HASH_LEN);

    return NETOS_STATUS_SUCCESS;
}

/**
 * @brief - Generate k.
 *
 * k = sha256sum(I || u32str(q) || u16str(D_PBLC) ||
 *               y[0] || y[1] || .. y[p-1])
 */
static netos_status_t lms_generate_k(struct lms_context *lms,
                                     uint32_t q,
                                     uint8_t *I,
                                     uint32_t p,
                                     uint8_t *k)
{
    uint32_t i;
    void *hash_ctx;
    uint8_t buf[22];
    netos_status_t ret;

    memcpy(buf, I, NETOS_LMS_I_LEN);
    buf[NETOS_LMS_I_LEN]        = (q & 0xFF000000) >> 24;
    buf[NETOS_LMS_I_LEN + 1]    = (q & 0x00FF0000) >> 16;
    buf[NETOS_LMS_I_LEN + 2]    = (q & 0x0000FF00) >> 8;
    buf[NETOS_LMS_I_LEN + 3]    = (q & 0x000000FF);
    buf[NETOS_LMS_I_LEN + 4]    = (LMS_D_PBLC >> 8);
    buf[NETOS_LMS_I_LEN + 5]    = (LMS_D_PBLC & 0xFF);

    hash_ctx = netos_crypto_init_sha256(lms->crypto_ctx);
    if (!hash_ctx) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    ret = netos_crypto_update_sha256(lms->crypto_ctx, hash_ctx, buf, 22);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }
    for (i = 0; i < p; i ++) {
        ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                         hash_ctx,
                                         lms->y[i].t,
                                         NETOS_LMS_HASH_LEN);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }
    }
    ret = netos_crypto_finish_sha256(lms->crypto_ctx, hash_ctx, k);

    return ret;
}

netos_status_t lms_generate_pub_key(void *ptr,
                                    struct lms_priv_key *priv_key,
                                    struct lms_pub_key *pub_key)
{
    struct lms_context *lms = ptr;
    uint32_t q;
    uint32_t i;
    uint32_t p;
    uint32_t H;
    uint8_t hash_buf[256];
    netos_status_t ret;
    uint32_t len;
    uint8_t k[NETOS_LMS_HASH_LEN];
    uint32_t r;
    uint32_t off = 0;

    p = lmots_typecodes[priv_key->lmots_type - 1].p;
    H = 1 << lms_typecodes[priv_key->lms_type - NETOS_LMS_SHA256_M32_H5].h;

    if (priv_key->q >= H) {
        return NETOS_STATUS_CRYPTO_LMS_PRIV_KEY_LEAVES_EXHAUSTED;
    }

    pub_key->lms_type = priv_key->lms_type;
    pub_key->lmots_type = priv_key->lmots_type;
    memcpy(pub_key->I, priv_key->I, NETOS_LMS_I_LEN);

    lms->T = calloc(1, 2 * H * sizeof(struct lms_hash_context));
    if (!lms->T) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    lms->y = calloc(1, p * sizeof(struct lms_hash_context));
    if (!lms->y) {
        ret = NETOS_STATUS_MEMORY_ALLOC_FAILURE;
        goto err;
    }

    for (q = 0; q < H; q ++) {
        memset(lms->x, 0, p * sizeof(struct lms_hash_context));

        for (i = 0; i < p; i ++) {
            /**
             * setup key hash x[i] for each q and seed.
             */
            len = lms_setup_priv_key_hash(hash_buf,
                                          priv_key->I,
                                          q,
                                          i,
                                          priv_key->seed);

            ret = netos_crypto_sha256_sum(lms->crypto_ctx,
                                          hash_buf,
                                          len,
                                          lms->x[i].t);
            if (ret != NETOS_STATUS_SUCCESS) {
                goto err;
            }

            ret = lms_generate_y(lms->x[i].t,
                                 lms->y[i].t,
                                 q,
                                 i,
                                 priv_key,
                                 lms);
            if (ret != NETOS_STATUS_SUCCESS) {
                goto err;
            }
        }
        ret = lms_generate_k(lms, q, priv_key->I, p, k);
        if (ret != NETOS_STATUS_SUCCESS) {
            goto err;
        }

        r = H + q;

        memset(hash_buf, 0, sizeof(hash_buf));
        memcpy(hash_buf, priv_key->I, NETOS_LMS_I_LEN);
        off = NETOS_LMS_I_LEN;

        hash_buf[off]       = (r & 0xFF000000) >> 24;
        hash_buf[off + 1]   = (r & 0x00FF0000) >> 16;
        hash_buf[off + 2]   = (r & 0x0000FF00) >> 8;
        hash_buf[off + 3]   = (r & 0x000000FF);
        off += 4;

        hash_buf[off] = (LMS_D_LEAF >> 8);
        hash_buf[off + 1] = (LMS_D_LEAF & 0xFF);
        off += 2;

        memcpy(hash_buf + off, k, NETOS_LMS_HASH_LEN);
        off += NETOS_LMS_HASH_LEN;

        ret = netos_crypto_sha256_sum(lms->crypto_ctx,
                                      hash_buf,
                                      off,
                                      lms->T[r].t);
        if (ret != NETOS_STATUS_SUCCESS) {
            goto err;
        }
    }

    for (r = H - 1; r >= 1; r --) {
        memcpy(hash_buf, priv_key->I, NETOS_LMS_I_LEN);
        off = NETOS_LMS_I_LEN;

        hash_buf[off]       = (r & 0xFF000000) >> 24;
        hash_buf[off + 1]   = (r & 0x00FF0000) >> 16;
        hash_buf[off + 2]   = (r & 0x0000FF00) >> 8;
        hash_buf[off + 3]   = (r & 0x000000FF);
        off += 4;

        hash_buf[off] = (LMS_D_INTR >> 8);
        hash_buf[off + 1] = (LMS_D_INTR & 0xFF);
        off += 2;

        memcpy(hash_buf + off, lms->T[2 * r].t, NETOS_LMS_HASH_LEN);
        off += NETOS_LMS_HASH_LEN;

        memcpy(hash_buf + off, lms->T[2 * r + 1].t, NETOS_LMS_HASH_LEN);
        off += NETOS_LMS_HASH_LEN;

        ret = netos_crypto_sha256_sum(lms->crypto_ctx,
                                      hash_buf,
                                      off,
                                      lms->T[r].t);
        if (ret != NETOS_STATUS_SUCCESS) {
            goto err;
        }
    }

    memcpy(pub_key->T_1, lms->T[1].t, NETOS_LMS_HASH_LEN);
    lms_hexdump("T_1", lms->T[1].t, NETOS_LMS_HASH_LEN);

    return NETOS_STATUS_SUCCESS;

err:
    if (lms->y) {
        free(lms->y);
    }
    if (lms->T) {
        free(lms->T);
    }

    return ret;
}

netos_status_t lms_generate_signature(void *ptr,
                                      struct lms_priv_key *priv_key,
                                      uint8_t *msg,
                                      uint32_t msg_len,
                                      struct lms_signature *sig)
{
    struct lms_context *lms = ptr;
    uint8_t Q[34];
    uint8_t hash_buf[22];
    int rng_bytes;

#if 1
    uint8_t C[NETOS_LMS_HASH_LEN];
    rng_bytes = netos_crypto_rng_read(lms->rng, C, NETOS_LMS_HASH_LEN);
    if (rng_bytes != NETOS_LMS_HASH_LEN) {
        return NETOS_STATUS_CRYPTO_NOT_ENOUGH_RNG;
    }

#else
    uint8_t C[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
#endif
    void *hash_ctx;
    uint32_t w;
    uint32_t ls;
    uint32_t p;
    uint32_t h;
    netos_status_t ret;

    if ((priv_key->lmots_type < NETOS_LMOTS_SHA256_N32_W1) ||
        (priv_key->lmots_type > NETOS_LMOTS_SHA256_N32_W8)) {
        return NETOS_STATUS_CRYPTO_LMS_INVAL_LMOTS_TYPE;
    }

    if ((priv_key->lms_type < NETOS_LMS_SHA256_M32_H5) ||
        (priv_key->lms_type > NETOS_LMS_SHA256_M32_H25)) {
        return NETOS_STATUS_CRYPTO_LMS_INVAL_LMS_TYPE;
    }

    w = lmots_typecodes[priv_key->lmots_type - 1].w;
    ls = lmots_typecodes[priv_key->lmots_type - 1].ls;
    p = lmots_typecodes[priv_key->lmots_type - 1].p;
    h = lms_typecodes[priv_key->lms_type - NETOS_LMS_SHA256_M32_H5].h;

    sig->q = priv_key->q;
    memcpy(sig->C, C, NETOS_LMS_HASH_LEN);
    sig->lmots_type = priv_key->lmots_type;
    sig->lms_type = priv_key->lms_type;

    hash_ctx = netos_crypto_init_sha256(lms->crypto_ctx);
    if (!hash_ctx) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    memcpy(hash_buf, priv_key->I, NETOS_LMS_I_LEN);
    hash_buf[16] = (priv_key->q & 0xFF000000) >> 24;
    hash_buf[17] = (priv_key->q & 0x00FF0000) >> 16;
    hash_buf[18] = (priv_key->q & 0x0000FF00) >> 8;
    hash_buf[19] = (priv_key->q & 0x000000FF);
    hash_buf[20] = (LMS_D_MESG >> 8);
    hash_buf[21] = (LMS_D_MESG & 0xFF);

    ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                     hash_ctx,
                                     hash_buf,
                                     22);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                     hash_ctx,
                                     C,
                                     NETOS_LMS_HASH_LEN);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                     hash_ctx,
                                     msg,
                                     msg_len);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ret = netos_crypto_finish_sha256(lms->crypto_ctx, hash_ctx, Q);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    lms_hexdump("Q", Q, NETOS_LMS_HASH_LEN);

    uint16_t csum = checksum(Q, w, ls);
    Q[32] = (csum >> 8);
    Q[33] = (csum & 0xFF);

    uint8_t buf[256];
    uint32_t off = 0;
    uint32_t i;
    uint32_t j;

    memcpy(buf, priv_key->I, NETOS_LMS_I_LEN);
    off = NETOS_LMS_I_LEN;

    buf[off]        = (priv_key->q & 0xFF000000) >> 24;
    buf[off + 1]    = (priv_key->q & 0x00FF0000) >> 16;
    buf[off + 2]    = (priv_key->q & 0x0000FF00) >> 8;
    buf[off + 3]    = (priv_key->q & 0x000000FF);
    off += 4;

    for (i = 0; i < p; i ++) {
        uint8_t a = lms_coef(Q, i, w);

        off = 20;

        buf[off] = (i >> 8);
        buf[off + 1] = (i & 0xFF);
        off += 2;

        buf[off] = 0xFF;
        off ++;

        memcpy(buf + off, priv_key->seed, NETOS_LMS_HASH_LEN);
        off += NETOS_LMS_HASH_LEN;

        uint8_t tmp[NETOS_LMS_HASH_LEN];

        ret = netos_crypto_sha256_sum(lms->crypto_ctx, buf, off, tmp);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }

        for (j = 0; j < a; j ++) {
            off = 22;

            buf[off] = j;
            off ++;

            memcpy(buf + off, tmp, NETOS_LMS_HASH_LEN);
            off += NETOS_LMS_HASH_LEN;

            ret = netos_crypto_sha256_sum(lms->crypto_ctx, buf, off, tmp);
            if (ret != NETOS_STATUS_SUCCESS) {
                return ret;
            }
        }

        memcpy(&sig->sig[i * NETOS_LMS_HASH_LEN], tmp, NETOS_LMS_HASH_LEN);
    }

    sig->sig_len = p * NETOS_LMS_HASH_LEN;

    uint32_t r = (1 << h) + priv_key->q;

    for (i = 0; i < h; i ++) {
        uint32_t sibling = r ^ 1u;
        memcpy(&sig->path[i * NETOS_LMS_HASH_LEN],
               lms->T[sibling].t,
               NETOS_LMS_HASH_LEN);
        r = r >> 1;
    }

    priv_key->q ++;

    return NETOS_STATUS_SUCCESS;
}

netos_status_t lms_verify_signature(void *ptr,
                                    struct lms_pub_key *pub_key,
                                    struct lms_signature *sig,
                                    uint8_t *msg,
                                    uint32_t msg_len)
{
    struct lms_context *lms = ptr;
    uint8_t Q[34];
    uint8_t hash_buf[256];
    uint32_t off;
    uint32_t w;
    uint32_t ls;
    uint32_t p;
    uint32_t h;
    netos_status_t ret;

    w = lmots_typecodes[sig->lmots_type - 1].w;
    ls = lmots_typecodes[sig->lmots_type - 1].ls;
    p = lmots_typecodes[sig->lmots_type - 1].p;
    h = lms_typecodes[sig->lms_type - NETOS_LMS_SHA256_M32_H5].h;

    if (sig->q >= (1 << h)) {
        return NETOS_STATUS_CRYPTO_LMS_PRIV_KEY_LEAVES_EXHAUSTED;
    }

    memcpy(hash_buf, pub_key->I, NETOS_LMS_I_LEN);
    off = NETOS_LMS_I_LEN;

    hash_buf[off]       = (sig->q & 0xFF000000) >> 24;
    hash_buf[off + 1]   = (sig->q & 0x00FF0000) >> 16;
    hash_buf[off + 2]   = (sig->q & 0x0000FF00) >> 8;
    hash_buf[off + 3]   = (sig->q & 0x000000FF);
    off += 4;

    hash_buf[off] = (LMS_D_MESG >> 8);
    hash_buf[off + 1] = (LMS_D_MESG & 0xFF);
    off += 2;

    void *hash_ctx;
    hash_ctx = netos_crypto_init_sha256(lms->crypto_ctx);
    if (!hash_ctx) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                     hash_ctx,
                                     hash_buf,
                                     22);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                     hash_ctx,
                                     sig->C,
                                     NETOS_LMS_HASH_LEN);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                     hash_ctx,
                                     msg,
                                     msg_len);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ret = netos_crypto_finish_sha256(lms->crypto_ctx, hash_ctx, Q);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    uint16_t csum = checksum(Q, w, ls);
    Q[32] = (csum >> 8);
    Q[33] = (csum & 0xFF);

    uint32_t i;
    uint32_t j;
    uint32_t W = (1 << w) - 1;

    for (i = 0; i < p; i ++) {
        uint8_t a = lms_coef(Q, i, w);
        uint8_t *tmp;

        tmp = &sig->sig[i * NETOS_LMS_HASH_LEN];

        for (j = a; j < W; j ++) {
            memcpy(hash_buf, pub_key->I, NETOS_LMS_I_LEN);
            off = NETOS_LMS_I_LEN;

            hash_buf[off]       = (sig->q & 0xFF000000) >> 24;
            hash_buf[off + 1]   = (sig->q & 0x00FF0000) >> 16;
            hash_buf[off + 2]   = (sig->q & 0x0000FF00) >> 8;
            hash_buf[off + 3]   = (sig->q & 0x000000FF);
            off += 4;

            hash_buf[off] = (i >> 8);
            hash_buf[off + 1] = (i & 0xFF);
            off += 2;

            hash_buf[off] = j;
            off ++;

            memcpy(hash_buf + off, tmp, NETOS_LMS_HASH_LEN);
            off += NETOS_LMS_HASH_LEN;

            ret = netos_crypto_sha256_sum(lms->crypto_ctx,
                                          hash_buf,
                                          off,
                                          tmp);
            if (ret != NETOS_STATUS_SUCCESS) {
                return ret;
            }
        }
    }

    off = 20; // I + q

    hash_buf[off] = (LMS_D_PBLC >> 8);
    hash_buf[off + 1] = (LMS_D_PBLC & 0xFF);
    off += 2;

    hash_ctx = netos_crypto_init_sha256(lms->crypto_ctx);
    if (!hash_ctx) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                     hash_ctx,
                                     hash_buf,
                                     off);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    uint8_t kc[NETOS_LMS_HASH_LEN];
    uint32_t r;

    for (r = 0; r < p; r ++) {
        ret = netos_crypto_update_sha256(lms->crypto_ctx,
                                         hash_ctx,
                                         &sig->sig[r * NETOS_LMS_HASH_LEN],
                                         NETOS_LMS_HASH_LEN);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }
    }

    ret = netos_crypto_finish_sha256(lms->crypto_ctx, hash_ctx, kc);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    lms_hexdump("kc", kc, NETOS_LMS_HASH_LEN);

    uint32_t node_num = (1 << h) + sig->q;
    uint8_t tmp[NETOS_LMS_HASH_LEN];

    off = 16;
    hash_buf[off]       = (node_num & 0xFF000000) >> 24;
    hash_buf[off + 1]   = (node_num & 0x00FF0000) >> 16;
    hash_buf[off + 2]   = (node_num & 0x0000FF00) >> 8;
    hash_buf[off + 3]   = (node_num & 0x000000FF);
    off += 4;

    hash_buf[off] = (LMS_D_LEAF >> 8);
    hash_buf[off + 1] = (LMS_D_LEAF & 0xFF);
    off += 2;

    memcpy(hash_buf + off, kc, NETOS_LMS_HASH_LEN);
    off += NETOS_LMS_HASH_LEN;

    ret = netos_crypto_sha256_sum(lms->crypto_ctx, hash_buf, off, tmp);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    lms_hexdump("leaf_node_num", tmp, NETOS_LMS_HASH_LEN);

    for (r = 0; r < h; r ++) {
        uint8_t *tree_r = &sig->path[r * NETOS_LMS_HASH_LEN];
        uint32_t parent = node_num >> 1;

        memcpy(hash_buf, pub_key->I, NETOS_LMS_I_LEN);
        off = NETOS_LMS_I_LEN;

        hash_buf[off]       = (parent & 0xFF000000) >> 24;
        hash_buf[off + 1]   = (parent & 0x00FF0000) >> 16;
        hash_buf[off + 2]   = (parent & 0x0000FF00) >> 8;
        hash_buf[off + 3]   = (parent & 0x000000FF);
        off += 4;

        hash_buf[off] = (LMS_D_INTR >> 8);
        hash_buf[off + 1] = (LMS_D_INTR & 0xFF);
        off += 2;

        if (node_num % 2 != 0) {
            memcpy(hash_buf + off, tree_r, NETOS_LMS_HASH_LEN);
            off += NETOS_LMS_HASH_LEN;

            memcpy(hash_buf + off, tmp, NETOS_LMS_HASH_LEN);
            off += NETOS_LMS_HASH_LEN;
        } else {
            memcpy(hash_buf + off, tmp, NETOS_LMS_HASH_LEN);
            off += NETOS_LMS_HASH_LEN;

            memcpy(hash_buf + off, tree_r, NETOS_LMS_HASH_LEN);
            off += NETOS_LMS_HASH_LEN;
        }

        ret = netos_crypto_sha256_sum(lms->crypto_ctx, hash_buf, off, tmp);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }

        node_num = parent;
    }

    lms_hexdump("T[1]", tmp, NETOS_LMS_HASH_LEN);

    return (memcmp(tmp,
                   pub_key->T_1,
                   NETOS_LMS_HASH_LEN) == 0) ?
            NETOS_STATUS_SUCCESS :
            NETOS_STATUS_CRYPTO_LMS_SIGNATURE_VERIFY_FAILURE;
}

