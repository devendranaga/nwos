#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include "crypto_ctx.h"
#include "crypto_intf.h"
#include "crypto_yellow_page.h"
#include "crypto_wolfssl_intf.h"
#include "netos_log.h"

netos_crypto_ctx_t *netos_crypto_ctx_initialize(void)
{
    netos_crypto_ctx_t *crypto_ctx;

    crypto_ctx = calloc(1, sizeof(netos_crypto_ctx_t));
    if (!crypto_ctx) {
        return NULL;
    }

    crypto_ctx->crypto_intf = netos_crypto_intf_get_instance();
    if (!crypto_ctx->crypto_intf) {
        goto end;
    }

    return crypto_ctx;

end:
    if (crypto_ctx) {
        free(crypto_ctx);
    }
    return NULL;
}

void netos_crypto_ctx_deinitialize(netos_crypto_ctx_t *ctx)
{
    if (ctx) {
        free(ctx);
    }
}

void *netos_crypto_init_gmac(netos_crypto_ctx_t *ctx)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->init_gmac == NULL);

    return crypto_intf->init_gmac();
}

netos_status_t netos_crypto_set_gmac_key(netos_crypto_ctx_t *ctx,
                                         void *gmac_ctx,
                                         netos_crypto_key_t *key)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->set_gmac_key == NULL);

    return crypto_intf->set_gmac_key(gmac_ctx, key);
}

netos_status_t netos_crypto_generate_gmac(netos_crypto_ctx_t *ctx,
                                          void *gmac_ctx,
                                          netos_crypto_aes_gmac_params_t *params)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->generate_gmac == NULL);

    return crypto_intf->generate_gmac(gmac_ctx, params);
}

netos_status_t netos_crypto_verify_gmac(netos_crypto_ctx_t *ctx,
                                        void *gmac_ctx,
                                        netos_crypto_aes_gmac_params_t *params)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->verify_gmac == NULL);

    return crypto_intf->verify_gmac(gmac_ctx, params);
}

void netos_crypto_deinit_gmac(netos_crypto_ctx_t *ctx, void *gmac_ctx)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->deinit_gmac == NULL);

    return crypto_intf->deinit_gmac(gmac_ctx);
}

void *netos_crypto_init_gcm(netos_crypto_ctx_t *ctx)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->init_gcm == NULL);

    return crypto_intf->init_gcm();
}

netos_status_t netos_crypto_set_gcm_key(netos_crypto_ctx_t *ctx,
                                        void *gcm_ctx,
                                        netos_crypto_key_t *key)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->set_gcm_key == NULL);

    return crypto_intf->set_gcm_key(gcm_ctx, key);
}

netos_status_t netos_crypto_encrypt_gcm(netos_crypto_ctx_t *ctx,
                                        void *gcm_ctx,
                                        netos_crypto_aes_gcm_params_t *params)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->encrypt_gcm == NULL);

    return crypto_intf->encrypt_gcm(gcm_ctx, params);
}

netos_status_t netos_crypto_decrypt_gcm(netos_crypto_ctx_t *ctx,
                                        void *gcm_ctx,
                                        netos_crypto_aes_gcm_params_t *params)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->decrypt_gcm == NULL);

    return crypto_intf->decrypt_gcm(gcm_ctx, params);
}

void netos_crypto_deinit_gcm(netos_crypto_ctx_t *ctx, void *gcm_ctx)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->deinit_gcm == NULL);

    return crypto_intf->deinit_gcm(gcm_ctx);
}

void *netos_crypto_init_sha256(netos_crypto_ctx_t *ctx)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->init_sha256 == NULL);

    return crypto_intf->init_sha256();
}

netos_status_t netos_crypto_update_sha256(netos_crypto_ctx_t *ctx,
                                          void *hash_ctx,
                                          uint8_t *msg,
                                          uint32_t msg_len)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->update_sha256 == NULL);

    return crypto_intf->update_sha256(hash_ctx, msg, msg_len);
}

netos_status_t netos_crypto_finish_sha256(netos_crypto_ctx_t *ctx, void *hash_ctx, uint8_t *hash)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->finish_sha256 == NULL);

    return crypto_intf->finish_sha256(hash_ctx, hash);
}

netos_status_t netos_crypto_sha256_sum(netos_crypto_ctx_t *ctx, uint8_t *msg, uint32_t msg_len, uint8_t *hash)
{
    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    NETOS_ASSERT(crypto_intf == NULL);
    NETOS_ASSERT(crypto_intf->sha256_sum == NULL);

    return crypto_intf->sha256_sum(msg, msg_len, hash);
}

netos_status_t netos_crypto_sha256_file(netos_crypto_ctx_t *ctx, const char *file, uint8_t *hash)
{
    NETOS_ASSERT(ctx == NULL);
    NETOS_ASSERT(file == NULL);
    NETOS_ASSERT(hash == NULL);

    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    return crypto_intf->sha256_file(file, hash);
}

netos_status_t netos_mka_derive_kek(netos_crypto_ctx_t *ctx,
                                    netos_crypto_key_t *cak,
                                    const uint8_t *ckn,
                                    uint32_t ckn_len,
                                    netos_crypto_key_t *kek)
{
    NETOS_ASSERT(cak == NULL);
    NETOS_ASSERT(ckn == NULL);
    NETOS_ASSERT(ckn_len == 0);
    NETOS_ASSERT(kek == NULL);

    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    return crypto_intf->mka_derive_kek(cak, ckn, ckn_len, kek);
}

netos_status_t netos_mka_derive_ick(netos_crypto_ctx_t *ctx,
                                    netos_crypto_key_t *cak,
                                    const uint8_t *ckn,
                                    uint32_t ckn_len,
                                    netos_crypto_key_t *ick)
{
    NETOS_ASSERT(cak == NULL);
    NETOS_ASSERT(ckn == NULL);
    NETOS_ASSERT(ckn_len == 0);
    NETOS_ASSERT(ick == NULL);

    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    return crypto_intf->mka_derive_ick(cak, ckn, ckn_len, ick);
}

netos_status_t netos_generate_cmac(netos_crypto_ctx_t *ctx,
                                   netos_crypto_key_t *key,
                                   const uint8_t *data,
                                   uint32_t data_len,
                                   uint8_t *cmac)
{
    NETOS_ASSERT(key == NULL);
    NETOS_ASSERT(data == NULL);
    NETOS_ASSERT(data_len == 0);
    NETOS_ASSERT(cmac == NULL);

    const netos_crypto_intf_t *crypto_intf = ctx->crypto_intf;

    return crypto_intf->generate_cmac(key, data, data_len, cmac);
}

