#ifndef NETOS_CRYPTO_YELLOW_PAGE_H
#define NETOS_CRYPTO_YELLOW_PAGE_H

#include "crypto_intf.h"

/**
 * @brief - Defines crypto interface.
 *
 * Every crypto layer that is written must implement these callback interface and
 * expose this structure to the netos_crypto_intf_get_instance.
 */
typedef struct {
    // GMAC params
    void            *(*init_gmac)(void);
    netos_status_t  (*set_gmac_key)(void *ctx, netos_crypto_key_t *key);
    netos_status_t  (*generate_gmac)(void *ctx, netos_crypto_aes_gmac_params_t *params);
    netos_status_t  (*verify_gmac)(void *ctx, netos_crypto_aes_gmac_params_t *params);
    void            (*deinit_gmac)(void *ctx);

    // GCM params
    void            *(*init_gcm)(void);
    netos_status_t  (*set_gcm_key)(void *ctx, netos_crypto_key_t *key);
    netos_status_t  (*encrypt_gcm)(void *ctx, netos_crypto_aes_gcm_params_t *params);
    netos_status_t  (*decrypt_gcm)(void *ctx, netos_crypto_aes_gcm_params_t *params);
    void            (*deinit_gcm)(void *ctx);

    // hash params
    void            *(*init_sha256)(void);
    netos_status_t  (*update_sha256)(void *ctx, uint8_t *msg, uint32_t msg_len);
    netos_status_t  (*finish_sha256)(void *ctx, uint8_t *hash);
    netos_status_t  (*sha256_sum)(uint8_t *msg, uint32_t msg_len, uint8_t *hash);
    netos_status_t  (*sha256_file)(const char *file, uint8_t *hash);

    // mka params
    netos_status_t  (*mka_derive_kek)(netos_crypto_key_t *cak,
                                      const uint8_t *ckn, uint32_t ckn_len,
                                      netos_crypto_key_t *kek);
    netos_status_t  (*mka_derive_ick)(netos_crypto_key_t *cak,
                                      const uint8_t *ckn, uint32_t ckn_len,
                                      netos_crypto_key_t *ick);

    // cmac params
    netos_status_t  (*generate_cmac)(netos_crypto_key_t *key,
                                     const uint8_t *data, uint32_t data_len,
                                     uint8_t *cmac);
} netos_crypto_intf_t;

#endif

