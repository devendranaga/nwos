#ifndef NETOS_CRYPTO_CTX_H
#define NETOS_CRYPTO_CTX_H

#if defined(__cplusplus)
extern "C" {
#endif

#include <stdint.h>
#include "crypto_intf.h"

typedef struct {
    const void *crypto_intf;
} netos_crypto_ctx_t;

/**
 * @brief - initialize the crypto context and return it.
 *
 * @return returns crypto context pointer.
 */
netos_crypto_ctx_t *netos_crypto_ctx_initialize(void);

/**
 * @brief - deinitialize the crypto context.
 *
 * @param [in] ctx - crypto context.
 */
void netos_crypto_ctx_deinitialize(netos_crypto_ctx_t *ctx);

/**
 * @brief - initialize the GMAC context to operate on GMAC.
 *
 * @param [in] ctx - crypto context.
 *
 * @return returns gmac_ctx on success and NULL pointer on failure.
 */
void *netos_crypto_init_gmac(netos_crypto_ctx_t *ctx);

/**
 * @brief - Set the GMAC keys.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gmac_ctx - GMAC context.
 * @param [in] key - Crypto key.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t
netos_crypto_set_gmac_key(netos_crypto_ctx_t *ctx,
                          void *gmac_ctx,
                          netos_crypto_key_t *key);

/**
 * @brief - Generate the GMAC.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gmac_ctx - GMAC context.
 * @param [in] params - GMAC params.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t
netos_crypto_generate_gmac(netos_crypto_ctx_t *ctx,
                           void *gmac_ctx,
                           netos_crypto_aes_gmac_params_t *params);

/**
 * @brief - Verify the GMAC.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gmac_ctx - GMAC context.
 * @param [in] params - GMAC params.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t
netos_crypto_verify_gmac(netos_crypto_ctx_t *ctx,
                         void *gmac_ctx,
                         netos_crypto_aes_gmac_params_t *params);

/**
 * @brief - Deinit the GMAC.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gmac_ctx - GMAC context.
 */
void netos_crypto_deinit_gmac(netos_crypto_ctx_t *ctx, void *gmac_ctx);

/**
 * @brief - Initializes the GCM.
 *
 * @param [in] ctx - crypto context.
 *
 * @return Returns the gcm crypto context on success and NULL on failure.
 */
void *netos_crypto_init_gcm(netos_crypto_ctx_t *ctx);

/**
 * @brief - Set the GCM key.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gcm_ctx - GCM context.
 * @param [in] key - crypto key.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_crypto_set_gcm_key(netos_crypto_ctx_t *ctx, void *gcm_ctx, netos_crypto_key_t *key);

/**
 * @brief - Encrypt the content using GCM.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gcm_ctx - GCM context.
 * @param [in] params - GCM params.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_crypto_encrypt_gcm(netos_crypto_ctx_t *ctx, void *gcm_ctx, netos_crypto_aes_gcm_params_t *params);

/**
 * @brief - Decrypt the content using GCM.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gcm_ctx - GCM context.
 * @param [in] params - GCM params.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_crypto_decrypt_gcm(netos_crypto_ctx_t *ctx, void *gcm_ctx, netos_crypto_aes_gcm_params_t *params);

/**
 * @brief - Deinit the GCM.
 *
 * @param [in] ctx - crypto context.
 * @param [in] gcm_ctx - GCM context.
 */
void netos_crypto_deinit_gcm(netos_crypto_ctx_t *ctx, void *gcm_ctx);

/**
 * @brief - Init the sha256.
 *
 * @param [in] ctx - crypto context.
 *
 * @return valid pointer on success and NULL pointer on failure.
 */
void *netos_crypto_init_sha256(netos_crypto_ctx_t *ctx);

/**
 * @brief - Update the sha256.
 *
 * @param [in] ctx - crypto context.
 * @param [in] hash_ctx - hash context.
 * @param [in] msg - message.
 * @param [in] msg_len - message length.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_crypto_update_sha256(netos_crypto_ctx_t *ctx,
                                          void *hash_ctx,
                                          uint8_t *msg,
                                          uint32_t msg_len);

/**
 * @brief - Finalize the sha256.
 *
 * @param [in] ctx - crypto context.
 * @param [in] hash_ctx - hash context.
 * @param [out] hash - hash value.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_crypto_finish_sha256(netos_crypto_ctx_t *ctx, void *hash_ctx, uint8_t *hash);

/**
 * @brief - Generate the full sha256 sum.
 *
 * @param [in] ctx - crypto context.
 * @param [in] msg - message.
 * @param [in] msg_len - message length.
 * @param [out] hash - hash value.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_crypto_sha256_sum(netos_crypto_ctx_t *ctx, uint8_t *msg, uint32_t msg_len, uint8_t *hash);

/**
 * @brief - Generate the sha256 hash of a file.
 *
 * @param [in] ctx - crypto context.
 * @param [in] file - input file.
 * @param [out] hash - hash value.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_crypto_sha256_file(netos_crypto_ctx_t *ctx, const char *file, uint8_t *hash);

netos_status_t netos_mka_derive_kek(netos_crypto_ctx_t *ctx,
                                    netos_crypto_key_t *cak,
                                    const uint8_t *ckn,
                                    uint32_t ckn_len,
                                    netos_crypto_key_t *kek);

netos_status_t netos_mka_derive_ick(netos_crypto_ctx_t *ctx,
                                    netos_crypto_key_t *cak,
                                    const uint8_t *ckn,
                                    uint32_t ckn_len,
                                    netos_crypto_key_t *ick);

netos_status_t netos_generate_cmac(netos_crypto_ctx_t *ctx,
                                   netos_crypto_key_t *key,
                                   const uint8_t *data,
                                   uint32_t data_len,
                                   uint8_t *cmac);

#if defined(__cplusplus)
}
#endif

#endif

