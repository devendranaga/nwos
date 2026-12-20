#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "crypto_intf.h"
#include "crypto_yellow_page.h"
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/cmac.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/misc.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "netos_log.h"

static void *netos_wolfssl_init_gmac(void)
{
    Aes *aes;
    int ret;

    aes = calloc(1, sizeof(Aes));
    if (!aes) {
        return NULL;
    }

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret != 0) {
        goto err;
    }

    return aes;

err:
    free(aes);
    return NULL;
}

static netos_status_t netos_wolfssl_set_gmac_key(void *ctx, netos_crypto_key_t *key)
{
    Aes *aes = ctx;
    int ret;

    NETOS_ASSERT(aes == NULL);

    ret = wc_AesGcmSetKey(aes, key->key, key->key_len);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_KEY_SET_FAILURE;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_wolfssl_generate_gmac(void *ctx, netos_crypto_aes_gmac_params_t *params)
{
    Aes *aes = ctx;
    int ret;

    NETOS_ASSERT(aes == NULL);

    ret = wc_AesGcmEncrypt(aes,
                           NULL,
                           NULL,
                           0,
                           params->iv,
                           NETOS_CRYPTO_IV_LEN_DEFAULT,
                           params->tag,
                           NETOS_CRYPTO_TAG_LEN_DEFAULT,
                           params->aad,
                           params->aad_len);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_GMAC_GEN_FAILURE;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_wolfssl_verify_gmac(void *ctx, netos_crypto_aes_gmac_params_t *params)
{
    Aes *aes = ctx;
    int ret;

    NETOS_ASSERT(aes == NULL);

    ret = wc_AesGcmDecrypt(aes,
                           NULL,
                           NULL,
                           0,
                           params->iv,
                           NETOS_CRYPTO_IV_LEN_DEFAULT,
                           params->tag,
                           NETOS_CRYPTO_TAG_LEN_DEFAULT,
                           params->aad,
                           params->aad_len);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_GMAC_VERIFY_FAILURE;
    }

    return NETOS_STATUS_SUCCESS;
}

static void netos_wolfssl_deinit_gmac(void *ctx)
{
    Aes *aes = ctx;

    if (aes) {
        free(aes);
    }
}

static void *netos_wolfssl_init_gcm(void)
{
    Aes *aes;
    int ret;

    aes = calloc(1, sizeof(Aes));
    if (!aes) {
        return NULL;
    }

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret != 0) {
        free(aes);
        return NULL;
    }

    return aes;
}

static netos_status_t netos_wolfssl_set_gcm_key(void *ctx, netos_crypto_key_t *key)
{
    Aes *aes = ctx;
    int ret;

    NETOS_ASSERT(aes == NULL);

    ret = wc_AesGcmSetKey(aes, key->key, key->key_len);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_KEY_SET_FAILURE;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_wolfssl_encrypt_gcm(void *ctx, netos_crypto_aes_gcm_params_t *params)
{
    Aes *aes = ctx;
    int ret;

    NETOS_ASSERT(aes == NULL);

    ret = wc_AesGcmEncrypt(aes,
                           params->out_msg,
                           params->in_msg,
                           params->in_msg_len,
                           params->iv,
                           NETOS_CRYPTO_IV_LEN_DEFAULT,
                           params->tag,
                           NETOS_CRYPTO_TAG_LEN_DEFAULT,
                           params->aad,
                           params->aad_len);
    if (ret != 0) {
        printf("wolfssl return code %d\n", ret);
        return NETOS_STATUS_CRYPTO_WOLFSSL_GCM_ENCRYPT_FAILURE;
    }

    params->out_msg_len = params->in_msg_len;

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_wolfssl_decrypt_gcm(void *ctx, netos_crypto_aes_gcm_params_t *params)
{
    Aes *aes = ctx;
    int ret;

    NETOS_ASSERT(aes == NULL);

    ret = wc_AesGcmDecrypt(aes,
                           params->out_msg,
                           params->in_msg,
                           params->in_msg_len,
                           params->iv,
                           NETOS_CRYPTO_IV_LEN_DEFAULT,
                           params->tag,
                           NETOS_CRYPTO_TAG_LEN_DEFAULT,
                           params->aad,
                           params->aad_len);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_GCM_DECRYPT_FAILURE;
    }

    params->out_msg_len = params->in_msg_len;

    return NETOS_STATUS_SUCCESS;
}

static void netos_wolfssl_deinit_gcm(void *ctx)
{
    Aes *aes = ctx;

    if (aes) {
        wc_AesFree(aes);
        free(aes);
    }
}

static void *netos_wolfssl_sha256_init(void)
{
    wc_Sha256 *sha_ctx;
    int ret;

    sha_ctx = calloc(1, sizeof(wc_Sha256));
    if (!sha_ctx) {
        return NULL;
    }

    ret = wc_InitSha256(sha_ctx);
    if (ret != 0) {
        goto err;
    }

    return sha_ctx;

err:
    if (sha_ctx) {
        free(sha_ctx);
    }

    return NULL;
}

static netos_status_t netos_wolfssl_sha256_update(void *ctx, uint8_t *msg, uint32_t msg_len)
{
    wc_Sha256 *sha_ctx = ctx;
    int ret;

    ret = wc_Sha256Update(sha_ctx, msg, msg_len);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_HASH_UPDATE_FAILURE;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_wolfssl_sha256_finish(void *ctx, uint8_t *hash)
{
    wc_Sha256 *sha_ctx = ctx;
    int ret;

    NETOS_ASSERT(ctx == NULL);
    NETOS_ASSERT(hash == NULL);

    ret = wc_Sha256Final(sha_ctx, hash);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_HASH_FINAL_FAILURE;
    }

    wc_Sha256Free(sha_ctx);
    free(sha_ctx);

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_wolfssl_sha256_sum(uint8_t *msg, uint32_t msg_len, uint8_t *hash)
{
    wc_Sha256 sha_ctx;
    netos_status_t res = NETOS_STATUS_SUCCESS;
    int ret;

    NETOS_ASSERT(msg == NULL);
    NETOS_ASSERT(hash == NULL);

    memset(&sha_ctx, 0, sizeof(sha_ctx));

    ret = wc_InitSha256(&sha_ctx);
    if (ret != 0) {
        return NETOS_STATUS_CRYPTO_WOLFSSL_HASH_INIT_FAILURE;
    }

    ret = wc_Sha256Update(&sha_ctx, msg, msg_len);
    if (ret != 0) {
        res = NETOS_STATUS_CRYPTO_WOLFSSL_HASH_UPDATE_FAILURE;
        goto err;
    }

    ret = wc_Sha256Final(&sha_ctx, hash);
    if (ret != 0) {
        res = NETOS_STATUS_CRYPTO_WOLFSSL_HASH_FINAL_FAILURE;
        goto err;
    }

    wc_Sha256Free(&sha_ctx);

    return NETOS_STATUS_SUCCESS;

err:
    wc_Sha256Free(&sha_ctx);
    return res;
}

static netos_status_t netos_wolfssl_sha256_file(const char *file, uint8_t *hash)
{
    wc_Sha256 sha_ctx;
    netos_status_t res = NETOS_STATUS_SUCCESS;
    uint8_t buf[2048];
    int fd;
    int ret;

    NETOS_ASSERT(file == NULL);
    NETOS_ASSERT(hash == NULL);

    fd = open(file, O_RDONLY);
    if (fd < 0) {
        return NETOS_STATUS_CRYPTO_FILE_OPEN_FAILURE;
    }

    memset(&sha_ctx, 0, sizeof(sha_ctx));

    ret = wc_InitSha256(&sha_ctx);
    if (ret != 0) {
        close(fd);
        return NETOS_STATUS_CRYPTO_WOLFSSL_HASH_INIT_FAILURE;
    }

    while (1) {
        ret = read(fd, buf, sizeof(buf));
        if (ret < 0) {
            goto err;
        }
        if (ret == 0) {
            break;
        }

        ret = wc_Sha256Update(&sha_ctx, buf, ret);
        if (ret != 0) {
            res = NETOS_STATUS_CRYPTO_WOLFSSL_HASH_UPDATE_FAILURE;
            goto err;
        }
    }

    close(fd);

    ret = wc_Sha256Final(&sha_ctx, hash);
    if (ret != 0) {
        res = NETOS_STATUS_CRYPTO_WOLFSSL_HASH_FINAL_FAILURE;
    } else {
        res = NETOS_STATUS_SUCCESS;
    }

    wc_Sha256Free(&sha_ctx);

    return res;

err:
    close(fd);
    wc_Sha256Free(&sha_ctx);
    return res;
}

#define CRYPTO_MKA_LABEL_LEN    12
#define CRYPTO_MKA_CTX_LEN      16
#define CRYPTO_MKA_KDF_IN_LEN   (2 + CRYPTO_MKA_LABEL_LEN + CRYPTO_MKA_CTX_LEN + 2)

static netos_status_t netos_wolfssl_mka_kdf(netos_crypto_key_t *cak,
                                            const char *label,
                                            const uint8_t *ckn,
                                            uint32_t ckn_len,
                                            netos_crypto_key_t *key)
{
    uint8_t kdf_in[CRYPTO_MKA_KDF_IN_LEN];
    uint8_t block[AES_BLOCK_SIZE];
    word32 block_sz;
    int ret = 0;
    netos_status_t res = NETOS_STATUS_CRYPTO_MKA_KDF_DERIVE_FAILURE;

    // invalidate key lengths
    if ((cak->key_len != key->key_len) ||
        ((cak->key_len != 16) && (cak->key_len != 32))) {
        return NETOS_STATUS_CRYPTO_MKA_INVAL_KEY_LEN;
    }

    // drop if ckn_len is 0
    if (ckn_len == 0) {
        return NETOS_STATUS_CRYPTO_MKA_INVAL_CKN_LEN;
    }

    memset(kdf_in, 0, sizeof(kdf_in));
    memcpy(&kdf_in[1], label, CRYPTO_MKA_LABEL_LEN);
    kdf_in[13] = 0;

    uint32_t ctx_len = (ckn_len < CRYPTO_MKA_CTX_LEN) ? ckn_len : CRYPTO_MKA_CTX_LEN;
    memcpy(&kdf_in[14], ckn, ctx_len);

    uint16_t out_bits = (uint16_t)(key->key_len * 8U);
    kdf_in[30] = (uint8_t)((out_bits >> 8) & 0xFF);
    kdf_in[31] = (uint8_t)(out_bits & 0xFF);
    uint8_t iterations = (uint8_t)(key->key_len / AES_BLOCK_SIZE);

    for (uint8_t i = 1; i <= iterations; i ++) {
        kdf_in[0] = i;
        block_sz = AES_BLOCK_SIZE;

        ret = wc_AesCmacGenerate(block, &block_sz,
                                 kdf_in, sizeof(kdf_in),
                                 cak->key, (word32)cak->key_len);
        if (ret != 0) {
            goto cleanup;
        }

        memcpy(key->key + ((i - 1) * AES_BLOCK_SIZE), block, AES_BLOCK_SIZE);
    }

    res = NETOS_STATUS_SUCCESS;

cleanup:

    memset(kdf_in, 0, CRYPTO_MKA_KDF_IN_LEN);
    memset(block, 0, AES_BLOCK_SIZE);

    return res;
}

static netos_status_t netos_wolfssl_mka_derive_kek(netos_crypto_key_t *cak,
                                                   const uint8_t *ckn,
                                                   uint32_t ckn_len,
                                                   netos_crypto_key_t *kek)
{
    return netos_wolfssl_mka_kdf(cak, "IEEE8021 KEK", ckn, ckn_len, kek);
}

static netos_status_t netos_wolfssl_mka_derive_ick(netos_crypto_key_t *cak,
                                                   const uint8_t *ckn,
                                                   uint32_t ckn_len,
                                                   netos_crypto_key_t *ick)
{
    return netos_wolfssl_mka_kdf(cak, "IEEE8021 ICK", ckn, ckn_len, ick);
}

static netos_status_t netos_wolfssl_generate_cmac(netos_crypto_key_t *key,
                                                  const uint8_t *data,
                                                  uint32_t data_len,
                                                  uint8_t *cmac)
{
    word32 out_size = 16;
    int ret;

    if ((key->key_len != 16) && (key->key_len != 32)) {
        return NETOS_STATUS_CRYPTO_MKA_INVAL_KEY_LEN;
    }

    ret = wc_AesCmacGenerate(cmac, &out_size,
                             data, data_len,
                             key->key, key->key_len);
    if (ret != 0) {
        printf("error %d\n", ret);
        return NETOS_STATUS_CRYPTO_CMAC_GEN_FAILURE;
    }

    return NETOS_STATUS_SUCCESS;
}

// crypto callbacks
static const netos_crypto_intf_t wolfssl_crypto_intf = {
    // GMAC
    .init_gmac      = netos_wolfssl_init_gmac,
    .set_gmac_key   = netos_wolfssl_set_gmac_key,
    .generate_gmac  = netos_wolfssl_generate_gmac,
    .verify_gmac    = netos_wolfssl_verify_gmac,
    .deinit_gmac    = netos_wolfssl_deinit_gmac,

    // GCM
    .init_gcm       = netos_wolfssl_init_gcm,
    .set_gcm_key    = netos_wolfssl_set_gcm_key,
    .encrypt_gcm    = netos_wolfssl_encrypt_gcm,
    .decrypt_gcm    = netos_wolfssl_decrypt_gcm,
    .deinit_gcm     = netos_wolfssl_deinit_gcm,

    // SHA256
    .init_sha256    = netos_wolfssl_sha256_init,
    .update_sha256  = netos_wolfssl_sha256_update,
    .finish_sha256  = netos_wolfssl_sha256_finish,
    .sha256_sum     = netos_wolfssl_sha256_sum,
    .sha256_file    = netos_wolfssl_sha256_file,

    // MKA KDF
    .mka_derive_kek = netos_wolfssl_mka_derive_kek,
    .mka_derive_ick = netos_wolfssl_mka_derive_ick,

    // CMAC
    .generate_cmac  = netos_wolfssl_generate_cmac,
};

const netos_crypto_intf_t *netos_crypto_intf_get_instance(void)
{
    return &wolfssl_crypto_intf;
}

