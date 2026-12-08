#ifndef NETOS_CRYPTO_LMS_H
#define NETOS_CRYPTO_LMS_H

#include <stdint.h>
#include "netos_status.h"

#define NETOS_LMOTS_SHA256_N32_W1   1U
#define NETOS_LMOTS_SHA256_N32_W2   2U
#define NETOS_LMOTS_SHA256_N32_W4   3U
#define NETOS_LMOTS_SHA256_N32_W8   4U

#define NETOS_LMS_SHA256_M32_H5     5U
#define NETOS_LMS_SHA256_M32_H10    6U
#define NETOS_LMS_SHA256_M32_H15    7U
#define NETOS_LMS_SHA256_M32_H20    8U
#define NETOS_LMS_SHA256_M32_H25    9U

#define NETOS_LMS_I_LEN             16U
#define NETOS_LMS_SEED_LEN          32U
#define NETOS_LMS_HASH_LEN          32U

#define NETOS_LMS_SIG_LEN_MAX       8516U
#define NETOS_LMS_SIG_PATH_MAX      (25U * NETOS_LMS_HASH_LEN)

/**
 * @brief - Defines a Lms private key.
 */
struct lms_priv_key {
    uint32_t    levels;
    uint32_t    lms_type;
    uint32_t    lmots_type;
    uint8_t     I[NETOS_LMS_I_LEN];
    uint32_t    q;
    uint8_t     seed[NETOS_LMS_SEED_LEN];
};

/**
 * @brief - Defines a Lms public key.
 */
struct lms_pub_key {
    uint32_t    lms_type;
    uint32_t    lmots_type;
    uint8_t     I[NETOS_LMS_I_LEN];
    uint8_t     T_1[NETOS_LMS_HASH_LEN];
};

/**
 * @brief - Defines a Lms signature.
 */
struct lms_signature {
    uint32_t    q;
    uint32_t    lmots_type;
    uint32_t    sig_len;
    uint8_t     C[NETOS_LMS_HASH_LEN];
    uint8_t     sig[NETOS_LMS_SIG_LEN_MAX];
    uint32_t    lms_type;
    uint8_t     path[NETOS_LMS_SIG_PATH_MAX];
};

/**
 * @brief - Initialize Lms context. Both sign and verify requires this.
 *
 * @return valid pointer on success and NULL on failure.
 */
void *netos_lms_init_context();

/**
 * @brief - Generate private key.
 *
 * @param [in] ptr - context pointer.
 * @param [in] I - initial I.
 * @param [in] lms_type - LMS Type.
 * @param [in] lmots_type - LMOTS type.
 * @param [out] priv_key - private key.
 * @param [in] filename - private key filename.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t lms_generate_priv_key(void *ptr,
                                     const uint8_t *I,
                                     uint32_t lms_type,
                                     uint32_t lmots_type,
                                     struct lms_priv_key *priv_key,
                                     const char *filename);

netos_status_t lms_set_priv_key(void *ptr,
                                struct lms_priv_key *priv_key);

netos_status_t lms_generate_pub_key(void *ptr,
                                    struct lms_priv_key *priv_key,
                                    struct lms_pub_key *pub_key);

netos_status_t lms_generate_signature(void *ptr,
                                      struct lms_priv_key *priv_key,
                                      uint8_t *msg,
                                      uint32_t msg_len,
                                      struct lms_signature *sig);

netos_status_t lms_verify_signature(void *ptr,
                                    struct lms_pub_key *pub_key,
                                    struct lms_signature *sig,
                                    uint8_t *msg,
                                    uint32_t msg_len);

void netos_lms_deinit_context(void *ptr);

#endif

