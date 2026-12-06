#ifndef NETOS_CRYPTO_LMS_H
#define NETOS_CRYPTO_LMS_H

#define NETOS_LMOTS_SHA256_N32_W1   1
#define NETOS_LMOTS_SHA256_N32_W2   2
#define NETOS_LMOTS_SHA256_N32_W4   3
#define NETOS_LMOTS_SHA256_N32_W8   4

#define NETOS_LMS_SHA256_M32_H5     1
#define NETOS_LMS_SHA256_M32_H10    2
#define NETOS_LMS_SHA256_M32_H15    3
#define NETOS_LMS_SHA256_M32_H20    4
#define NETOS_LMS_SHA256_M32_H25    5

#define NETOS_LMS_I_LEN             16u
#define NETOS_LMS_SEED_LEN          32u
#define NETOS_LMS_HASH_LEN          32u

#define NETOS_LMS_SIG_LEN_MAX       8516
#define NETOS_LMS_SIG_PATH_MAX      (25 * NETOS_LMS_HASH_LEN)

struct lms_priv_key {
    uint32_t levels;
    uint32_t lms_type;
    uint32_t lmots_type;
    uint8_t I[NETOS_LMS_I_LEN];
    uint32_t q;
    uint8_t seed[NETOS_LMS_SEED_LEN];
};

struct lms_pub_key {
    uint32_t lms_type;
    uint32_t lmots_type;
    uint8_t I[NETOS_LMS_I_LEN];
    uint8_t T_1[NETOS_LMS_HASH_LEN];
};

struct lms_signature {
    uint32_t q;
    uint32_t lmots_type;
    uint8_t C[NETOS_LMS_HASH_LEN];
    uint8_t sig[NETOS_LMS_SIG_LEN_MAX];
    uint32_t lms_type;
    uint8_t path[NETOS_LMS_SIG_PATH_MAX];
};

void *netos_lms_init_context();

netos_status_t lms_generate_priv_key(void *ptr,
                                     uint8_t *I,
                                     uint32_t lms_type,
                                     uint32_t lmots_type,
                                     struct lms_priv_key *priv_key);

netos_status_t lms_set_priv_key(void *ptr, struct lms_priv_key *priv_key);

netos_status_t lms_generate_pub_key(void *ptr, struct lms_priv_key *priv_key, struct lms_pub_key *pub_key);

netos_status_t lms_generate_signature(void *ptr, struct lms_priv_key *priv_key, uint8_t *msg, uint32_t msg_len, struct lms_signature *sig);

netos_status_t lms_verify_signature(void *ptr,
                                    struct lms_pub_key *pub_key,
                                    struct lms_signature *sig,
                                    uint8_t *msg,
                                    uint32_t msg_len);

#endif

