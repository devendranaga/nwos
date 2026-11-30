#include <stdio.h>
#include <stdint.h>
#include "netos_status.h"

#define NETOS_LMS_I_LEN             16u
#define NETOS_LMS_SEED_LEN          32u

struct lms_priv_key {
    uint32_t levels;
    uint32_t lms_type;
    uint32_t lmots_type;
    uint32_t I[NETOS_LMS_I_LEN];
    uint32_t q;
    uint32_t seed[NETOS_LMS_SEED_LEN];
};

struct lms_context {
    struct lms_priv_key priv_key;
};

netos_status_t lms_generate_priv_key(const char *filename)
{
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

