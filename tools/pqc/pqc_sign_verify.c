#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <getopt.h>
#include "lms.h"
#include "crypto_ctx.h"
#include "netos_log.h"

struct lms_cmd_opt {
    char        *sign_file;
    char        *verify_file;
    char        *I;
    uint32_t    lmots_type;
    uint32_t    lms_type;
    uint32_t    q;
};

static struct lms_priv_key priv_key;

static void usage(const char *progname)
{
    NETOS_PRINT_STD_ERROR_COLOR("%s generate private key, public key, signatures and verification\n", progname);
    NETOS_PRINT_STD_GREEN_COLOR("\t -s sign_file <input file>\n"
                    "\t -v verify_file <input file>\n"
                    "\t -o LMOTS Type \n"
                    "\t -l LMS Type \n"
                    "\t -q leaf counter \n"
                    "\t -I 16 hex digits (32 ascii) \n");
    NETOS_PRINT_STD_GREEN_COLOR("\t LMOTS Type:\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t N32_W1 - 1\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t N32_W2 - 2\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t N32_W4 - 3\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t N32_W8 - 4\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t LMS Type:\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t M32_H5  - 5\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t M32_H10 - 6\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t M32_H15 - 7\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t M32_H20 - 8\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t\t M32_H25 - 9\n");
}

static void lms_op(struct lms_cmd_opt *opt)
{
    void *ctx;
    uint32_t i;
    uint8_t seed[] = {
        0x55, 0x8b, 0x89, 0x66, 0xc4, 0x8a, 0xe9, 0xcb,
        0x89, 0x8b, 0x42, 0x3c, 0x83, 0x44, 0x3a, 0xae,
        0x01, 0x4a, 0x72, 0xf1, 0xb1, 0xab, 0x5c, 0xc8,
        0x5c, 0xf1, 0xd8, 0x92, 0x90, 0x3b, 0x54, 0x39
    };
    uint8_t hash[NETOS_LMS_HASH_LEN];
    netos_status_t ret;
    void *crypto_ctx;

    crypto_ctx = netos_crypto_ctx_initialize();
    if (!crypto_ctx) {
        NETOS_PRINT_STD_ERROR_COLOR("failed to initialize crypto_ctx\n");
        return;
    }

    ret = netos_crypto_sha256_file(crypto_ctx, opt->sign_file, hash);
    if (ret != NETOS_STATUS_SUCCESS) {
        NETOS_PRINT_STD_ERROR_COLOR("failed to calculate hash for %s\n",
                                    opt->sign_file);
        free(crypto_ctx);
        return;
    }

    netos_crypto_ctx_deinitialize(crypto_ctx);

    int count = 0;
    int i_len = strlen(opt->I);

    if (i_len != 32) {
        NETOS_PRINT_STD_ERROR_COLOR("invalid length <%d> must be 16 byte hex digits\n",
                                    i_len);
        return;
    }

    // retrieve I
    for (i = 0; i < 16; i ++) {
        count += sscanf(opt->I + 2 * i, "%2hhx", &priv_key.I[i]);
    }
    if (count != 16) {
        NETOS_PRINT_STD_ERROR_COLOR("invalid value of I (must be 16)\n");
        return;
    }

    memcpy(priv_key.seed, seed, sizeof(seed));

    ctx = netos_lms_init_context();
    if (!ctx) {
        return;
    }

    ret = lms_set_priv_key(ctx, &priv_key);
    if (ret != NETOS_STATUS_SUCCESS) {
        return;
    }

    uint32_t j;
    struct lms_pub_key pub_key;
    struct lms_signature sig;

    ret = lms_generate_pub_key(ctx, &priv_key, &pub_key);
    if (ret != NETOS_STATUS_SUCCESS) {
        return;
    }

    NETOS_PRINT_STD_GREEN_COLOR("\"Public Key\":\n");
    NETOS_PRINT_STD_GREEN_COLOR("{\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t \"LMS Type\": \"0x%08x\",\n", pub_key.lms_type);
    NETOS_PRINT_STD_GREEN_COLOR("\t \"LMOTS Type\": \"0x%08x\",\n", pub_key.lmots_type);
    NETOS_PRINT_STD_GREEN_COLOR("\t \"I\": \"");
    for (i = 0; i < NETOS_LMS_I_LEN; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR("%02x", pub_key.I[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR("\",\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t \"T_1\": \"");
    for (i = 0; i < NETOS_LMS_HASH_LEN; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR("%02x", pub_key.T_1[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR("\"\n");
    NETOS_PRINT_STD_GREEN_COLOR("}\n");

    ret = lms_generate_signature(ctx, &priv_key, hash, NETOS_LMS_HASH_LEN, &sig);
    if (ret != NETOS_STATUS_SUCCESS) {
        return;
    }

    NETOS_PRINT_STD_GREEN_COLOR("\"signature\":\n");
    NETOS_PRINT_STD_GREEN_COLOR("{\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t \"q\": \"0x%08x\",\n", sig.q);
    NETOS_PRINT_STD_GREEN_COLOR("\t \"LMOTS Type\": \"0x%08x\",\n", sig.lmots_type);
    NETOS_PRINT_STD_GREEN_COLOR("\t \"C\": \"");
    for (i = 0; i < 32; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR("%02x", sig.C[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR("\",\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t \"signature\": \"");
    for (i = 0; i < sig.sig_len; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR("%02x",sig.sig[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR("\",\n");
    NETOS_PRINT_STD_GREEN_COLOR("\t \"LMS Type\": \"0x%08x\",\n", sig.lms_type);

    uint32_t h = 0;
    switch (sig.lms_type) {
        case NETOS_LMS_SHA256_M32_H5:
            h = 5;
        break;
        case NETOS_LMS_SHA256_M32_H10:
            h = 10;
        break;
        case NETOS_LMS_SHA256_M32_H15:
            h = 15;
        break;
        case NETOS_LMS_SHA256_M32_H20:
            h = 20;
        break;
        case NETOS_LMS_SHA256_M32_H25:
            h = 25;
        break;
    }

    for (i = 0; i < h; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR("\t \"Path[%d]\":  \"", i);
        for (j = 0; j < 32; j ++) {
            NETOS_PRINT_STD_GREEN_COLOR("%02x", sig.path[j + (i * 32)]);
        }
        if (i == h - 1) {
            NETOS_PRINT_STD_GREEN_COLOR("\"\n");
        } else {
            NETOS_PRINT_STD_GREEN_COLOR("\",\n");
        }
    }
    NETOS_PRINT_STD_GREEN_COLOR("}\n");

    netos_lms_deinit_context(ctx);

    if (opt->sign_file) {
        free(opt->sign_file);
    }
    if (opt->verify_file) {
        free(opt->verify_file);
    }
    if (opt->I) {
        free(opt->I);
    }
}

static int lms_parse_cmdargs(int argc, char **argv, struct lms_cmd_opt *opt)
{
    int ret;

    opt->sign_file      = NULL;
    opt->verify_file    = NULL;
    opt->I              = NULL;
    opt->lmots_type     = 0;
    opt->lms_type       = 0;
    opt->q              = 0;

    if (argc == 1) {
        usage(argv[0]);
        return -1;
    }

    while ((ret = getopt(argc, argv, "s:v:o:l:q:I:")) != -1) {
        switch (ret) {
            case 's':
                opt->sign_file = strdup(optarg);
            break;
            case 'v':
                opt->verify_file = strdup(optarg);
            break;
            case 'o':
                opt->lmots_type = atoi(optarg);
                if ((opt->lmots_type < NETOS_LMOTS_SHA256_N32_W1) ||
                    (opt->lmots_type > NETOS_LMOTS_SHA256_N32_W8)) {
                    NETOS_PRINT_STD_GREEN_COLOR("invalid LMOTS Type\n");
                    usage(argv[0]);
                    return -1;
                }
                priv_key.lmots_type = opt->lmots_type;
            break;
            case 'l':
                opt->lms_type = atoi(optarg);
                if ((opt->lms_type < NETOS_LMS_SHA256_M32_H5) ||
                    (opt->lms_type > NETOS_LMS_SHA256_M32_H25)) {
                    NETOS_PRINT_STD_GREEN_COLOR("invalid LMS Type\n");
                    usage(argv[0]);
                    return -1;
                }
                priv_key.lms_type = opt->lms_type;
            break;
            case 'q':
                opt->q = atoi(optarg);
                priv_key.q = opt->q;
            break;
            case 'I':
                opt->I = strdup(optarg);
            break;
            default:
                usage(argv[0]);
                return -1;
        }
    }

    if (!opt->sign_file) {
        NETOS_PRINT_STD_GREEN_COLOR("there's no file to sign\n");
        usage(argv[0]);
        return -1;
    }

    if (!opt->I) {
        NETOS_PRINT_STD_GREEN_COLOR("initial I value not entered\n");
        usage(argv[0]);
        return -1;
    }

    return 0;
}

int main(int argc, char **argv)
{
    struct lms_cmd_opt opt;
    int ret;

    ret = lms_parse_cmdargs(argc, argv, &opt);
    if (ret != 0) {
        return -1;
    }

    lms_op(&opt);

    return 0;
}

