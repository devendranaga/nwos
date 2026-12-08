#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <getopt.h>
#include "lms.h"
#include "crypto_ctx.h"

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
    fprintf(stderr, "%s generate private key, public key, signatures and verification\n", progname);
    fprintf(stderr, "\t -s sign_file <input file>\n"
                    "\t -v verify_file <input file>\n"
                    "\t -o LMOTS Type \n"
                    "\t -l LMS Type \n"
                    "\t -q leaf counter \n"
                    "\t -I 16 hex digits (32 ascii) \n");
    fprintf(stderr, "\t LMOTS Type:\n");
    fprintf(stderr, "\t\t N32_W1 - 1\n");
    fprintf(stderr, "\t\t N32_W2 - 2\n");
    fprintf(stderr, "\t\t N32_W4 - 3\n");
    fprintf(stderr, "\t\t N32_W8 - 4\n");
    fprintf(stderr, "\t LMS Type:\n");
    fprintf(stderr, "\t\t M32_H5  - 5\n");
    fprintf(stderr, "\t\t M32_H10 - 6\n");
    fprintf(stderr, "\t\t M32_H15 - 7\n");
    fprintf(stderr, "\t\t M32_H20 - 8\n");
    fprintf(stderr, "\t\t M32_H25 - 9\n");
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
        return;
    }

    ret = netos_crypto_sha256_file(crypto_ctx, opt->sign_file, hash);
    if (ret != NETOS_STATUS_SUCCESS) {
        return;
    }

    netos_crypto_ctx_deinitialize(crypto_ctx);

    // retrieve I
    for (i = 0; i < 16; i ++) {
        sscanf(opt->I + 2 * i, "%2hhx", &priv_key.I[i]);
    }

    memcpy(priv_key.seed, seed, sizeof(seed));

    ctx = netos_lms_init_context();
    if (!ctx) {
        return;
    }

    printf("lmots type %d lmstype %d\n", priv_key.lmots_type, priv_key.lms_type);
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

    fprintf(stderr, "\"Public Key\":\n");
    fprintf(stderr, "{\n");
    fprintf(stderr, "\t \"LMS Type\": \"0x%08x\",\n", pub_key.lms_type);
    fprintf(stderr, "\t \"LMOTS Type\": \"0x%08x\",\n", pub_key.lmots_type);
    fprintf(stderr, "\t \"I\": \"");
    for (i = 0; i < NETOS_LMS_I_LEN; i ++) {
        fprintf(stderr, "%02x", pub_key.I[i]);
    }
    fprintf(stderr, "\",\n");
    fprintf(stderr, "\t \"T_1\": \"");
    for (i = 0; i < NETOS_LMS_HASH_LEN; i ++) {
        fprintf(stderr, "%02x", pub_key.T_1[i]);
    }
    fprintf(stderr, "\"\n");
    fprintf(stderr, "}\n");

    ret = lms_generate_signature(ctx, &priv_key, hash, NETOS_LMS_HASH_LEN, &sig);
    if (ret != NETOS_STATUS_SUCCESS) {
        return;
    }

    fprintf(stderr, "\"signature\":\n");
    fprintf(stderr, "{\n");
    fprintf(stderr, "\t \"q\": \"0x%08x\",\n", sig.q);
    fprintf(stderr, "\t \"LMOTS Type\": \"0x%08x\",\n", sig.lmots_type);
    fprintf(stderr, "\t \"C\": \"");
    for (i = 0; i < 32; i ++) {
        fprintf(stderr, "%02x", sig.C[i]);
    }
    fprintf(stderr, "\",\n");
    fprintf(stderr, "\t \"signature\": \"");
    for (i = 0; i < sig.sig_len; i ++) {
        fprintf(stderr, "%02x",sig.sig[i]);
    }
    fprintf(stderr, "\",\n");
    fprintf(stderr, "\t \"LMS Type\": \"0x%08x\",\n", sig.lms_type);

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
        fprintf(stderr, "\t \"Path[%d]\":  \"", i);
        for (j = 0; j < 32; j ++) {
            fprintf(stderr, "%02x", sig.path[j + (i * 32)]);
        }
        if (i == h - 1) {
            fprintf(stderr, "\"\n");
        } else {
            fprintf(stderr, "\",\n");
        }
    }
    fprintf(stderr, "}\n");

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
                    fprintf(stderr, "invalid LMOTS Type\n");
                    usage(argv[0]);
                    return -1;
                }
                priv_key.lmots_type = opt->lmots_type;
            break;
            case 'l':
                opt->lms_type = atoi(optarg);
                if ((opt->lms_type < NETOS_LMS_SHA256_M32_H5) ||
                    (opt->lms_type > NETOS_LMS_SHA256_M32_H25)) {
                    fprintf(stderr, "invalid LMS Type\n");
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
        fprintf(stderr, "there's no file to sign\n");
        usage(argv[0]);
        return -1;
    }

    if (!opt->I) {
        fprintf(stderr, "initial I value not entered\n");
        usage(argv[0]);
        return -1;
    }

    lms_op(opt);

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
}

