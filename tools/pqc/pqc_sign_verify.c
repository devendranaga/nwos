#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <getopt.h>
#include "lms.h"
#include "crypto_rng.h"
#include "crypto_ctx.h"
#include "mem_ops.h"
#include "netos_log.h"

struct lms_cmd_opt {
    char        *sign_file;
    char        *verify_file;
    char        *output_file;
    char        *priv_key;
    bool        gen_priv_key;
    uint32_t    lmots_type;
    uint32_t    lms_type;
};

static void usage(const char *progname)
{
    NETOS_PRINT_STD_ERROR_COLOR("%s generate private key, public key, signatures and verification\n", progname);
    NETOS_PRINT_STD_GREEN_COLOR("\t -s sign_file <input file>\n"
                    "\t    after signing the priv_key leaf gets updated automatically\n"
                    "\t -v verify_file <input file>\n"
                    "\t -f output json file (if not given, \n"
                    "\t\t\t      the signature and public keys are written to stdout)\n"
                    "\t -p private key file\n"
                    "\t -g generate private key in the -p argument\n"
                    "\t -o LMOTS Type\n"
                    "\t -t LMS Type\n");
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

static void put_u32(uint8_t *priv_key, uint32_t v)
{
    priv_key[0] = (v & 0xFF000000) >> 24;
    priv_key[1] = (v & 0x00FF0000) >> 16;
    priv_key[2] = (v & 0x0000FF00) >> 8;
    priv_key[3] = (v & 0x000000FF);
}

static void update_priv_key(struct lms_priv_key *priv_key,
                            struct lms_cmd_opt *opt)
{
    uint8_t buf[64];

    memset(buf, 0, sizeof(buf));
    put_u32(&buf[0], priv_key->levels);
    put_u32(&buf[4], priv_key->lms_type);
    put_u32(&buf[8], priv_key->lmots_type);
    memcpy(&buf[12], priv_key->I, NETOS_LMS_I_LEN);
    put_u32(&buf[28], priv_key->q);
    memcpy(&buf[32], priv_key->seed, NETOS_LMS_SEED_LEN);

    FILE *fp;

    fp = fopen(opt->priv_key, "wb");
    if (!fp) {
        NETOS_PRINT_STD_ERROR_COLOR("failed to write back priv key\n");
        return;
    }

    fwrite(buf, sizeof(buf), 1, fp);
    fflush(fp);
    fclose(fp);

    NETOS_PRINT_STD_GREEN_COLOR("successfully updated priv_key leaf to %d\n", priv_key->q);
}

static void generate_priv_key(void *crypto_ctx, struct lms_cmd_opt *opt)
{
    void *rng;
    FILE *fp;
    uint8_t priv_key[64];

    rng = netos_crypto_rng_init();
    if (!rng) {
        NETOS_PRINT_STD_ERROR_COLOR("cannot initialize the rng\n");
        return;
    }

    memset(&priv_key, 0, sizeof(priv_key));
    put_u32(&priv_key[4], opt->lms_type);
    put_u32(&priv_key[8], opt->lmots_type);

    netos_crypto_rng_read(rng, &priv_key[12], NETOS_LMS_I_LEN);
    netos_crypto_rng_read(rng, &priv_key[32], NETOS_LMS_HASH_LEN);

    fp = fopen(opt->priv_key, "wb");
    if (!fp) {
        NETOS_PRINT_STD_ERROR_COLOR("failed to open the priv_key file %s\n", opt->priv_key);
        netos_crypto_rng_deinit(rng);
        return;
    }

    fwrite(priv_key, 64, 1, fp);
    fflush(fp);
    fclose(fp);

    netos_crypto_rng_deinit(rng);
    NETOS_PRINT_STD_GREEN_COLOR("written priv_key to %s\n", opt->priv_key);
}

static uint32_t get_u32(const uint8_t *buf)
{
    return (buf[0] << 24)     |
           (buf[1] << 16) |
           (buf[2] << 8)  |
           (buf[3]);
}

static netos_status_t load_priv_key(struct lms_priv_key *priv_key,
                                    struct lms_cmd_opt *opt)
{
    FILE *fp;
    uint8_t buf[64];
    size_t len;

    fp = fopen(opt->priv_key, "rb");
    if (!fp) {
        NETOS_PRINT_STD_ERROR_COLOR("failed to open private key\n");
        return NETOS_STATUS_CRYPTO_FILE_OPEN_FAILURE;
    }

    len = fread(buf, sizeof(buf), 1, fp);
    if (len != 1) {
        NETOS_PRINT_STD_ERROR_COLOR("invalid priv_key length\n");
        fclose(fp);
        return NETOS_STATUS_CRYPTO_FILE_OPEN_FAILURE;
    }
    fclose(fp);

    priv_key->levels        = get_u32(&buf[0]);
    priv_key->lms_type      = get_u32(&buf[4]);
    priv_key->lmots_type    = get_u32(&buf[8]);
    memcpy(priv_key->I, &buf[12], NETOS_LMS_I_LEN);
    priv_key->q             = get_u32(&buf[28]);
    memcpy(priv_key->seed, &buf[32], NETOS_LMS_HASH_LEN);

    return NETOS_STATUS_SUCCESS;
}

static void lms_op(struct lms_cmd_opt *opt)
{
    struct lms_priv_key priv_key;
    void *ctx;
    uint32_t i;
    uint8_t hash[NETOS_LMS_HASH_LEN];
    netos_status_t ret;
    void *crypto_ctx;

    crypto_ctx = netos_crypto_ctx_initialize();
    if (!crypto_ctx) {
        NETOS_PRINT_STD_ERROR_COLOR("failed to initialize crypto_ctx\n");
        return;
    }

    if (opt->gen_priv_key) {
        generate_priv_key(crypto_ctx, opt);
        return;
    } else {
        ret = load_priv_key(&priv_key, opt);
        if (ret != NETOS_STATUS_SUCCESS) {
            return;
        }
    }

    ret = netos_crypto_sha256_file(crypto_ctx, opt->sign_file, hash);
    if (ret != NETOS_STATUS_SUCCESS) {
        NETOS_PRINT_STD_ERROR_COLOR("failed to calculate hash for %s\n",
                                    opt->sign_file);
        free(crypto_ctx);
        return;
    }

    netos_crypto_ctx_deinitialize(crypto_ctx);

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

    FILE *fp = stderr;

    if (opt->output_file) {
        fp = fopen(opt->output_file, "w");
        if (!fp) {
            NETOS_PRINT_STD_ERROR_COLOR("cannot open %s\n", opt->output_file);
            return;
        }
    }

    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\"Public Key\":\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "{\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"LMS Type\": \"0x%08x\",\n", pub_key.lms_type);
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"LMOTS Type\": \"0x%08x\",\n", pub_key.lmots_type);
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"I\": \"");
    for (i = 0; i < NETOS_LMS_I_LEN; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "%02x", pub_key.I[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\",\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"T_1\": \"");
    for (i = 0; i < NETOS_LMS_HASH_LEN; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "%02x", pub_key.T_1[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\"\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "}\n");

    ret = lms_generate_signature(ctx, &priv_key, hash, NETOS_LMS_HASH_LEN, &sig);
    if (ret != NETOS_STATUS_SUCCESS) {
        NETOS_PRINT_STD_ERROR_COLOR("cannot generate signature\n");
        return;
    }

    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\"signature\":\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "{\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"q\": \"0x%08x\",\n", sig.q);
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"LMOTS Type\": \"0x%08x\",\n", sig.lmots_type);
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"C\": \"");
    for (i = 0; i < 32; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "%02x", sig.C[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\",\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"signature\": \"");
    for (i = 0; i < sig.sig_len; i ++) {
        NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "%02x",sig.sig[i]);
    }
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\",\n");
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"LMS Type\": \"0x%08x\",\n", sig.lms_type);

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
        NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\t \"Path[%d]\":  \"", i);
        for (j = 0; j < 32; j ++) {
            NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "%02x", sig.path[j + (i * 32)]);
        }
        if (i == h - 1) {
            NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\"\n");
        } else {
            NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "\",\n");
        }
    }
    NETOS_PRINT_STD_GREEN_COLOR_FP(fp, "}\n");

    if (opt->output_file) {
        fflush(fp);
        fclose(fp);
        NETOS_PRINT_STD_GREEN_COLOR("file %s has been written with public key"
                                    " and the signature\n",
                                    opt->output_file);
    }

    netos_lms_deinit_context(ctx);

    if (opt->sign_file) {
        free(opt->sign_file);
    }
    if (opt->verify_file) {
        free(opt->verify_file);
    }
    if (opt->output_file) {
        free(opt->output_file);
    }
    if (opt->priv_key) {
        update_priv_key(&priv_key, opt);
        free(opt->priv_key);
    }
}

static int lms_parse_cmdargs(int argc, char **argv, struct lms_cmd_opt *opt)
{
    int ret;

    opt->sign_file      = NULL;
    opt->verify_file    = NULL;
    opt->output_file    = NULL;
    opt->priv_key       = NULL;
    opt->gen_priv_key   = false;
    opt->lmots_type     = 0;
    opt->lms_type       = 0;

    if (argc == 1) {
        usage(argv[0]);
        return -1;
    }

    while ((ret = getopt(argc, argv, "s:v:f:p:go:t:")) != -1) {
        switch (ret) {
            case 's':
                if (opt->sign_file) { free(opt->sign_file); }
                opt->sign_file = strdup(optarg);
            break;
            case 'v':
                if (opt->verify_file) { free(opt->verify_file); }
                opt->verify_file = strdup(optarg);
            break;
            case 'f':
                if (opt->output_file) { free(opt->output_file); }
                opt->output_file = strdup(optarg);
            break;
            case 'p':
                if (opt->priv_key) { free(opt->priv_key); }
                opt->priv_key = strdup(optarg);
            break;
            case 'g':
                opt->gen_priv_key = true;
            break;
            case 'o':
                opt->lmots_type = atoi(optarg);
                if ((opt->lmots_type < NETOS_LMOTS_SHA256_N32_W1) ||
                    (opt->lmots_type > NETOS_LMOTS_SHA256_N32_W8)) {
                    NETOS_PRINT_STD_ERROR_COLOR("invalid LMOTS Type %d\n",
                                                opt->lmots_type);
                    usage(argv[0]);
                    return -1;
                }
            break;
            case 't':
                opt->lms_type = atoi(optarg);
                if ((opt->lms_type < NETOS_LMS_SHA256_M32_H5) ||
                    (opt->lms_type > NETOS_LMS_SHA256_M32_H25)) {
                    NETOS_PRINT_STD_ERROR_COLOR("invalid LMS Type %d\n",
                                                opt->lms_type);
                    usage(argv[0]);
                    return -1;
                }
            break;
            default:
                usage(argv[0]);
                return -1;
        }
    }

    if (opt->gen_priv_key && !opt->priv_key) {
        NETOS_PRINT_STD_ERROR_COLOR("-g argument given but priv_key is not given via -p\n");
        usage(argv[0]);
        return -1;
    } else if (!opt->gen_priv_key && !opt->sign_file) {
        NETOS_PRINT_STD_ERROR_COLOR("there's no file to sign\n");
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

