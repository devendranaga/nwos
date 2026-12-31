#ifndef NETOS_PROTOCOL_MKA_HDR_H
#define NETOS_PROTOCOL_MKA_HDR_H

#include <stdbool.h>
#include <stdint.h>
#include "pkt_buffer.h"
#include "netos_status.h"

#define NETOS_IEEE_8021X_2020_VERSION       3
#define NETOS_IEEE_8021X_2020_TYPE_MKA      5

#define NETOS_MKA_VERSION                   3
#define NETOS_MKA_SCI_LEN                   8
#define NETOS_MKA_MI_LEN                    12
#define NETOS_MKA_ALG_AGILITY_LEN           4
#define NETOS_MKA_CKN_LEN                   16
#define NETOS_MKA_NUM_PEERS                 16
#define NETOS_MKA_WRAP_KEY_LEN              40
#define NETOS_MKA_ICV_LEN                   16

#define NETOS_MKA_LP_PARAMSET_TYPE          1
#define NETOS_MKA_PP_PARAMSET_TYPE          2
#define NETOS_MKA_MACSEC_SAK_PARAMSET_TYPE  3
#define NETOS_MKA_DIST_SAK_PARAMSET_TYPE    4
#define NETOS_MKA_ICV_PARAMSET_TYPE         255

#define NETOS_MKA_PP_VALID                  0x0001
#define NETOS_MKA_LP_VALID                  0x0002
#define NETOS_MKA_MP_VALID                  0x0004
#define NETOS_MKA_DP_VALID                  0x0008
#define NETOS_MKA_ICV_VALID                 0x0010

typedef struct {
    uint8_t     version;
    uint8_t     priority;
    bool        key_server;
    bool        macsec_desired;
    uint8_t     macsec_capability;
    uint8_t     sci[NETOS_MKA_SCI_LEN];
    uint8_t     mi[NETOS_MKA_MI_LEN];
    uint32_t    mn;
    uint8_t     alg_agility[NETOS_MKA_ALG_AGILITY_LEN];
    uint8_t     ckn[NETOS_MKA_CKN_LEN];
    uint16_t    ckn_len;
} netos_basic_hdr_t;

typedef struct {
    uint8_t     mi[NETOS_MKA_MI_LEN];
    uint32_t    mn;
} netos_mi_mn_t;

typedef struct {
    uint32_t        n_peers;
    netos_mi_mn_t   mn[NETOS_MKA_NUM_PEERS];
} netos_pp_paramset_t;

typedef struct {
    uint32_t        ks_ssci;
    uint32_t        n_peers;
    netos_mi_mn_t   mn[NETOS_MKA_NUM_PEERS];
} netos_lp_paramset_t;

typedef struct {
    uint8_t         an;
    uint8_t         conf_off;
    uint32_t        kn;
    uint8_t         cipher_suite;
    uint8_t         wrapped_key[NETOS_MKA_WRAP_KEY_LEN];
    uint32_t        wrapped_key_len;
} netos_dist_sak_paramset_t;

typedef struct {
    uint8_t         lan;
    bool            ltx;
    bool            lrx;
    uint8_t         oan;
    bool            otx;
    bool            orx;
    bool            ptx;
    bool            prx;
    bool            dp;
    uint8_t         lkmi[NETOS_MKA_MI_LEN];
    uint32_t        lkn;
    uint32_t        lpn;
    uint8_t         okmi[NETOS_MKA_MI_LEN];
    uint32_t        okn;
    uint32_t        opn;
} netos_macsec_sak_paramset_t;

typedef struct {
    uint8_t         icv[NETOS_MKA_ICV_LEN];
} netos_macsec_icv_t;

typedef struct {
    netos_basic_hdr_t           bh;
    netos_pp_paramset_t         pp;
    netos_lp_paramset_t         lp;
    netos_dist_sak_paramset_t   dist_sak;
    netos_macsec_sak_paramset_t macsec_sak;
    netos_macsec_icv_t          icv;
    uint32_t                    valid;
} netos_mka_hdr_t;

#define NETOS_MKA_HDR_INIT(__mka) memset(&__mka, 0, sizeof(netos_mka_hdr_t))

#endif

