#ifndef NETOS_PROTOCOLS_ICMP_H
#define NETOS_PROTOCOLS_ICMP_H

#if defined(__cplusplus)
extern "C" {
#endif

#include <stdint.h>
#include "netos_status.h"
#include "pkt_buffer.h"

// List of ICMP types
#define NETOS_ICMP_TYPE_DEST_UNREACH                3
#define NETOS_ICMP_TYPE_SOURCE_QUENCH               4
#define NETOS_ICMP_TYPE_REDIRECT                    5
#define NETOS_ICMP_TYPE_ECHO_REQ                    8
#define NETOS_ICMP_TYPE_ECHO_REPLY                  0
#define NETOS_ICMP_TYPE_TIME_EXCEEDED               11
#define NETOS_ICMP_TYPE_TIMESTAMP_REQ               13
#define NETOS_ICMP_TYPE_TIMESTAMP_REPLY             14

// List of ICMP codes
#define NETOS_ICMP_CODE_NW_UNREACH                  0
#define NETOS_ICMP_CODE_HOST_UNREACH                1
#define NETOS_ICMP_CODE_PROT_UNREACH                2
#define NETOS_ICMP_CODE_PORT_UNREACH                3
#define NETOS_ICMP_CODE_FRAG_NEEDED                 4
#define NETOS_ICMP_CODE_SOURCE_ROUTE_FAILED         5
#define NETOS_ICMP_CODE_DEST_NET_UNKNOWN            6
#define NETOS_ICMP_CODE_DEST_HOST_UNKNOWN           7
#define NETOS_ICMP_CODE_SOURCE_HOST_ISOLATED        8
#define NETOS_ICMP_CODE_NW_ADMIN_PROH               9
#define NETOS_ICMP_CODE_HOST_ADMIN_PROH             10
#define NETOS_ICMP_CODE_NW_UNREACH_FOR_TOS          11
#define NETOS_ICMP_CODE_HOST_UNREACH_FOR_TOS        12
#define NETOS_ICMP_CODE_COMM_ADMIN_PROH             13
#define NETOS_ICMP_CODE_HOST_PRECEDENCE_VIOLATION   14
#define NETOS_ICMP_CODE_PREC_CUTOFF_IN_EFFECT       15
#define NETOS_ICMP_CODE_ECHO_REQ                    0
#define NETOS_ICMP_CODE_ECHO_REPLY                  0
#define NETOS_ICMP_CODE_TIMESTAMP_REQ               0
#define NETOS_ICMP_CODE_TIMESTAMP_REPLY             0
#define NETOS_ICMP_CODE_TTL_EXCEEDED_IN_TRANSIT     0
#define NETOS_ICMP_CODE_FRAG_REASM_TIME_EXCEEDED    1
#define NETOS_ICMP_CODE_SOURCE_QUENCH               0
#define NETOS_ICMP_CODE_FRAG_NEEDED_1               0
#define NETOS_ICMP_CODE_REDIRECT_NW                 1
#define NETOS_ICMP_CODE_REDIRECT_HOST               2
#define NETOS_ICMP_CODE_REDIRECT_TOS_NW             3
#define NETOS_ICMP_CODE_REDIRECT_TOS_HOST           4

// ICMP Macro defines
#define NETOS_ICMP_HDR_LEN                          4
#define NETOS_ICMP_ECHO_REQ_LEN                     4
#define NETOS_ICMP_ECHO_REPLY_LEN                   4
#define NETOS_ICMP_TIMESTAMP_LEN                    16
#define NETOS_ICMP_DEST_UNREACH_LEN                 4
#define NETOS_ICMP_TIME_EXCEEDED_LEN                4
#define NETOS_ICMP_SOURCE_QUENCH_LEN                4
#define NETOS_ICMP_REDIRECT_LEN                     4

#define NETOS_ICMP_IS_ECHO_REQ(__icmp) (((__icmp)->type == NETOS_ICMP_TYPE_ECHO_REQ) &&\
                                        ((__icmp)->code == NETOS_ICMP_CODE_ECHO_REQ))

#define NETOS_ICMP_IS_TIMESTAMP_REQ(__icmp) (((__icmp)->type == NETOS_ICMP_TYPE_TIMESTAMP_REQ) &&\
                                             ((__icmp)->code == NETOS_ICMP_CODE_TIMESTAMP_REQ))

/**
 * @brief - ICMP echo.
 */
typedef struct {
    uint16_t    identifier;
    uint16_t    seq_no;
    uint32_t    data_len;
    uint8_t     *data;
} netos_icmp_echo_t;

typedef struct {
    uint32_t unused;
    uint32_t data_len;
    uint8_t  *data;
} netos_dest_unreachable_t;

/**
 * @brief - ICMP timestamp.
 */
typedef struct {
    uint16_t    identifier;
    uint16_t    seq_no;
    uint32_t    originate_ts;
    uint32_t    receive_ts;
    uint32_t    transmit_ts;
} netos_icmp_timestamp_t;

typedef struct {
    uint32_t    unused;
    uint8_t     *data;
    uint32_t    data_len;
} netos_icmp_time_exceeded_t;

typedef struct {
    uint32_t    unused;
    uint8_t     *data;
    uint32_t    data_len;
} netos_icmp_source_quench_t;

typedef struct {
    uint32_t    gw_addr;
    uint8_t     *data;
    uint32_t    data_len;
} netos_icmp_redirect_t;

/**
 * @brief - Defines ICMP protocol.
 */
typedef struct {
    bool        gen_checksum;
    uint8_t     type;
    uint8_t     code;
    uint16_t    checksum;

    union {
        netos_dest_unreachable_t    dest_unreach;
        netos_icmp_echo_t           echo_req;
        netos_icmp_echo_t           echo_reply;
        netos_icmp_redirect_t       redirect;
        netos_icmp_timestamp_t      ts_req;
        netos_icmp_timestamp_t      ts_reply;
        netos_icmp_time_exceeded_t  time_exceeded;
        netos_icmp_source_quench_t  source_quench;
    };
} netos_icmp_hdr_t;

/**
 * @brief - helper to set icmp header to echo request defaults.
 *
 * @param [in] __icmp_hdr - ICMP header.
 * @param [in] __id - ICMP id.
 * @param [in] __seq_no - ICMP seq no.
 */
#define NETOS_ICMP_ECHO_REQ_DEFAULTS(__icmp_hdr, __id, __seq_no) do {\
    (__icmp_hdr).gen_checksum           = false;\
    (__icmp_hdr).type                   = NETOS_ICMP_TYPE_ECHO_REQ;\
    (__icmp_hdr).code                   = NETOS_ICMP_CODE_ECHO_REQ;\
    (__icmp_hdr).checksum               = 0;\
    (__icmp_hdr).echo_req.identifier    = __id;\
    (__icmp_hdr).echo_req.seq_no        = __seq_no;\
} while (0)

/**
 * @brief - helper to set the icmp echo reply to defaults.
 *
 * @param [in] __icmp_hdr - ICMP header.
 * @param [in] __id - ICMP id.
 * @param [in] __seq_no - ICMP seq no.
 */
#define NETOS_ICMP_ECHO_REPLY(__icmp_hdr, __id, __seq_no) do {\
    (__icmp_hdr).echo_reply.identifier      = __id;\
    (__icmp_hdr).echo_reply.seq_no          = __seq_no;\
} while (0)

#define NETOS_ICMP_TIMESTAMP_REPLY(__icmp_hdr, __id, __seq_no, __originate_ts, __receive_ts, __transmit_ts) do {\
    (__icmp_hdr).ts_reply.identifier        = __id;\
    (__icmp_hdr).ts_reply.seq_no            = __seq_no;\
    (__icmp_hdr).ts_reply.originate_ts      = __originate_ts;\
    (__icmp_hdr).ts_reply.receive_ts        = __receive_ts;\
    (__icmp_hdr).ts_reply.transmit_ts       = __transmit_ts;\
} while (0)

#define NETOS_ICMP_SET_REPLY(__icmp_hdr, __id, __seq_no, __type, __code) do {\
    (__icmp_hdr).gen_checksum               = false;\
    (__icmp_hdr).type                       = __type;\
    (__icmp_hdr).code                       = __code; \
    (__icmp_hdr).checksum                   = 0;\
    if (__type == NETOS_ICMP_TYPE_ECHO_REPLY) {\
        NETOS_ICMP_ECHO_REPLY(__icmp_hdr, __id, __seq_no);\
    }\
} while (0)

/**
 * @brief - Decode ICMP header.
 *
 * @param [inout] icmp_hdr - ICMP header.
 * @param [inout] pkt - packet buffer.
 *
 * @return NETOS_STATUS_SUCCESS on success and error on failure.
 */
netos_status_t netos_icmp_decode(netos_icmp_hdr_t *icmp_hdr, pkt_buffer_t *pkt_buf);

/**
 * @brief - Encode ICMP header.
 *
 * @param [in] icmp_hdr - ICMP header.
 * @param [inout] pkt - packet buffer.
 *
 * @return NETOS_STATUS_SUCCESS on success and error on failure.
 */
netos_status_t netos_icmp_encode(netos_icmp_hdr_t *icmp_hdr, pkt_buffer_t *pkt_buf);

#if defined(__cplusplus)
}
#endif

#endif

