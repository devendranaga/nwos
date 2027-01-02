#ifndef PROTOCOLS_IPV6_H
#define PROTOCOLS_IPV6_H

#include <string.h>

#if defined(__cplusplus)
extern "C" {
#endif

#define NETOS_IPV6_VERSION          6
#define NETOS_IPV6_HDR_LEN_DEFAULT  40
#define NETOS_IPV6_ADDR_LEN         16

#define NETOS_IPV6_NH_HOP_BY_HOP    0
#define NETOS_IPV6_NH_IPIP          4
#define NETOS_IPV6_NH_ROUTING       43
#define NETOS_IPV6_NH_FRAG_HDR      44
#define NETOS_IPV6_NH_ESP           50
#define NETOS_IPV6_NH_AH            51
#define NETOS_IPV6_NH_DEST_OPT      60

#define NETOS_IPV6_OPT_HOP_BY_HOP_VALID 0x0001
#define NETOS_IPV6_OPT_FRAG_HDR_VALID   0x0002
#define NETOS_IPV6_OPT_ROUTING_VALID    0x0004

#define NETOS_IPV6_HOP_BY_HOP_OPT_PAD           0x01
#define NETOS_IPV6_HOP_BY_HOP_OPT_ROUTER_ALERT  0x05

typedef struct {
    uint8_t len;
    union {
        struct {
            uint16_t value;
        } router_alert;
    };
} netos_ipv6_hop_by_hop_opt_t;

/**
 *
 * |--4 bits-|---6 bits---|--2 bits--|----20 bits--------|
 * | version |    dscp    |   ecn    |    flow lable     |
 * |----------------------------|----------|-------------|
 * |  payload length            |    NH    | Hop Limit   |
 * |-----------------------------------------------------|
 * |                 src ipv6 address                    |
 * |-----------------------------------------------------|
 * |                 dst ipv6 address                    |
 * |-----------------------------------------------------|
 */
typedef struct {
    uint8_t     version;
    uint8_t     dscp;
    uint8_t     ecn;
    uint32_t    flow_lable;
    uint16_t    payload_len;
    uint8_t     nh;
    uint8_t     hop_limit;
    uint8_t     src_ipaddr[NETOS_IPV6_ADDR_LEN] __attribute__ ((aligned(4)));
    uint8_t     dst_ipaddr[NETOS_IPV6_ADDR_LEN] __attribute__ ((aligned(4)));

    struct {
        uint32_t                    valid_options;
        netos_ipv6_hop_by_hop_opt_t hop_by_hop;
    } options;
} netos_ipv6_hdr_t;

#define NETOS_IPV6_DEFAULTS(__ipv6,\
                            __src_ipaddr,\
                            __dst_ipaddr,\
                            __hop_limit,\
                            __nh,\
                            __flow_lable) do {\
    (__ipv6).version        = NETOS_IPV6_VERSION;\
    (__ipv6).dscp           = 0;\
    (__ipv6).ecn            = 0;\
    (__ipv6).flow_lable     = __flow_lable;\
    (__ipv6).payload_len    = 0;\
    (__ipv6).nh             = __nh;\
    (__ipv6).hop_limit      = __hop_limit;\
    memcpy((__ipv6).src_ipaddr, __src_ipaddr, NETOS_IPV6_ADDR_LEN);\
    memcpy((__ipv6).dst_ipaddr, __dst_ipaddr, NETOS_IPV6_ADDR_LEN);\
} while (0)

#define NETOS_IPV6_IS_MCAST_ADDR(__ip6addr) ((__ip6addr[0]) == 0xFF)

static inline bool netos_ipv6_is_unspec(uint8_t *ip6addr)
{
    const uint8_t unspec[] = {
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
    };

    return memcmp(ip6addr, unspec, NETOS_IPV6_ADDR_LEN) == 0;
}

/**
 * @brief - Decode IPv6 frame.
 *
 * @param [inout] ipv6_hdr - IPv6 header.
 * @param [inout] pkt_buf - packet buffer.
 *
 * @return NETOS_STATUS_SUCCESS on success and error on failure.
 */
netos_status_t netos_ipv6_decode(netos_ipv6_hdr_t *ipv6_hdr,
                                 pkt_buffer_t *pkt_buf);

/**
 * @brief - Encode IPv6 frame.
 *
 * @param [inout] ipv6_hdr - IPv6 header.
 * @param [inout] pkt_buf - packet buffer.
 *
 * @return NETOS_STATUS_SUCCESS on success and error on failure.
 */
netos_status_t netos_ipv6_encode(netos_ipv6_hdr_t *ipv6_hdr,
                                 pkt_buffer_t *pkt_buf);

/**
 * @brief - Print the IPv6 header.
 *
 * @param [in] ipv6_hdr - IPv6 header.
 */
void netos_ipv6_print(netos_ipv6_hdr_t *ipv6_hdr);

#if defined(__cpluscplus)
}
#endif

#endif

