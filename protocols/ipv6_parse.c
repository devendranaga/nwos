#include <stdint.h>
#include <stdbool.h>
#include "netos_status.h"
#include "event_info.h"
#include "common.h"
#include "pkt_buffer.h"
#include "ipv6_hdr.h"
#include "protocols.h"
#include "netos_log.h"

static const uint8_t protocol_exceptions[] = {
    NETOS_PROTOCOL_ICMP,
    NETOS_PROTOCOL_TCP,
    NETOS_PROTOCOL_UDP,
    NETOS_PROTOCOL_ICMP6,
    NETOS_PROTOCOL_IPV6,
};

netos_status_t netos_ipv6_decode(netos_ipv6_hdr_t *ipv6_hdr,
                                 pkt_buffer_t *pkt_buf)
{
    uint16_t val;

    ipv6_hdr->options.valid_options = 0;

    if (pkt_buffer_has_short_rx_len(pkt_buf, NETOS_IPV6_HDR_LEN_DEFAULT)) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_IPV6_SHORT_HDR_LEN);
        return NETOS_STATUS_IPV6_MALFORMED_PKT;
    }

    ipv6_hdr->version = (pkt_buf->buffer[pkt_buf->offset] & 0xF0) >> 4;
    if (ipv6_hdr->version != NETOS_IPV6_VERSION) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_IPV6_INVAL_VERSION);
        return NETOS_STATUS_IPV6_MALFORMED_PKT;
    }

    ipv6_hdr->dscp = ((pkt_buf->buffer[pkt_buf->offset] & 0x0F) << 2) |
                     ((pkt_buf->buffer[pkt_buf->offset + 1] & 0xC0) >> 6);
    pkt_buf->offset ++;

    ipv6_hdr->ecn = (pkt_buf->buffer[pkt_buf->offset] & 0x30) >> 4;
    ipv6_hdr->flow_lable = (pkt_buf->buffer[pkt_buf->offset] & 0x0F) << 16;
    pkt_buf->offset ++;

    pkt_buffer_decode_2_bytes(pkt_buf, &val);
    ipv6_hdr->flow_lable |= val;

    pkt_buffer_decode_2_bytes(pkt_buf, &ipv6_hdr->payload_len);
    if (ipv6_hdr->payload_len == 0) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_IPV6_ZERO_PAYLOAD_LEN);
        return NETOS_STATUS_IPV6_MALFORMED_PKT;
    }

    pkt_buffer_decode_byte(pkt_buf, &ipv6_hdr->nh);
    pkt_buffer_decode_byte(pkt_buf, &ipv6_hdr->hop_limit);
    if (ipv6_hdr->hop_limit == 0) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_IPV6_ZERO_HOP_LIMIT);
        return NETOS_STATUS_IPV6_MALFORMED_PKT;
    }

    pkt_buffer_decode_bytes(pkt_buf, ipv6_hdr->src_ipaddr, NETOS_IPV6_ADDR_LEN);
    pkt_buffer_decode_bytes(pkt_buf, ipv6_hdr->dst_ipaddr, NETOS_IPV6_ADDR_LEN);

    ipv6_hdr->options.valid_options = 0;

    while (pkt_buffer_remaining_rx_len(pkt_buf) && (pkt_buf->offset >= 8U)) {
        uint32_t i;

        // check if we see the protocol number
        for (i = 0; i < NETOS_SIZEOF_ARRAY(protocol_exceptions); i ++) {
            if (ipv6_hdr->nh == protocol_exceptions[i]) {
                return NETOS_STATUS_SUCCESS;
            }
        }

        // parse the options
        uint8_t opt_type;
        uint8_t opt_len;

        pkt_buffer_decode_byte(pkt_buf, &opt_type);
        pkt_buffer_decode_byte(pkt_buf, &opt_len);

        switch (ipv6_hdr->nh) {
            case NETOS_IPV6_NH_HOP_BY_HOP:
                if (pkt_buffer_inc_rx_offset(pkt_buf, ((opt_len + 1) * 8) - 2) != 0) {
                    return NETOS_STATUS_IPV6_MALFORMED_PKT;
                }
                ipv6_hdr->options.valid_options |= NETOS_IPV6_OPT_HOP_BY_HOP_VALID;
            break;
            case NETOS_IPV6_NH_FRAG_HDR:
                if (pkt_buffer_inc_rx_offset(pkt_buf, (1 * 8) - 2) != 0) { // always 8 bytes
                    return NETOS_STATUS_IPV6_MALFORMED_PKT;
                }
                ipv6_hdr->options.valid_options |= NETOS_IPV6_OPT_FRAG_HDR_VALID;
            break;
            case NETOS_IPV6_NH_ROUTING:
                if (pkt_buffer_inc_rx_offset(pkt_buf, ((opt_len + 1) * 8) - 2) != 0) {
                    return NETOS_STATUS_IPV6_MALFORMED_PKT;
                }
                ipv6_hdr->options.valid_options |= NETOS_IPV6_OPT_ROUTING_VALID;
            break;
            default:
                if (pkt_buffer_inc_rx_offset(pkt_buf, ((opt_len + 1) * 8) - 2) != 0) {
                    return NETOS_STATUS_IPV6_MALFORMED_PKT;
                }
            break;
        }
        ipv6_hdr->nh = opt_type;
    }

    return NETOS_STATUS_SUCCESS;
}

netos_status_t netos_ipv6_encode(netos_ipv6_hdr_t *ipv6_hdr,
                                 pkt_buffer_t *pkt_buf)
{
    uint8_t tc;

    pkt_buf->buffer[pkt_buf->offset] = (ipv6_hdr->version << 4);

    tc = ((ipv6_hdr->dscp & 0x3F) << 2) | ipv6_hdr->ecn;
    pkt_buf->buffer[pkt_buf->offset] |= ((tc & 0xF0) >> 4);
    pkt_buf->offset ++;

    pkt_buf->buffer[pkt_buf->offset] = ((tc & 0x0F) << 4);
    pkt_buf->buffer[pkt_buf->offset] |= ((ipv6_hdr->flow_lable & 0x0F0000) >> 16);
    pkt_buf->offset ++;

    pkt_buf->buffer[pkt_buf->offset] = ((ipv6_hdr->flow_lable & 0x00FF00) >> 8);
    pkt_buf->buffer[pkt_buf->offset + 1] = (ipv6_hdr->flow_lable & 0x0000FF);
    pkt_buf->offset += 2;

    pkt_buffer_encode_2_bytes(pkt_buf, ipv6_hdr->payload_len);
    pkt_buffer_encode_byte(pkt_buf, ipv6_hdr->nh);
    pkt_buffer_encode_byte(pkt_buf, ipv6_hdr->hop_limit);
    pkt_buffer_encode_bytes(pkt_buf, ipv6_hdr->src_ipaddr, NETOS_IPV6_ADDR_LEN);
    pkt_buffer_encode_bytes(pkt_buf, ipv6_hdr->dst_ipaddr, NETOS_IPV6_ADDR_LEN);

    return NETOS_STATUS_SUCCESS;
}

void netos_ipv6_print(netos_ipv6_hdr_t *ipv6_hdr)
{
    netos_log_debug("IPv6: {\n");
    netos_log_debug("\t version: %d\n", ipv6_hdr->version);
    netos_log_debug("\t dscp: %d\n", ipv6_hdr->dscp);
    netos_log_debug("\t ecn: %d\n", ipv6_hdr->ecn);
    netos_log_debug("\t flow_lable: %x\n", ipv6_hdr->flow_lable);
    netos_log_debug("\t payload_len %d\n", ipv6_hdr->payload_len);
    netos_log_debug("\t nh: %d\n", ipv6_hdr->nh);
    netos_log_debug("\t hop_limit: %d\n", ipv6_hdr->hop_limit);
    netos_log_debug("\t src_ipaddr: %02x%02x:%02x%02x:%02x%02x:%02x%02x:"
                        "%02x%02x:%02x%02x:%02x%02x:%02x%02x\n",
                        ipv6_hdr->src_ipaddr[0], ipv6_hdr->src_ipaddr[1],
                        ipv6_hdr->src_ipaddr[2], ipv6_hdr->src_ipaddr[3],
                        ipv6_hdr->src_ipaddr[4], ipv6_hdr->src_ipaddr[5],
                        ipv6_hdr->src_ipaddr[6], ipv6_hdr->src_ipaddr[7],
                        ipv6_hdr->src_ipaddr[8], ipv6_hdr->src_ipaddr[9],
                        ipv6_hdr->src_ipaddr[10], ipv6_hdr->src_ipaddr[11],
                        ipv6_hdr->src_ipaddr[12], ipv6_hdr->src_ipaddr[13],
                        ipv6_hdr->src_ipaddr[14], ipv6_hdr->src_ipaddr[15]);
    netos_log_debug("\t dst_ipaddr: %02x%02x:%02x%02x:%02x%02x:%02x%02x:"
                        "%02x%02x:%02x%02x:%02x%02x:%02x%02x\n",
                        ipv6_hdr->dst_ipaddr[0], ipv6_hdr->dst_ipaddr[1],
                        ipv6_hdr->dst_ipaddr[2], ipv6_hdr->dst_ipaddr[3],
                        ipv6_hdr->dst_ipaddr[4], ipv6_hdr->dst_ipaddr[5],
                        ipv6_hdr->dst_ipaddr[6], ipv6_hdr->dst_ipaddr[7],
                        ipv6_hdr->dst_ipaddr[8], ipv6_hdr->dst_ipaddr[9],
                        ipv6_hdr->dst_ipaddr[10], ipv6_hdr->dst_ipaddr[11],
                        ipv6_hdr->dst_ipaddr[12], ipv6_hdr->dst_ipaddr[13],
                        ipv6_hdr->dst_ipaddr[14], ipv6_hdr->dst_ipaddr[15]);
    netos_log_debug("}\n");
}

