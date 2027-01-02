#include "netos_status.h"
#include "netos_log.h"
#include "ethertypes.h"
#include "eth.h"
#include "ipv6_hdr.h"
#include "icmp6_hdr.h"
#include "egress_controller.h"
#include "icmp6.h"
#include "statistics_ctx.h"
#include "ndp.h"
#include "checksum_l4.h"
#include "event_info.h"

void *netos_icmp6_init(netos_config_t *config)
{
    netos_icmp6_ctx_t *icmp6_ctx;

    icmp6_ctx = calloc(1, sizeof(netos_icmp6_ctx_t));
    if (!icmp6_ctx) {
        return NULL;
    }

    icmp6_ctx->config = config;

    icmp6_ctx->icmp6_pool = netos_buffer_pool_alloc(32);
    if (!icmp6_ctx->icmp6_pool) {
        goto err;
    }

    icmp6_ctx->ndp_ctx = netos_ndp_init(config);
    if (!icmp6_ctx->ndp_ctx) {
        goto err;
    }

    return icmp6_ctx;

err:
    if (icmp6_ctx) {
        if (icmp6_ctx->icmp6_pool) {
            netos_buffer_pool_free(icmp6_ctx->icmp6_pool);
        }
        free(icmp6_ctx);
    }

    return NULL;
}

static void netos_icmp6_do_reply(netos_icmp6_ctx_t *icmp6_ctx,
                                 netos_packet_data_t *parsed_data,
                                 pkt_buffer_t *pkt_buf)
{
    pkt_buffer_t *buf;
    netos_eth_hdr_t eh;
    netos_ipv6_hdr_t ipv6_h;
    netos_icmp6_hdr_t icmp6_h;
    uint32_t icmp6_start_off;
    uint32_t checksum_off;
    uint32_t remaining_len;
    uint16_t checksum;

    if (!pkt_buf->in_intf) {
        return;
    }

    if (netos_ipv6_is_unspec(parsed_data->l3.ipv6_hdr.src_ipaddr) ||
        netos_ipv6_is_unspec(parsed_data->l3.ipv6_hdr.dst_ipaddr)) {
        return;
    }

    if (NETOS_IPV6_IS_MCAST_ADDR(parsed_data->l3.ipv6_hdr.src_ipaddr)) {
        return;
    }

    buf = netos_buffer_pool_get_buffer(icmp6_ctx->icmp6_pool);
    if (!buf) {
        return;
    }

    pkt_buffer_ref_count_up(buf);

    pkt_buffer_reset(buf);
    buf->out_intf = pkt_buf->in_intf;

    NETOS_ETH_DEFAULTS(eh,
                       parsed_data->eh.src,
                       pkt_buf->in_intf->mac,
                       NETOS_ETHERTYPE_IPV6);
    netos_eth_encode(&eh, buf);

    NETOS_IPV6_DEFAULTS(ipv6_h,
                        parsed_data->l3.ipv6_hdr.dst_ipaddr,
                        parsed_data->l3.ipv6_hdr.src_ipaddr,
                        parsed_data->l3.ipv6_hdr.hop_limit,
                        NETOS_PROTOCOL_ICMP6,
                        0);
    ipv6_h.payload_len = NETOS_ICMP6_HDR_LEN_DEFAULT +
                         NETOS_ICMP6_ECHO_LEN +
                         parsed_data->l4.icmp6_hdr.echo_req.data_len;
    netos_ipv6_encode(&ipv6_h, buf);

    NETOS_ICMP6_ECHO_REPLY_DEFAULTS(icmp6_h,
                                    parsed_data->l4.icmp6_hdr.echo_req.identifier,
                                    parsed_data->l4.icmp6_hdr.echo_req.seq_no);

    /**
     * FIXME: here the reply must also contain the request bytes.
     */
    icmp6_start_off = buf->offset;
    checksum_off = icmp6_start_off + 2;
    if (parsed_data->l4.icmp6_hdr.echo_req.data) {
        icmp6_h.echo_reply.data = parsed_data->l4.icmp6_hdr.echo_req.data;
        icmp6_h.echo_reply.data_len = parsed_data->l4.icmp6_hdr.echo_req.data_len;
    }
    netos_icmp6_encode(&icmp6_h, buf);

    remaining_len = buf->offset - icmp6_start_off;

    checksum = netos_generate_checksum_l4_icmp6(icmp6_start_off,
                                                remaining_len,
                                                buf,
                                                parsed_data->l3.ipv6_hdr.dst_ipaddr,
                                                parsed_data->l3.ipv6_hdr.src_ipaddr);
    buf->buffer[checksum_off] = (checksum & 0xFF00) >> 8;
    buf->buffer[checksum_off + 1] = (checksum & 0x00FF);

    pkt_buffer_set_tx_len_default(buf);

    netos_egress_enque(buf->out_intf->egress_ctrl,
                       NETOS_EGRESS_ALG_SP,
                       buf);
}

void netos_icmp6_rx(void *ctx,
                    netos_packet_data_t *parsed_data,
                    pkt_buffer_t *pkt_buf)
{
    netos_icmp6_hdr_t *icmp6_h;
    uint16_t start_off;
    uint16_t remaining_len;
    netos_status_t ret;

    start_off       = pkt_buf->offset;
    remaining_len   = pkt_buffer_remaining_rx_len(pkt_buf);

    /* The checksum for icmp already verified in the decode. */
    ret = netos_icmp6_decode(&parsed_data->l4.icmp6_hdr, pkt_buf);
    if (ret != NETOS_STATUS_SUCCESS) {
        return;
    }

    icmp6_h = &parsed_data->l4.icmp6_hdr;
    ret = netos_do_checksum_l4(start_off,
                               remaining_len,
                               parsed_data,
                               pkt_buf);
    if (ret != NETOS_STATUS_SUCCESS) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_ICMP6_CHECKSUM_VERIFY_FAILED);
        netos_statistics_inc_icmp6_checksum_fail(pkt_buf->in_intf->stats_ctx);
        return;
    }

    netos_statistics_inc_icmp6_ingress(pkt_buf->in_intf->stats_ctx);

    if (NETOS_ICMP6_IS_ECHO_REQ(icmp6_h)) {
        netos_icmp6_do_reply(ctx, parsed_data, pkt_buf);
    } else if (NETOS_ICMP6_IS_NS(icmp6_h) ||
               NETOS_ICMP6_IS_NA(icmp6_h)) {
        netos_icmp6_ctx_t *icmp6_ctx = ctx;

        // For NS and NA the hoplimit must be 255.
        // This proves that all the local nodes have sent the NDP and not forwarded these frames by anyone else.
        if (parsed_data->l3.ipv6_hdr.hop_limit != 255) {
            return;
        }

        netos_ndp_rx(icmp6_ctx->ndp_ctx, parsed_data, pkt_buf);
    }
}

void netos_icmp6_tx(void *ctx,
                    pkt_buffer_t *pkt_buf)
{
}

void netos_icmp6_deinit(void *ctx)
{
    netos_icmp6_ctx_t *icmp6_ctx;

    icmp6_ctx = ctx;
    if (icmp6_ctx) {
        if (icmp6_ctx->icmp6_pool) {
            netos_buffer_pool_free(icmp6_ctx->icmp6_pool);
        }
        if (icmp6_ctx->ndp_ctx) {
            netos_ndp_deinit(icmp6_ctx->ndp_ctx);
        }
        free(icmp6_ctx);
    }
}

