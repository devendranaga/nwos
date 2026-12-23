#include "netos_status.h"
#include "pkt_buffer.h"
#include "icmp6_hdr.h"

static netos_status_t netos_icmp6_decode_echo_req(netos_icmp6_hdr_t *icmp6_hdr,
                                                  pkt_buffer_t *pkt_buf)
{
    uint32_t remaining_len;

    if (pkt_buffer_has_short_rx_len(pkt_buf, NETOS_ICMP6_ECHO_LEN)) {
        return NETOS_STATUS_ICMP6_MALFORMED_PKT;
    }

    pkt_buffer_decode_2_bytes(pkt_buf, &icmp6_hdr->echo_req.identifier);
    pkt_buffer_decode_2_bytes(pkt_buf, &icmp6_hdr->echo_req.seq_no);

    remaining_len = pkt_buffer_remaining_rx_len(pkt_buf);
    icmp6_hdr->echo_req.data_len = remaining_len;
    if (remaining_len != 0) {
        icmp6_hdr->echo_req.data = &pkt_buf->buffer[pkt_buf->offset];
    } else {
        icmp6_hdr->echo_req.data = NULL;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_icmp6_decode_echo_reply(netos_icmp6_hdr_t *icmp6_hdr,
                                                    pkt_buffer_t *pkt_buf)
{
    uint32_t remaining_len;

    if (pkt_buffer_has_short_rx_len(pkt_buf, NETOS_ICMP6_ECHO_LEN)) {
        return NETOS_STATUS_ICMP6_MALFORMED_PKT;
    }

    pkt_buffer_decode_2_bytes(pkt_buf, &icmp6_hdr->echo_reply.identifier);
    pkt_buffer_decode_2_bytes(pkt_buf, &icmp6_hdr->echo_reply.seq_no);

    remaining_len = pkt_buffer_remaining_rx_len(pkt_buf);
    icmp6_hdr->echo_reply.data_len = remaining_len;
    if (remaining_len != 0) {
        icmp6_hdr->echo_reply.data = &pkt_buf->buffer[pkt_buf->offset];
    } else {
        icmp6_hdr->echo_reply.data = NULL;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_icmp6_decode_ns(netos_icmp6_hdr_t *icmp6_hdr,
                                            pkt_buffer_t *pkt_buf)
{
    uint8_t type;
    uint8_t len;

    if (pkt_buffer_has_short_rx_len(pkt_buf, NETOS_ICMP6_NS_LEN)) {
        return NETOS_STATUS_ICMP6_MALFORMED_PKT;
    }

    pkt_buf->offset += 4;

    pkt_buffer_decode_bytes(pkt_buf,
                            icmp6_hdr->ns.target_addr,
                            NETOS_IPV6_ADDR_LEN);
    while (pkt_buf->offset < pkt_buf->rx_len) {

        type = 0;
        len = 0;

        if (pkt_buffer_remaining_rx_len(pkt_buf) >= 2) {
            pkt_buffer_decode_byte(pkt_buf, &type);
            pkt_buffer_decode_byte(pkt_buf, &len);
        }

        switch (type) {
            case NETOS_ICMP6_NS_OPT_SLL: {
                if (len != (NETOS_ICMP6_NS_OPT_SLL_LEN / 8)) {
                    return NETOS_STATUS_ICMP6_MALFORMED_PKT;
                }

                if (pkt_buffer_remaining_rx_len(pkt_buf) >= NETOS_MACADDR_LEN) {
                    pkt_buffer_decode_bytes(pkt_buf,
                                            icmp6_hdr->ns.u.sll_addr.sll_addr,
                                            NETOS_MACADDR_LEN);
                } else {
                    return NETOS_STATUS_ICMP6_MALFORMED_PKT;
                }
            } break;
            default:
                // shift by len bytes safely
                if (len != 0) {
                    pkt_buffer_inc_rx_offset(pkt_buf, (len * 8) - 2);
                }
                if (len == 0) {
                    return NETOS_STATUS_ICMP6_MALFORMED_PKT;
                }
            break;
        }
    }

    return NETOS_STATUS_SUCCESS;
}

/**
 * @brief - Decode the Neighbor Advertisements.
 *
 * @param [inout] icmp6_hdr - ICMPv6 header.
 * @param [inout] pkt_buf - packet buffer.
 *
 * @return NETOS_STATUS_SUCCESS on success and error on failure.
 */
static netos_status_t netos_icmp6_decode_na(netos_icmp6_hdr_t *icmp6_hdr,
                                            pkt_buffer_t *pkt_buf)
{
    uint8_t type;
    uint8_t len;

    if (pkt_buffer_has_short_rx_len(pkt_buf, NETOS_ICMP6_NA_LEN)) {
        return NETOS_STATUS_ICMP6_MALFORMED_PKT;
    }

    pkt_buffer_decode_4_bytes(pkt_buf, &icmp6_hdr->na.flags);
    pkt_buffer_decode_bytes(pkt_buf,
                            icmp6_hdr->na.target_addr,
                            NETOS_IPV6_ADDR_LEN);
    while (pkt_buf->offset < pkt_buf->rx_len) {

        type = 0;
        len = 0;

        if (pkt_buffer_remaining_rx_len(pkt_buf) >= 2) {
            pkt_buffer_decode_byte(pkt_buf, &type);
            pkt_buffer_decode_byte(pkt_buf, &len);
        }

        switch (type) {
            case NETOS_ICMP6_NA_OPT_TLL: {
                if (len != (NETOS_ICMP6_NA_OPT_TLL_LEN / 8)) {
                    return NETOS_STATUS_ICMP6_MALFORMED_PKT;
                }

                if (pkt_buffer_remaining_rx_len(pkt_buf) >= NETOS_MACADDR_LEN) {
                    pkt_buffer_decode_bytes(pkt_buf,
                                            icmp6_hdr->na.u.tll_addr.tll_addr,
                                            NETOS_MACADDR_LEN);
                } else {
                    return NETOS_STATUS_ICMP6_MALFORMED_PKT;
                }
            } break;
            default:
                if (len != 0) {
                    pkt_buffer_inc_rx_offset(pkt_buf, (len * 8) - 2);
                }
                if (len == 0) {
                    return NETOS_STATUS_ICMP6_MALFORMED_PKT;
                }
            break;
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_icmp6_encode_echo_req(netos_icmp6_hdr_t *icmp6_hdr,
                                                  pkt_buffer_t *pkt_buf)
{
    pkt_buffer_encode_2_bytes(pkt_buf, icmp6_hdr->echo_req.identifier);
    pkt_buffer_encode_2_bytes(pkt_buf, icmp6_hdr->echo_req.seq_no);

    if (icmp6_hdr->echo_req.data &&
        (icmp6_hdr->echo_req.data_len != 0) &&
        pkt_buffer_has_room(pkt_buf, icmp6_hdr->echo_req.data_len)) {
        pkt_buffer_encode_bytes(pkt_buf,
                                icmp6_hdr->echo_req.data,
                                icmp6_hdr->echo_req.data_len);
    }
    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_icmp6_encode_echo_reply(netos_icmp6_hdr_t *icmp6_hdr,
                                                    pkt_buffer_t *pkt_buf)
{
    pkt_buffer_encode_2_bytes(pkt_buf, icmp6_hdr->echo_reply.identifier);
    pkt_buffer_encode_2_bytes(pkt_buf, icmp6_hdr->echo_reply.seq_no);

    if (icmp6_hdr->echo_reply.data &&
        (icmp6_hdr->echo_reply.data_len != 0) &&
        pkt_buffer_has_room(pkt_buf, icmp6_hdr->echo_reply.data_len)) {
        pkt_buffer_encode_bytes(pkt_buf,
                                icmp6_hdr->echo_reply.data,
                                icmp6_hdr->echo_reply.data_len);
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_icmp6_encode_na(netos_icmp6_hdr_t *icmp6_hdr,
                                            pkt_buffer_t *pkt_buf)
{
    pkt_buffer_encode_4_bytes(pkt_buf, icmp6_hdr->na.flags);
    pkt_buffer_encode_bytes(pkt_buf,
                            icmp6_hdr->na.target_addr,
                            NETOS_IPV6_ADDR_LEN);
    pkt_buffer_encode_byte(pkt_buf, NETOS_ICMP6_NA_OPT_TLL);
    pkt_buffer_encode_byte(pkt_buf, NETOS_ICMP6_NA_OPT_TLL_LEN);
    pkt_buffer_encode_bytes(pkt_buf,
                            icmp6_hdr->na.u.tll_addr.tll_addr,
                            NETOS_MACADDR_LEN);

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_icmp6_encode_ns(netos_icmp6_hdr_t *icmp6_hdr,
                                            pkt_buffer_t *pkt_buf)
{
    uint32_t reserved = 0;

    pkt_buffer_encode_4_bytes(pkt_buf, reserved);
    pkt_buffer_encode_bytes(pkt_buf,
                            icmp6_hdr->ns.target_addr,
                            NETOS_IPV6_ADDR_LEN);
    pkt_buffer_encode_byte(pkt_buf, NETOS_ICMP6_NS_OPT_SLL);
    pkt_buffer_encode_byte(pkt_buf, NETOS_ICMP6_NS_OPT_SLL_LEN);
    pkt_buffer_encode_bytes(pkt_buf,
                            icmp6_hdr->ns.u.sll_addr.sll_addr,
                            NETOS_MACADDR_LEN);

    return NETOS_STATUS_SUCCESS;
}

/**
 * @brief - Defines callback table for decoder.
 */
static const struct {
    uint8_t type;
    uint8_t code;
    netos_status_t (*encode_callback)(netos_icmp6_hdr_t *icmp6_hdr,
                                      pkt_buffer_t *pkt_buf);
    netos_status_t (*decode_callback)(netos_icmp6_hdr_t *icmp6_hdr,
                                      pkt_buffer_t *pkt_buf);
} netos_icmp6_callbacks[] = {
    {
        NETOS_ICMP6_TYPE_ECHO_REQ,
        NETOS_ICMP6_CODE_ECHO_REQ,
        netos_icmp6_encode_echo_req,
        netos_icmp6_decode_echo_req
    },
    {
        NETOS_ICMP6_TYPE_ECHO_REPLY,
        NETOS_ICMP6_CODE_ECHO_REPLY,
        netos_icmp6_encode_echo_reply,
        netos_icmp6_decode_echo_reply
    },
    {
        NETOS_ICMP6_TYPE_NS,
        NETOS_ICMP6_CODE_NS,
        netos_icmp6_encode_ns,
        netos_icmp6_decode_ns
    },
    {
        NETOS_ICMP6_TYPE_NA,
        NETOS_ICMP6_CODE_NA,
        netos_icmp6_encode_na,
        netos_icmp6_decode_na
    }
};

netos_status_t netos_icmp6_decode(netos_icmp6_hdr_t *icmp6_hdr,
                                  pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_ICMP6_MALFORMED_PKT;
    uint32_t i;

    if (pkt_buffer_has_short_rx_len(pkt_buf, NETOS_ICMP6_HDR_LEN_DEFAULT)) {
        return ret;
    }

    pkt_buffer_decode_byte(pkt_buf, &icmp6_hdr->type);
    pkt_buffer_decode_byte(pkt_buf, &icmp6_hdr->code);
    pkt_buffer_decode_2_bytes(pkt_buf, &icmp6_hdr->checksum);

    // iterate over the callbacks and run the decoder.
    for (i = 0; i < sizeof(netos_icmp6_callbacks) /
                    sizeof(netos_icmp6_callbacks[0]); i ++) {
        if ((netos_icmp6_callbacks[i].type == icmp6_hdr->type) &&
            (netos_icmp6_callbacks[i].code == icmp6_hdr->code)) {
            if (netos_icmp6_callbacks[i].decode_callback) {
                ret = netos_icmp6_callbacks[i].decode_callback(icmp6_hdr, pkt_buf);
                break;
            }
        }
    }

    return ret;
}

netos_status_t netos_icmp6_encode(netos_icmp6_hdr_t *icmp6_hdr,
                                  pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_ICMP6_MALFORMED_PKT;
    uint32_t i;

    pkt_buffer_encode_byte(pkt_buf, icmp6_hdr->type);
    pkt_buffer_encode_byte(pkt_buf, icmp6_hdr->code);
    pkt_buffer_encode_2_bytes(pkt_buf, icmp6_hdr->checksum);

    for (i = 0; i < sizeof(netos_icmp6_callbacks) /
                    sizeof(netos_icmp6_callbacks[0]); i ++) {
        if ((netos_icmp6_callbacks[i].type == icmp6_hdr->type) &&
            (netos_icmp6_callbacks[i].code == icmp6_hdr->code)) {
            if (netos_icmp6_callbacks[i].encode_callback) {
                ret = netos_icmp6_callbacks[i].encode_callback(icmp6_hdr, pkt_buf);
                break;
            }
        }
    }

    return ret;
}

