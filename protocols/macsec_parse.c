#include <stdint.h>

#include "pkt_buffer.h"
#include "macsec_hdr.h"
#include "event_info.h"

netos_status_t netos_macsec_decode(netos_macsec_hdr_t *macsec_hdr,
                                   pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;

    if ((pkt_buf->offset + NETOS_MACSEC_MIN_HDR_LEN) > pkt_buf->rx_len) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_MACSEC_HDR_LEN_TOO_SHORT);
        return NETOS_STATUS_MACSEC_MALFORMED_PKT;
    }

    macsec_hdr->tci_an.v    = !!(pkt_buf->buffer[pkt_buf->offset] & 0x80);
    macsec_hdr->tci_an.es   = !!(pkt_buf->buffer[pkt_buf->offset] & 0x40);
    macsec_hdr->tci_an.sc   = !!(pkt_buf->buffer[pkt_buf->offset] & 0x20);
    macsec_hdr->tci_an.scb  = !!(pkt_buf->buffer[pkt_buf->offset] & 0x10);
    macsec_hdr->tci_an.e    = !!(pkt_buf->buffer[pkt_buf->offset] & 0x08);
    macsec_hdr->tci_an.c    = !!(pkt_buf->buffer[pkt_buf->offset] & 0x04);
    macsec_hdr->tci_an.an   = (pkt_buf->buffer[pkt_buf->offset] & 0x03);

    pkt_buf->offset ++;

    pkt_buffer_decode_byte(pkt_buf, &macsec_hdr->sl);

    // short length is over 48 bytes
    if (macsec_hdr->sl > NETOS_MACSEC_SL_LEN) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_MACSEC_INVAL_SL);
        return NETOS_STATUS_MACSEC_MALFORMED_PKT;
    }

    if ((macsec_hdr->tci_an.sc) &&
        (pkt_buffer_remaining_rx_len(pkt_buf) < NETOS_MACSEC_SCI_LEN)) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_MACSEC_SHORT_SCI_LEN);
        return NETOS_STATUS_MACSEC_MALFORMED_PKT;
    }

    if (macsec_hdr->tci_an.sc) {
        pkt_buffer_decode_bytes(pkt_buf,
                                macsec_hdr->sci, NETOS_MACSEC_SCI_LEN);
    }

    pkt_buffer_decode_4_bytes(pkt_buf, &macsec_hdr->pn);
    macsec_hdr->data_len = (pkt_buf->rx_len - pkt_buf->offset) - NETOS_MACSEC_ICV_LEN;

    // E=1 but C can never be 0 if E=1.
    if (macsec_hdr->tci_an.e && (macsec_hdr->tci_an.c == 0)) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_MACSEC_INVAL_E_C_FLAGS);
        return NETOS_STATUS_MACSEC_INVAL_E_1_C_0;
    }

    if ((macsec_hdr->tci_an.e == 0) && (macsec_hdr->tci_an.c == 1)) {
        pkt_buffer_decode_2_bytes(pkt_buf, &macsec_hdr->ethertype);
    }

    if (pkt_buffer_remaining_rx_len(pkt_buf) < NETOS_MACSEC_ICV_LEN) {
        NETOS_PKT_BUFFER_SET_EVENT(pkt_buf,
                                   NETOS_EVENT_TYPE_DENY,
                                   NETOS_EVENT_DESC_MACSEC_SHORT_ICV_LEN);
        return NETOS_STATUS_MACSEC_MALFORMED_PKT;
    }

    uint32_t icv_offset  = pkt_buf->rx_len - NETOS_MACSEC_ICV_LEN;
    pkt_buf->rx_len     -= NETOS_MACSEC_ICV_LEN;
    memcpy(macsec_hdr->icv,
           &pkt_buf->buffer[icv_offset], NETOS_MACSEC_ICV_LEN);

    return ret;
}

netos_status_t netos_macsec_encode(netos_macsec_hdr_t *macsec_hdr, pkt_buffer_t *pkt_buf)
{
    pkt_buf->buffer[pkt_buf->offset] = macsec_hdr->tci_an.v     << 7;
    pkt_buf->buffer[pkt_buf->offset] |= macsec_hdr->tci_an.es   << 6;
    pkt_buf->buffer[pkt_buf->offset] |= macsec_hdr->tci_an.sc   << 5;
    pkt_buf->buffer[pkt_buf->offset] |= macsec_hdr->tci_an.scb  << 4;
    pkt_buf->buffer[pkt_buf->offset] |= macsec_hdr->tci_an.e    << 3;
    pkt_buf->buffer[pkt_buf->offset] |= macsec_hdr->tci_an.c    << 2;
    pkt_buf->buffer[pkt_buf->offset] |= macsec_hdr->tci_an.an;
    pkt_buf->offset ++;

    macsec_hdr->hdr_len = 0;

    uint8_t sl = macsec_hdr->sl;

    if (macsec_hdr->sl > 48) {
        sl = 0;
    }

    pkt_buffer_encode_byte(pkt_buf, sl);
    if (macsec_hdr->tci_an.sc) {
        pkt_buffer_encode_bytes(pkt_buf, macsec_hdr->sci, NETOS_MACSEC_SCI_LEN);
        macsec_hdr->hdr_len += NETOS_MACSEC_SCI_LEN;
    }

    pkt_buffer_encode_4_bytes(pkt_buf, macsec_hdr->pn);
    pkt_buffer_encode_2_bytes(pkt_buf, macsec_hdr->ethertype);
    macsec_hdr->hdr_len += NETOS_MACSEC_MIN_HDR_LEN;

    // caller must fill the tag in the caller after the GCM / GMAC

    return NETOS_STATUS_SUCCESS;
}

