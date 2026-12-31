#include "mka_hdr.h"
#include "mka.h"

static netos_status_t netos_mka_decode_basic_params(
                                netos_mka_hdr_t *mka_hdr,
                                pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;
    uint16_t len;

    if (pkt_buf->buffer[pkt_buf->offset] != NETOS_IEEE_8021X_2020_VERSION) {
        return NETOS_STATUS_MKA_MALFORMED_PKT;
    }

    if (pkt_buf->buffer[pkt_buf->offset + 1] != NETOS_IEEE_8021X_2020_TYPE_MKA) {
        return NETOS_STATUS_MKA_MALFORMED_PKT;
    }

    pkt_buf->offset += 2;

    pkt_buffer_decode_2_bytes(pkt_buf, &len);

    pkt_buffer_decode_byte(pkt_buf, &mka_hdr->bh.version);
    if (mka_hdr->bh.version != NETOS_MKA_VERSION) {
        return NETOS_STATUS_MKA_MALFORMED_PKT;
    }

    pkt_buffer_decode_byte(pkt_buf, &mka_hdr->bh.priority);

    mka_hdr->bh.key_server = !!(pkt_buf->buffer[pkt_buf->offset] & 0x80);

    return ret;
}

static netos_status_t netos_mka_decode_pp_paramset(
                                netos_mka_hdr_t *mka_hdr,
                                pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;

    return ret;
}

static netos_status_t netos_mka_decode_lp_paramset(
                                netos_mka_hdr_t *mka_hdr,
                                pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;

    return ret;
}

static netos_status_t netos_mka_decode_dist_sak_paramset(
                                netos_mka_hdr_t *mka_hdr,
                                pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;

    return ret;
}

static netos_status_t netos_mka_decode_macsec_sak_paramset(
                                netos_mka_hdr_t *mka_hdr,
                                pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;

    return ret;
}

static netos_status_t netos_mka_decode_icv_paramset(
                                netos_mka_hdr_t *mka_hdr,
                                pkt_buffer_t *pkt_buf)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;

    return ret;
}

netos_status_t netos_mka_decode(netos_mka_hdr_t *mka_hdr,
                                pkt_buffer_t *pkt_buf)
{
    netos_status_t ret;

    ret = netos_mka_decode_basic_params(mka_hdr, pkt_buf);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    mka_hdr->valid = 0;

    while (pkt_buf->offset < pkt_buf->rx_len) {
        uint8_t type;

        uint32_t remaining_rx_len = pkt_buffer_remaining_rx_len(pkt_buf);
        if (remaining_rx_len <= 1) {
            return NETOS_STATUS_MKA_MALFORMED_PKT;
        }

        pkt_buffer_decode_byte(pkt_buf, &type);
        switch (type) {
            case NETOS_MKA_LP_PARAMSET_TYPE:
                ret = netos_mka_decode_lp_paramset(mka_hdr, pkt_buf);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }

                mka_hdr->valid |= NETOS_MKA_LP_VALID;
            break;
            case NETOS_MKA_PP_PARAMSET_TYPE:
                ret = netos_mka_decode_pp_paramset(mka_hdr, pkt_buf);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }

                mka_hdr->valid |= NETOS_MKA_PP_VALID;
            break;
            case NETOS_MKA_MACSEC_SAK_PARAMSET_TYPE:
                ret = netos_mka_decode_macsec_sak_paramset(mka_hdr, pkt_buf);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }

                mka_hdr->valid |= NETOS_MKA_MP_VALID;
            break;
            case NETOS_MKA_DIST_SAK_PARAMSET_TYPE:
                ret = netos_mka_decode_dist_sak_paramset(mka_hdr, pkt_buf);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }

                mka_hdr->valid |= NETOS_MKA_DP_VALID;
            break;
            case NETOS_MKA_ICV_PARAMSET_TYPE:
                ret = netos_mka_decode_icv_paramset(mka_hdr, pkt_buf);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }

                mka_hdr->valid |= NETOS_MKA_ICV_VALID;
            break;
            default:
                return NETOS_STATUS_MKA_MALFORMED_PKT;
        }
    }

    return ret;
}

