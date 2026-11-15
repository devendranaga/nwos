#include "pkt_buffer.h"
#include "protocols.h"
#include "atu.h"
#include "arp.h"
#include "ip.h"
#include "packet_parser.h"
#include "parser_thread_ctx.h"
#include "ethertypes.h"
#include "statistics_ctx.h"
#include "netos_config.h"
#include "netos_log.h"
#include "netos_status.h"
#include "netos_config.h"
#include "checksum.h"
#include "checksum_l4.h"
#include "event_info.h"

netos_status_t netos_parse_frame(pkt_buffer_t *pkt_buf,
                                 netos_packet_data_t *parsed_data)
{
    netos_config_t *config = parsed_data->netos_config;
    netos_status_t ret = NETOS_STATUS_SUCCESS;
    uint16_t ethertype = 0;
    uint32_t i = 0;
    uint16_t vlan_id = 0;

    parsed_data->has_l2_protocol = false;

    ret = netos_eth_decode(&parsed_data->eh, pkt_buf);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ethertype = parsed_data->eh.ethertype;

check_ethertype:
    if (i > (NETOS_MAX_VLAN_TUNNELS - 1)) {
        return NETOS_STATUS_VLAN_MAX_TUNNELS;
    }

    if ((ethertype == NETOS_ETHERTYPE_VLAN) ||
        (ethertype == NETOS_ETHERTYPE_NON_STD_VLAN) ||
        (ethertype == NETOS_ETHERTYPE_8021AD)) {

        parsed_data->vlan_hdr[i].vlan_ethertype = ethertype;
        ret = netos_vlan_decode(&parsed_data->vlan_hdr[i], pkt_buf);
        if (ret == NETOS_STATUS_SUCCESS) {
            parsed_data->has_l2_protocol = true;
            ethertype = parsed_data->vlan_hdr[i].ethertype;
            i ++;

            if (vlan_id == 0) {
                vlan_id = parsed_data->vlan_hdr[0].vlan_id;
            }
            goto check_ethertype;
        }
    }

    parsed_data->n_vlans = i;

    // forwarding is only valid for more than one interface
    if (config->n_if_config > 1) {
        // add an ATU entry
        netos_swt_atu_entry_add(parsed_data->eh.src,
                                pkt_buf->in_intf,
                                NETOS_ATU_VLAN_MODE_NONE,
                                vlan_id);
    }

    if (ethertype == NETOS_ETHERTYPE_MACSEC) {
        ret = netos_macsec_decode(&parsed_data->macsec_hdr, pkt_buf);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }

        if (parsed_data->macsec_hdr.tci_an.e == 0) {
            parsed_data->has_l2_protocol = true;
        }
    }

    parsed_data->ethertype = ethertype;

    if (ethertype == NETOS_ETHERTYPE_ARP) {
        // Decode ARP frame
        ret = netos_arp_decode(&parsed_data->arp_hdr, pkt_buf);
        if (ret == NETOS_STATUS_SUCCESS) {

            // Process ARP frame
            ret = netos_arp_rx_process(pkt_buf, parsed_data);
            if (ret == NETOS_STATUS_SUCCESS) {
                netos_statistics_inc_arp_ingress(NETOS_GET_STATS_PTR(parsed_data));
                parsed_data->has_l2_protocol = true;
            }

        } else {
            netos_statistics_inc_n_arp_fail();
            return ret;
        }

        netos_statistics_inc_arp_rx();

    } else if (ethertype == NETOS_ETHERTYPE_IPV4) {
        ret = netos_ipv4_decode(&parsed_data->l3.ipv4_hdr, pkt_buf);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }

        netos_statistics_inc_ipv4_ingress(NETOS_GET_STATS_PTR(parsed_data));
        parsed_data->protocol = parsed_data->l3.ipv4_hdr.protocol;

        ret = netos_ipv4_rx_process(pkt_buf, parsed_data);

    } else if (ethertype == NETOS_ETHERTYPE_IPV6) {
        ret = netos_ipv6_decode(&parsed_data->l3.ipv6_hdr, pkt_buf);
        if (ret != NETOS_STATUS_SUCCESS) {
            return ret;
        }

        netos_statistics_inc_ipv6_ingress(NETOS_GET_STATS_PTR(parsed_data));
        parsed_data->protocol = parsed_data->l3.ipv6_hdr.nh;

        ret = netos_ipv6_rx_process(pkt_buf, parsed_data);
    }

    return ret;
}

