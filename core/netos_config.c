#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <libxml2/libxml/parser.h>
#include <libxml2/libxml/tree.h>

#include "netos_status.h"
#include "netos_config.h"
#include "netos_log.h"
#include "common.h"

static netos_status_t netos_config_parse_interface_config(netos_config_t *config,
                                                          xmlDocPtr doc, xmlNode *node)
{
    xmlNode *iter;
    uint32_t index = 0;

    for (iter = node->children; iter; iter = iter->next) {
        if ((iter->type == XML_ELEMENT_NODE) &&
            (strcmp((const char *)iter->name, "interface") == 0)) {
            xmlChar *val = xmlNodeListGetString(doc, iter->children, 1);
            if (!val) {
                return NETOS_STATUS_CONFIG_INVAL_XML;
            }

            // validate if index > MAX and return error / unsupported
            if (index >= NETOS_IFLIST_MAX) {
                netos_log_error("Too many interfaces > %d", NETOS_IFLIST_MAX);
                return NETOS_STATUS_CONFIG_INVAL_XML;
            }

            config->if_config[index].ifname = strdup((char *)val);
            index ++;
            xmlFree(val);
        }
    }

    config->n_if_config = index;
    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_config_get_string(char **str_ptr,
                                              xmlDocPtr doc, xmlNode *node)
{
    xmlChar *val = xmlNodeListGetString(doc, node->children, 1);

    if (!val) {
        return NETOS_STATUS_CONFIG_INVAL_XML;
    }

    *str_ptr = strdup((char *)val);

    xmlFree(val);
    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_config_get_u32(uint32_t *u32_ptr,
                                           xmlDocPtr doc, xmlNode *node)
{
    char *err_ptr = NULL;
    xmlChar *val = xmlNodeListGetString(doc, node->children, 1);

    if (!val) {
        return NETOS_STATUS_CONFIG_INVAL_XML;
    }

    *u32_ptr = strtoul((const char *)val, &err_ptr, 10);
    if (err_ptr && *err_ptr != '\0') {
        xmlFree(val);
        return NETOS_STATUS_CONFIG_INVAL_XML;
    }

    xmlFree(val);
    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_config_get_bool(bool *bool_ptr,
                                            xmlDocPtr doc, xmlNode *node)
{
    netos_status_t ret = NETOS_STATUS_SUCCESS;
    xmlChar *val = xmlNodeListGetString(doc, node->children, 1);

    if (!val) {
        return NETOS_STATUS_CONFIG_INVAL_XML;
    }

    if (!strcasecmp((const char *)val, "true")) {
        *bool_ptr = true;
    } else if (!strcasecmp((const char *)val, "false")) {
        *bool_ptr = false;
    } else {
        ret = NETOS_STATUS_CONFIG_INVAL_XML;
    }

    xmlFree(val);
    return ret;
}

static netos_status_t netos_config_parse_rx_buffer_pool_size(netos_config_t *config,
                                                             xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->rx_pkt_buffer_pool_len,
                                doc, node);
}

static netos_status_t
netos_config_get_arp_cache_size(netos_config_t *config,
                                xmlDocPtr doc, xmlNode *node)
{
    netos_status_t ret;

    ret = netos_config_get_u32(&config->protocol_config.arp_config.arp_cache_size,
                               doc, node);
    if ((ret == NETOS_STATUS_SUCCESS) &&
        (config->protocol_config.arp_config.arp_cache_size == 0)) {
        ret = NETOS_STATUS_CONFIG_ARP_CACHE_SIZE_TOO_SMALL;
    }

    return ret;
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} arp_config_callbacks[] = {
    { "arp_cache_size", netos_config_get_arp_cache_size }
};

static netos_status_t
netos_config_parse_arp_config(netos_config_t *config,
                              xmlDocPtr doc, xmlNode *node)
{
    xmlNode *iter;
    netos_status_t ret = NETOS_STATUS_CONFIG_INVAL_XML;

    for (iter = node->children; iter; iter = iter->next) {
        if (iter->type == XML_ELEMENT_NODE) {
            for (uint32_t i = 0; i < sizeof(arp_config_callbacks) /
                                     sizeof(arp_config_callbacks[0]); i ++) {
                if (strcmp((const char *)iter->name, arp_config_callbacks[i].name) == 0) {
                    ret = arp_config_callbacks[i].callback_fn(config, doc, iter);
                    if (ret != NETOS_STATUS_SUCCESS) {
                        return ret;
                    }
                }
            }
        }
    }

    return ret;
}

static netos_status_t
netos_config_get_ipv4_drop_fragments(netos_config_t *config,
                                     xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_bool(&config->protocol_config.ipv4_config.drop_fragments,
                                 doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} ipv4_config_callbacks[] = {
    { "drop_fragments", netos_config_get_ipv4_drop_fragments }
};

static netos_status_t
netos_config_parse_ipv4_config(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    xmlNode *iter;
    netos_status_t ret = NETOS_STATUS_CONFIG_INVAL_XML;

    for (iter = node->children; iter; iter = iter->next) {
        if (iter->type == XML_ELEMENT_NODE) {
            for (uint32_t i = 0; i < sizeof(ipv4_config_callbacks) /
                                     sizeof(ipv4_config_callbacks[0]); i ++) {
                if (strcmp((const char *)iter->name, ipv4_config_callbacks[i].name) == 0) {
                    ret = ipv4_config_callbacks[i].callback_fn(config, doc, iter);
                    if (ret != NETOS_STATUS_SUCCESS) {
                        return ret;
                    }
                }
            }
        }
    }

    return ret;
}

static netos_status_t
netos_config_get_icmp_echo_payload_len(netos_config_t *config,
                                       xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->protocol_config.icmp_config.echo_payload_len,
                                doc, node);
}

static netos_status_t
netos_config_get_ignore_all_echo_req(netos_config_t *config,
                                     xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_bool(&config->protocol_config.icmp_config.ignore_all_echo_req,
                                 doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} icmp_config_callbacks[] = {
    { "min_echo_payload_len",       netos_config_get_icmp_echo_payload_len },
    { "ignore_all_echo_requests",   netos_config_get_ignore_all_echo_req },
};

static netos_status_t
netos_config_parse_icmp_config(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    xmlNode *iter;
    netos_status_t ret = NETOS_STATUS_CONFIG_INVAL_XML;

    for (iter = node->children; iter; iter = iter->next) {
        if (iter->type == XML_ELEMENT_NODE) {
            for (uint32_t i = 0; i < sizeof(icmp_config_callbacks) /
                                     sizeof(icmp_config_callbacks[0]); i ++) {
                if (strcmp((const char *)iter->name,
                           icmp_config_callbacks[i].name) == 0) {
                    ret = icmp_config_callbacks[i].callback_fn(config, doc, iter);
                    if (ret != NETOS_STATUS_SUCCESS) {
                        return ret;
                    }
                }
            }
        }
    }

    return ret;
}

static netos_status_t
netos_config_parse_secy_ifname(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_secy_cipher_suite(netos_config_t *config,
                                     xmlDocPtr doc, xmlNode *node)
{
    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_secy_tx_sc_config(netos_config_t *config,
                                     xmlDocPtr doc, xmlNode *node)
{
    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_secy_rx_sc_config(netos_config_t *config,
                                     xmlDocPtr doc, xmlNode *node)
{
    return NETOS_STATUS_SUCCESS;
}

static const struct {
    const char *name;
    netos_status_t (*callback_fn)(netos_config_t *config,
                                  xmlDocPtr doc, xmlNode *node);
} secy_config_callbacks[] = {
    { "ifname", netos_config_parse_secy_ifname },
    { "cipher_suite", netos_config_parse_secy_cipher_suite },
    { "tx_sc_config", netos_config_parse_secy_tx_sc_config },
    { "rx_sc_config", netos_config_parse_secy_rx_sc_config },
};

static netos_status_t
netos_config_parse_secy_config(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    xmlNode *iter;
    netos_status_t ret = NETOS_STATUS_SUCCESS;
    uint32_t i;

    for (iter = node->children; iter; iter = iter->next) {
        if (iter->type == XML_ELEMENT_NODE) {
            for (i = 0; i < NETOS_SIZEOF_ARRAY(secy_config_callbacks); i ++) {
                if (strcmp((const char *)iter->name,
                            secy_config_callbacks[i].name) == 0) {
                    ret = secy_config_callbacks[i].callback_fn(config, doc, iter);
                    if (ret != NETOS_STATUS_SUCCESS) {
                        return ret;
                    }
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_macsec_config(netos_config_t *config,
                                 xmlDocPtr doc, xmlNode *node)
{
    xmlNode *iter;
    netos_status_t ret = NETOS_STATUS_SUCCESS;

    for (iter = node->children; iter; iter = iter->next) {
        if (iter->type == XML_ELEMENT_NODE) {
            if (strcmp((const char *)iter->name, "secy") == 0) {
                ret = netos_config_parse_secy_config(config, doc, iter);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return ret;
}

static netos_status_t netos_config_get_udp_checksum(netos_config_t *config,
                                                    xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_bool(&config->protocol_config.udp_config.allow_zero_checksum,
                                 doc,
                                 node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} udp_config_callbacks[] = {
    { "allow_zero_checksum", netos_config_get_udp_checksum },
};

static netos_status_t
netos_config_parse_udp_config(netos_config_t *config,
                              xmlDocPtr doc, xmlNode *node)
{
    xmlNode *iter;
    netos_status_t ret = NETOS_STATUS_CONFIG_INVAL_XML;

    for (iter = node->children; iter; iter = iter->next) {
        if (iter->type == XML_ELEMENT_NODE) {
            for (uint32_t i = 0; i < NETOS_SIZEOF_ARRAY(udp_config_callbacks); i ++) {
                if (strcmp((const char *)iter->name,
                           udp_config_callbacks[i].name) == 0) {
                    ret = udp_config_callbacks[i].callback_fn(config, doc, iter);
                    if (ret != NETOS_STATUS_SUCCESS) {
                        return ret;
                    }
                }
            }
        }
    }

    return ret;
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} protocol_config_callbacks[] = {
    { "arp",    netos_config_parse_arp_config },
    { "ipv4",   netos_config_parse_ipv4_config },
    { "icmp",   netos_config_parse_icmp_config },
    { "macsec", netos_config_parse_macsec_config },
    { "udp",    netos_config_parse_udp_config }
};

static netos_status_t
netos_config_parse_protocol_config(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < sizeof(protocol_config_callbacks) /
                                 sizeof(protocol_config_callbacks[0]); i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name,
                        protocol_config_callbacks[i].name) == 0)) {
                ret = protocol_config_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_get_pfifo_max_packets(netos_config_t *config,
                                     xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.pfifo.max_pkts,
                                doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} pfifo_config_callbacks[] = {
    { "max_packets", netos_config_get_pfifo_max_packets }
};

static netos_status_t
netos_config_parse_pfifo_config(netos_config_t *config,
                                xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < NETOS_SIZEOF_ARRAY(pfifo_config_callbacks); i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name, pfifo_config_callbacks[i].name) == 0)) {
                ret = pfifo_config_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_get_queue1_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[0],
                                doc, node);
}

static netos_status_t
netos_config_get_queue2_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[1],
                                doc, node);
}

static netos_status_t
netos_config_get_queue3_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[2],
                                doc, node);
}

static netos_status_t
netos_config_get_queue4_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[3],
                                doc, node);
}

static netos_status_t
netos_config_get_queue5_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[4],
                                doc, node);
}

static netos_status_t
netos_config_get_queue6_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[5],
                                doc, node);
}

static netos_status_t
netos_config_get_queue7_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[6],
                                doc, node);
}

static netos_status_t
netos_config_get_queue8_weight(netos_config_t *config,
                               xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->egress_ctrl.rr.weights[7],
                                doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} wrr_config_callbacks[] = {
    { "queue_1_weight", netos_config_get_queue1_weight },
    { "queue_2_weight", netos_config_get_queue2_weight },
    { "queue_3_weight", netos_config_get_queue3_weight },
    { "queue_4_weight", netos_config_get_queue4_weight },
    { "queue_5_weight", netos_config_get_queue5_weight },
    { "queue_6_weight", netos_config_get_queue6_weight },
    { "queue_7_weight", netos_config_get_queue7_weight },
    { "queue_8_weight", netos_config_get_queue8_weight },
};

static netos_status_t
netos_config_parse_wrr_config(netos_config_t *config,
                              xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < NETOS_SIZEOF_ARRAY(wrr_config_callbacks); i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name, wrr_config_callbacks[i].name) == 0)) {
                ret = wrr_config_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} egress_config_callbacks[] = {
    { "pfifo",      netos_config_parse_pfifo_config },
    { "wrr",        netos_config_parse_wrr_config },
};

static netos_status_t
netos_config_parse_egress_config(netos_config_t *config,
                                 xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0;
             i < NETOS_SIZEOF_ARRAY(egress_config_callbacks);
             i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name,
                        egress_config_callbacks[i].name) == 0)) {
                ret = egress_config_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_config_parse_event_tx_timer_val(netos_config_t *config,
                                                            xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&config->event_config.tx_timer_intvl_sec,
                                doc, node);
}

static netos_status_t netos_config_parse_store_events(netos_config_t *config,
                                                      xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_bool(&config->event_config.store_events,
                                 doc, node);
}

static netos_status_t netos_config_parse_event_storage_file(netos_config_t *config,
                                                            xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_string(&config->event_config.storage_file,
                                   doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} event_config_callbacks[] = {
    { "event_transmit_timer_intvl_sec",     netos_config_parse_event_tx_timer_val },
    { "store_events",                       netos_config_parse_store_events },
    { "event_storage_file",                 netos_config_parse_event_storage_file },
};

static netos_status_t
netos_config_parse_event_config(netos_config_t *config,
                                xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < NETOS_SIZEOF_ARRAY(event_config_callbacks); i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name,
                        event_config_callbacks[i].name) == 0)) {
                ret = event_config_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_rule_file(netos_config_t *config,
                             xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_string(&config->fw_config.rule_file, doc, node);
}

static netos_status_t
netos_config_parse_firewall_mode_enable(netos_config_t *config,
                                        xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_bool(&config->fw_config.enable, doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} firewall_mode_callbacks[] = {
    { "enable",     netos_config_parse_firewall_mode_enable },
    { "rule_file",  netos_config_parse_rule_file },
};

static netos_status_t
netos_config_parse_firewall_mode(netos_config_t *config,
                                 xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < NETOS_SIZEOF_ARRAY(firewall_mode_callbacks); i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name,
                        firewall_mode_callbacks[i].name) == 0)) {
                ret = firewall_mode_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_mirror_enable(netos_config_t *config,
                                 xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_bool(&config->mirror_config.enable, doc, node);
}

static netos_status_t
netos_config_parse_mirror_ifname(netos_config_t *config,
                                 xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_string(&config->mirror_config.mirror_ifname, doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} mirror_callbacks[] = {
    { "mirror_enable",      netos_config_parse_mirror_enable },
    { "mirror_ifname",      netos_config_parse_mirror_ifname },
};

static netos_status_t
netos_config_parse_mirror_config(netos_config_t *config,
                                 xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < NETOS_SIZEOF_ARRAY(mirror_callbacks); i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name,
                        mirror_callbacks[i].name) == 0)) {
                ret = mirror_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_vlan_entry_interface(netos_vlan_entry_t *entry,
                                        xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_string(&entry->ifname, doc, node);
}

static netos_status_t
netos_config_parse_vlan_entry_in_vid(netos_vlan_entry_t *entry,
                                     xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&entry->ingress_vid, doc, node);
}

static netos_status_t
netos_config_parse_vlan_entry_out_vid(netos_vlan_entry_t *entry,
                                      xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_u32(&entry->egress_vid, doc, node);
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_vlan_entry_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} vlan_entry_callbacks[] = {
    { "interface",  netos_config_parse_vlan_entry_interface },
    { "in_vid",     netos_config_parse_vlan_entry_in_vid },
    { "out_vid",    netos_config_parse_vlan_entry_out_vid },
};

static netos_status_t
netos_config_parse_vlan_entry(netos_config_t *config,
                              xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_vlan_entry_t entry = {
        .ifname         = NULL,
        .ingress_vid    = 0xffff,
        .egress_vid     = 0xffff,
        .next           = NULL
    };
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < NETOS_SIZEOF_ARRAY(vlan_entry_callbacks); i ++) {
            if (node_ptr->type == XML_ELEMENT_NODE) {
                if (strcmp((const char *)node_ptr->name,
                           vlan_entry_callbacks[i].name) == 0) {
                    ret = vlan_entry_callbacks[i].callback_fn(&entry, doc, node_ptr);
                    if (ret != NETOS_STATUS_SUCCESS) {
                        return ret;
                    }
                }

                if ((entry.ifname != NULL) &&
                    (entry.ingress_vid != 0xffff) && (entry.egress_vid != 0xffff)) {
                    netos_vlan_entry_t *entry_ptr;

                    entry_ptr = calloc(1, sizeof(netos_vlan_entry_t));
                    if (!entry_ptr) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }
                    entry_ptr->ifname       = strdup(entry.ifname);
                    entry_ptr->ingress_vid  = entry.ingress_vid;
                    entry_ptr->egress_vid   = entry.egress_vid;

                    // add the entry
                    entry_ptr->next = config->vlan_table_config.entries;
                    config->vlan_table_config.entries = entry_ptr;

                    free(entry.ifname);

                    memset(&entry, 0, sizeof(netos_vlan_entry_t));
                    entry.ingress_vid   = 0xffff;
                    entry.egress_vid    = 0xffff;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_parse_vlan_table(netos_config_t *config,
                              xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        if ((node_ptr->type == XML_ELEMENT_NODE) &&
            (strcmp((const char *)node_ptr->name, "vlan_entry") == 0)) {
            ret = netos_config_parse_vlan_entry(config, doc, node_ptr);
            if (ret != NETOS_STATUS_SUCCESS) {
                return ret;
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t
netos_config_logging_parse_enable_syslog(netos_config_t *config,
                                         xmlDocPtr doc, xmlNode *node)
{
    return netos_config_get_bool(&config->log_config.enable_syslog,
                                 doc, node);
}

static struct {
    const char      *name;
    bool            found;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} logging_metadata[] = {
    { "enable_syslog", false, netos_config_logging_parse_enable_syslog },
};

static netos_status_t netos_config_parse_logging(netos_config_t *config,
                                                 xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    uint32_t i;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (i = 0; i < NETOS_SIZEOF_ARRAY(logging_metadata); i ++) {
            if (node_ptr->type == XML_ELEMENT_NODE) {
                if (!strcmp((const char *)(node_ptr->name), logging_metadata[i].name)) {
                    ret = logging_metadata[i].callback_fn(config, doc, node_ptr);
                    if (ret != NETOS_STATUS_SUCCESS) {
                        return ret;
                    }
                    logging_metadata[i].found = true;
                }
            }
        }
    }

    for (i = 0; i < NETOS_SIZEOF_ARRAY(logging_metadata); i ++) {
        if (logging_metadata[i].found == false) {
            return NETOS_STATUS_CONFIG_ITEM_NOT_FOUND;
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static const struct {
    const char      *name;
    netos_status_t  (*callback_fn)(netos_config_t *config,
                                   xmlDocPtr doc, xmlNode *node);
} config_callbacks[] = {
    { "interface_list",         netos_config_parse_interface_config },
    { "rx_buffer_pool_size",    netos_config_parse_rx_buffer_pool_size },
    { "protocols",              netos_config_parse_protocol_config },
    { "mirror",                 netos_config_parse_mirror_config },
    { "egress_control",         netos_config_parse_egress_config },
    { "events",                 netos_config_parse_event_config },
    { "firewall_mode",          netos_config_parse_firewall_mode },
    { "vlan_table",             netos_config_parse_vlan_table },
    { "logging",                netos_config_parse_logging },
};

static netos_status_t
netos_config_parse_config_callbacks(netos_config_t *config,
                                    xmlDocPtr doc, xmlNode *node)
{
    xmlNode *node_ptr;
    netos_status_t ret;

    for (node_ptr = node->children; node_ptr; node_ptr = node_ptr->next) {
        for (uint32_t i = 0; i < sizeof(config_callbacks) /
                                 sizeof(config_callbacks[0]); i ++) {
            if ((node_ptr->type == XML_ELEMENT_NODE) &&
                (strcmp((const char *)node_ptr->name,
                        config_callbacks[i].name) == 0)) {
                ret = config_callbacks[i].callback_fn(config, doc, node_ptr);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    return NETOS_STATUS_SUCCESS;
}

#define NETOS_CONFIG_CLEAR(__config) do {\
    __config->fw_config.rule_file = NULL;\
    __config->vlan_table_config.entries = NULL;\
} while (0)

netos_status_t netos_config_parse(netos_config_t *config, const char *config_path)
{
    netos_status_t ret;
    xmlDocPtr doc;

    if (!config || !config_path) {
        return NETOS_STATUS_CONFIG_INVAL_XML;
    }

    doc = xmlReadFile(config_path, NULL, 0);
    if (!doc) {
        return NETOS_STATUS_CONFIG_INVAL_XML;
    }

    xmlNode *root = xmlDocGetRootElement(doc);
    if (!root) {
        goto end;
    }

    if (strcmp((const char *)root->name, "configuration") != 0) {
        goto end;
    }

    NETOS_CONFIG_CLEAR(config);

    ret = netos_config_parse_config_callbacks(config, doc, root);
    if (ret != NETOS_STATUS_SUCCESS) {
        goto end;
    }

    xmlFreeDoc(doc);

    xmlCleanupParser();

    netos_config_print(config);

    return ret;

end:
    if (doc) {
        xmlFreeDoc(doc);
    }

    xmlCleanupParser();

    return NETOS_STATUS_CONFIG_INVAL_XML;
}

void netos_config_free(netos_config_t *config)
{
    uint32_t i;

    if (config) {
        for (i = 0; i < config->n_if_config; i ++) {
            if (config->if_config[i].ifname) {
                free(config->if_config[i].ifname);
            }
        }

        netos_vlan_entry_t *entry;
        netos_vlan_entry_t *prev;

        entry = config->vlan_table_config.entries;

        while (entry) {
            prev = entry;
            entry = entry->next;
            NETOS_VLAN_ENTRY_FREE(prev);
        }

        NETOS_EVENT_CONFIG_FREE(config->event_config);
        NETOS_FIREWALL_MODE_FREE(config->fw_config);
    }
}

void netos_config_print(const netos_config_t *config)
{
    uint32_t i;

    fprintf(stderr, "{\n");
    fprintf(stderr, "    ifconfig_list: {\n");
    for (i = 0; i < config->n_if_config; i ++) {
        fprintf(stderr, "        ifname: %s\n", config->if_config[i].ifname);
    }
    fprintf(stderr, "    }\n");
    fprintf(stderr, "    rx_buffer_pool_size: %d\n", config->rx_pkt_buffer_pool_len);
    fprintf(stderr, "    events: {\n");
    fprintf(stderr, "        event_transmit_timer_intvl_sec: %d\n", config->event_config.tx_timer_intvl_sec);
    fprintf(stderr, "        store_events: %d\n", config->event_config.store_events);
    fprintf(stderr, "        storage_file: %s\n", config->event_config.storage_file);
    fprintf(stderr, "    }\n");
    fprintf(stderr, "    protocols: {\n");
    fprintf(stderr, "        arp: {\n");
    fprintf(stderr, "            arp_cache_size: %d\n",
                    config->protocol_config.arp_config.arp_cache_size);
    fprintf(stderr, "        }\n");
    fprintf(stderr, "        ipv4: {\n");
    fprintf(stderr, "            drop_fragments: %s\n",
                    config->protocol_config.ipv4_config.drop_fragments ? "True": "False");
    fprintf(stderr, "        }\n");
    fprintf(stderr, "        icmp: {\n");
    fprintf(stderr, "            min_echo_payload_len: %d\n",
                    config->protocol_config.icmp_config.echo_payload_len);
    fprintf(stderr, "            ignore_all_echo_req: %d\n",
                    config->protocol_config.icmp_config.ignore_all_echo_req);
    fprintf(stderr, "        }\n");
    fprintf(stderr, "    }\n");
    fprintf(stderr, "    vlan_table: {\n");
    for (netos_vlan_entry_t *entry = config->vlan_table_config.entries;
         entry;
         entry = entry->next) {
        fprintf(stderr, "        vlan_entry: {\n");
        fprintf(stderr, "            ifname: %s\n", entry->ifname);
        fprintf(stderr, "            ingress_vid: %d\n", entry->ingress_vid);
        fprintf(stderr, "            egress_vid: %d\n", entry->egress_vid);
        fprintf(stderr, "        }\n");
    }
    fprintf(stderr, "    }\n");
    fprintf(stderr, "    mirror: {\n");
    fprintf(stderr, "        mirror_enable: %d\n", config->mirror_config.enable);
    if (config->mirror_config.mirror_ifname) {
        fprintf(stderr, "        mirror_ifname: %s\n", config->mirror_config.mirror_ifname);
    } else {
        fprintf(stderr, "        mirror_ifname: NULL\n");
    }
    fprintf(stderr, "    }\n");
    fprintf(stderr, "    egress_control: {\n");
    fprintf(stderr, "        pfifo:{\n");
    fprintf(stderr, "            max_packets: %d\n",
                    config->egress_ctrl.pfifo.max_pkts);
    fprintf(stderr, "        }\n");
    fprintf(stderr, "        rr:{\n");
    for (i = 0; i < 8; i ++) {
        fprintf(stderr, "            queue1_weight[%d]: %d\n", i, config->egress_ctrl.rr.weights[i]);
    }
    fprintf(stderr, "        }\n");
    fprintf(stderr, "    }\n");
    fprintf(stderr, "    logging: {\n");
    fprintf(stderr, "        enable_syslog: %s\n",
                    config->log_config.enable_syslog ? "True": "False");
    fprintf(stderr, "    }\n");
    fprintf(stderr, "    firewall_mode: {\n");
    fprintf(stderr, "        enable: %d\n", config->fw_config.enable);
    if (config->fw_config.rule_file) {
        fprintf(stderr, "        rule_file: %s\n", config->fw_config.rule_file);
    }
    fprintf(stderr, "    }\n");
    fprintf(stderr, "}\n");
}

