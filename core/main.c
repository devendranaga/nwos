#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <getopt.h>
#include <signal.h>

#include "ethertypes.h"
#include "arp.h"
#include "macsec.h"
#include "ip.h"
#include "netos_log.h"
#include "atu.h"
#include "rules_config.h"
#include "netos_config.h"
#include "ctrl_intf.h"
#include "backtrace.h"
#include "cpu_affinity.h"
#include "statistics_ctx.h"
#include "perf_intf.h"
#include "netos_main.h"

static void netos_usage(const char *progname)
{
    fprintf(stderr, "NetOS Daemon <%s> -f <config file>\n", progname);
}

static netos_status_t netos_parse_cmdargs(int argc, char **argv, netos_cmdargs_t *cmdargs)
{
    int ret;

    cmdargs->config_file = NULL;

    while ((ret = getopt(argc, argv, "f:")) != -1) {
        switch (ret) {
            case 'f':
                if (cmdargs->config_file) { free(cmdargs->config_file); }
                cmdargs->config_file = strdup(optarg);
            break;
            default:
                netos_usage(argv[0]);
                return -1;
        }
    }

    return NETOS_STATUS_SUCCESS;
}

static void netos_free_cmdargs(netos_cmdargs_t *cmdargs)
{
    if (cmdargs) {
        if (cmdargs->config_file) { free(cmdargs->config_file); }
    }
}

static void *netos_intf_rx_callback(void *cbdata)
{
    netos_intf_t *intf = cbdata;
    ssize_t ret;

    netos_log_info("Rx thread for [%s] ready\n", intf->ifname);

    while (1) {
        pkt_buffer_t *rx_buf = netos_buffer_pool_get_buffer(intf->parser_thr->rx_pool);
        if (!rx_buf) {
            //netos_log_warn("Out of rx buffers.. retry\n");
            netos_statistics_inc_dropped_no_bufs(intf->raw->stats_ctx);
            continue;
        }

        NETOS_PERF_EVENT_INITIALIZE(rx_buf->perf_evt);

        NETOS_PERF_EVENT_START(rx_buf->perf_evt);

        rx_buf->event_type = NETOS_EVENT_TYPE_INVAL;
        rx_buf->event_desc = NETOS_EVENT_DESC_INVAL;

        ret = netos_raw_socket_rx(intf->raw, rx_buf->buffer, sizeof(rx_buf->buffer));
        if (ret <= 0) {
            // receive invalid or the outoging packet is received, give back the buffer to the pool
            netos_buffer_pool_put_buffer(intf->parser_thr->rx_pool, rx_buf);
            continue;
        }

        // increment rx counter for thsi interface
        netos_statistics_inc_rx(intf->raw->stats_ctx);

        rx_buf->in_intf = intf->raw;
        clock_gettime(CLOCK_REALTIME, &rx_buf->rx_ts);
        rx_buf->rx_len = ret;

        pthread_mutex_lock(&intf->parser_thr->parse_q_lock);
        pkt_buffer_ref_count_up(rx_buf);
        netos_ring_add(&intf->parser_thr->parse_ring, rx_buf);
        pthread_cond_signal(&intf->parser_thr->parse_q_cond);
        pthread_mutex_unlock(&intf->parser_thr->parse_q_lock);
    }

    return NULL;
}

static void netos_update_rx_event(const netos_parser_thread_t *parse_thr, pkt_buffer_t *pkt_buf)
{
    const netos_packet_data_t *parse_data = &parse_thr->protocol_ctx.parsed_data;
    netos_event_info_t *evt_info;

    if ((pkt_buf->event_type == NETOS_EVENT_TYPE_INVAL) ||
        (pkt_buf->event_desc == NETOS_EVENT_DESC_INVAL)) {
        return;
    }

    // all the new events will be dropped if we do not have a free buffer
    evt_info = netos_event_mgr_get_evt_buf();
    if (!evt_info) {
        // there is no event buffer space, clear out the current event
        pkt_buf->event_type = 0;
        pkt_buf->event_desc = 0;
        return;
    }

    NETOS_EVENT_INFO_CREATE(evt_info,
                            parse_thr->ifname,
                            pkt_buf->rx_ts.tv_sec,
                            pkt_buf->rx_ts.tv_nsec,
                            pkt_buf->event_type,
                            pkt_buf->event_desc,
                            pkt_buf->rx_len);
    // update the ip fields because ipv4 exist
    if (NETOS_IS_IPV4_FRAME(parse_data)) {
        NETOS_EVENT_INFO_SET_IPV4_FIELDS(evt_info,
                                         parse_data->l3.ipv4_hdr.src_ipaddr,
                                         parse_data->l3.ipv4_hdr.dst_ipaddr);
    }

    if (NETOS_IS_TCP_PROTOCOL(parse_data)) {
        NETOS_EVENT_INFO_SET_PORTS(evt_info,
                                   parse_data->protocol,
                                   parse_data->l4.tcp_hdr.src_port,
                                   parse_data->l4.tcp_hdr.dst_port);
    } else if (NETOS_IS_UDP_PROTOCOL(parse_data)) {
        NETOS_EVENT_INFO_SET_PORTS(evt_info,
                                   parse_data->protocol,
                                   parse_data->l4.udp_hdr.src_port,
                                   parse_data->l4.udp_hdr.dst_port);
    }

    netos_event_mgr_add_event(evt_info);
}

static void *netos_intf_parse_callback(void *cbdata)
{
    bool ring_empty;
    netos_parser_thread_t *parse_thr = cbdata;
    netos_status_t ret;

    parse_thr->term_signalled = false;

    netos_log_info("Parse callback started\n");

    while (1) {
        pthread_mutex_lock(&parse_thr->parse_q_lock);

        pkt_buffer_t *pkt;

        // if ring is empty wait for the signal from the rx thread
        ring_empty = NETOS_RING_EMPTY(parse_thr->parse_ring);

        if (!ring_empty) {
            // retrieve the rx from the head of the queue
            pkt = netos_ring_remove(&parse_thr->parse_ring);

            // once the pkt is removed from the ring, there is no need to
            // held the lock to perform parsing on the pkt
            pthread_mutex_unlock(&parse_thr->parse_q_lock);
            if (!pkt) {
                continue;
            }

            netos_parsed_frame_init(&parse_thr->protocol_ctx.parsed_data);
            parse_thr->protocol_ctx.parsed_data.this_thread = parse_thr;
            parse_thr->protocol_ctx.parsed_data.netos_config = parse_thr->netos_config;

            // parse the frame
            ret = netos_parse_frame(pkt, &parse_thr->protocol_ctx.parsed_data);
            if (ret != NETOS_STATUS_SUCCESS) {
                netos_update_rx_event(parse_thr, pkt);
            }
            NETOS_PERF_EVENT_END(pkt->perf_evt);
            netos_buffer_pool_put_buffer(parse_thr->rx_pool, pkt);

        } else {
            // wait until atleast one item is in ring
            pthread_cond_wait(&parse_thr->parse_q_cond, &parse_thr->parse_q_lock);
            pthread_mutex_unlock(&parse_thr->parse_q_lock);
        }
        if (parse_thr->term_signalled) {
            netos_log_info("parse_callback: terminate signal received\n");
            break;
        }
    }

    return NULL;
}

static netos_intf_t *netos_initialize_interface(network_if_config_t *intf_config,
                                                netos_config_t *config)
{
    netos_intf_t *intf;
    netos_status_t ret;

    intf = calloc(1, sizeof(netos_intf_t));
    if (!intf) {
        netos_log_error("failed to initialize the interface\n");
        return NULL;
    }

    intf->ifname = strdup(intf_config->ifname);
    if (!intf->ifname) {
        goto err;
    }

    // initialize the raw socket.. probably doing raw socket is
    // not a  bright idea, but could do better interface someday.
    intf->raw = netos_raw_socket_init(intf_config->ifname);
    if (!intf->raw) {
        netos_log_error("failed to initialize the raw socket\n");
        goto err;
    }

    netos_log_info("raw socket on [%s] create ok\n", intf_config->ifname);
    netos_log_info("-------------------------------------\n");
    netos_log_info("\t ifname:  \t %s\n", intf->raw->ifname);
    netos_log_info("\t mac:     \t %02x:%02x:%02x:%02x:%02x:%02x\n",
                   intf->raw->mac[0], intf->raw->mac[1],
                   intf->raw->mac[2], intf->raw->mac[3],
                   intf->raw->mac[4], intf->raw->mac[5]);
    netos_log_info("\t ipaddr:  \t 0x%x\n", intf->raw->ipaddr);
    netos_log_info("\t ip6addr: \n");
    for (netos_ctl_ip6addr_t *ip6 = intf->raw->ip6addr_list; ip6; ip6 = ip6->next) {
        netos_log_info("\t\t\t %02x%02x:%02x%02x:%02x%02x:%02x%02x"
                       "%02x%02x:%02x%02x:%02x%02x:%02x%02x\n",
                       ip6->ip6addr[0], ip6->ip6addr[1],
                       ip6->ip6addr[2], ip6->ip6addr[3],
                       ip6->ip6addr[4], ip6->ip6addr[5],
                       ip6->ip6addr[6], ip6->ip6addr[7],
                       ip6->ip6addr[8], ip6->ip6addr[9],
                       ip6->ip6addr[10], ip6->ip6addr[11],
                       ip6->ip6addr[12], ip6->ip6addr[13],
                       ip6->ip6addr[14], ip6->ip6addr[15]);
    }
    netos_log_info("\t ifindex: \t %d\n", intf->raw->ifindex);
    netos_log_info("\t MTU:     \t %d\n", intf->raw->mtu);
    netos_log_info("-------------------------------------\n");

    intf->raw->stats_ctx = netos_statistics_add(intf_config->ifname);
    if (!intf->raw->stats_ctx) {
        netos_log_error("Failed to add statistics pointer for <%s>\n", intf_config->ifname);
        goto err;
    }

    netos_log_info("rx pool created ok\n");

    intf->parser_thr = calloc(1, sizeof(netos_parser_thread_t));
    if (!intf->parser_thr) {
        netos_log_error("Failed to allocate parser thread context\n");
        goto err;
    }

    intf->parser_thr->rx_pool = netos_buffer_pool_alloc(config->rx_pkt_buffer_pool_len);
    if (!intf->parser_thr->rx_pool) {
        netos_log_error("Failed to allocate rx buffer pool\n");
        goto err;
    }

    intf->parser_thr->ifname = strdup(intf_config->ifname);
    intf->parser_thr->raw = intf->raw;
    netos_ring_init(&intf->parser_thr->parse_ring, 1024);

    netos_log_info("Initialize parse queue\n");

    pthread_mutex_init(&intf->parser_thr->parse_q_lock, NULL);
    pthread_cond_init(&intf->parser_thr->parse_q_cond, NULL);

    // initialize egress controller for this interface
    intf->raw->egress_ctrl = netos_egress_controller_init(intf->raw, config);
    if (!intf->raw->egress_ctrl) {
        netos_log_error("Failed to initialize egress controller\n");
        goto err;
    }

    netos_log_info("Initialize egress controller ok\n");

    intf->next = NULL;

    intf->parser_thr->netos_config = config;

    // create parse thread
    ret = netos_pthread_create(&intf->parser_thr->tid, 1, netos_intf_parse_callback, intf->parser_thr);
    if (ret != NETOS_STATUS_SUCCESS) {
        netos_log_error("failed to create rx parse thread\n");
        goto err;
    }

    netos_log_info("Created rx parse thread\n");

    // create receive thread
    ret = netos_pthread_create(&intf->rx_thread, 0, netos_intf_rx_callback, intf);
    if (ret != NETOS_STATUS_SUCCESS) {
        netos_log_error("failed to create rx thread on [%s]\n", intf->ifname);
        goto err;
    }

    netos_log_info("Created rx thread on interface [%s]\n", intf->ifname);

    return intf;

err:
    if (intf) {
        if (intf->raw && intf->raw->egress_ctrl) {
            netos_egress_controller_deinit(intf->raw->egress_ctrl);
        }
        if (intf->parser_thr) {
            if (intf->parser_thr->rx_pool) {
                netos_buffer_pool_free(intf->parser_thr->rx_pool);
            }
            if (intf->parser_thr->ifname) {
                free(intf->parser_thr->ifname);
            }
            free(intf->parser_thr);
        }
        if (intf->raw) {
            netos_raw_socket_deinit(intf->raw);
        }
        if (intf->ifname) {
            free(intf->ifname);
        }
        free(intf);
    }

    return NULL;
}

static void netos_deinitialize_interface(netos_intf_t *intf,
                                         netos_gcd_ctx_t *gcd_ctx)
{
    if (intf) {
        pthread_cancel(intf->rx_thread);
        pthread_join(intf->rx_thread, NULL);

        if (intf->parser_thr) {
            if (intf->parser_thr->rx_pool) {
                pthread_mutex_lock(&intf->parser_thr->parse_q_lock);
                intf->parser_thr->term_signalled = true;
                pthread_cond_signal(&intf->parser_thr->parse_q_cond);
                pthread_mutex_unlock(&intf->parser_thr->parse_q_lock);
                pthread_join(intf->parser_thr->tid, NULL);
                netos_buffer_pool_free(intf->parser_thr->rx_pool);
            }
            if (intf->parser_thr->ifname) {
                free(intf->parser_thr->ifname);
            }
            netos_ring_deinit(&intf->parser_thr->parse_ring);
            free(intf->parser_thr);
        }
        if (intf->raw) {
            if (intf->raw->egress_ctrl) {
                netos_log_info("deinit egress controller\n");
                netos_egress_controller_deinit(intf->raw->egress_ctrl);
            }
            netos_raw_socket_deinit(intf->raw);
        }
        if (intf->ifname) {
            free(intf->ifname);
        }
        free(intf);
    }
}

/**
 * @brief - Initialize protocols.
 *
 * @param [in] config - netos configuration.
 * @param [in] gcd - netos gcd context.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
static netos_status_t netos_initialize_protocols(netos_config_t *config,
                                                 netos_gcd_ctx_t *gcd_ctx)
{
    netos_status_t ret;

    ret = netos_macsec_init(config, gcd_ctx);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    // initialize the ARP protocol
    ret = netos_arp_protocol_init(config, gcd_ctx);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    netos_log_info("ARP Initialized\n");

    // initialize the IP protocol
    ret = netos_ip_initialize(config);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    return NETOS_STATUS_SUCCESS;
}

static void netos_deinitialize_protocols(netos_gcd_ctx_t *gcd_ctx)
{
    netos_ip_deinitialize();

    netos_arp_protocol_deinit();

    netos_macsec_deinit();
}

/**
 * @brief - initialize network interfaces.
 *
 * @param [in] ctx - netos context.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
static netos_status_t netos_initialize_interfaces(netos_ctx_t *ctx)
{
    uint32_t i;

    for (i = 0; i < ctx->config.n_if_config; i ++) {
        netos_intf_t *intf;

        // initialize interface
        intf = netos_initialize_interface(&ctx->config.if_config[i],
                                          &ctx->config);
        if (!intf) {
            return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
        }

        if (!ctx->interfaces) {
            ctx->interfaces = intf;
        } else {
            intf->next = ctx->interfaces;
            ctx->interfaces = intf;
        }

        netos_log_info("Interface [%s] initialized ok\n", ctx->config.if_config[i].ifname);
    }

    return NETOS_STATUS_SUCCESS;
}

static void netos_deinitialize_interfaces(netos_ctx_t *ctx)
{
    netos_intf_t *intf;
    netos_intf_t *prev;

    intf = prev = ctx->interfaces;

    while (intf) {
        prev = intf;
        intf = intf->next;
        netos_deinitialize_interface(prev, ctx->gcd_ctx);
    }
}

static void netos_terminate_handler(int sig, void *handle)
{
    netos_ctx_t *ctx = handle;

    if (sig == SIGSEGV) {
        netos_backtrace();
    }

    netos_gcd_terminate(ctx->gcd_ctx);
}

int main(int argc, char **argv)
{
    netos_ctx_t *ctx;
    int ret;

    ctx = calloc(1, sizeof(netos_ctx_t));
    if (!ctx) {
        return -1;
    }

    // parse command line arguments
    ret = netos_parse_cmdargs(argc, argv, &ctx->cmdargs);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    // parse config file
    ret = netos_config_parse(&ctx->config, ctx->cmdargs.config_file);
    if (ret != NETOS_STATUS_SUCCESS) {
        netos_log_error("Config parse failure error : %x\n", ret);
        return ret;
    }

    netos_log_init(&ctx->config);

    // parse the rules config
    if (ctx->config.fw_config.enable) {
        ret = netos_rule_config_parse(ctx->config.fw_config.rule_file, &ctx->rules);
        if (ret != NETOS_STATUS_SUCCESS) {
            netos_log_error("Rule parse failure error : %x\n", ret);
            return ret;
        }
    }

    // initialize the GCD context
    ctx->gcd_ctx = netos_gcd_ctx_init();
    if (!ctx->gcd_ctx) {
        netos_log_error("Initializing GCD context failed\n");
        return NETOS_STATUS_GENERIC_ERROR;
    }

    netos_log_info("Config parse ok\n");

    // initialize ATU
    netos_swt_atu_init(&ctx->config);

    // initialize event manager
    ret = netos_event_mgr_init(ctx->gcd_ctx, &ctx->config);
    if (ret != NETOS_STATUS_SUCCESS) {
        netos_log_error("Cannot initialize event manager\n");
        return ret;
    }

    // initialize all the protocols
    ret = netos_initialize_protocols(&ctx->config, ctx->gcd_ctx);
    if (ret != NETOS_STATUS_SUCCESS) {
        netos_log_error("failed to initialize protocols\n");
        return ret;
    }

    // initialize statistics context
    ret = netos_statistics_init();
    if (ret != NETOS_STATUS_SUCCESS) {
        netos_log_error("failed to initialize statistics\n");
        return ret;
    }

    // initialize the control interface
    ctx->ctrl_intf = netos_ctrl_intf_init("./netos_ctrl.sock", ctx->gcd_ctx);
    if (!ctx->ctrl_intf) {
        netos_log_error("failed to initialize the control socket.. already active?\n");
        return -1;
    }

    // initialize netos control interfaces
    ret = netos_initialize_interfaces(ctx);
    if (ret != NETOS_STATUS_SUCCESS) {
        netos_log_error("Interface list initialization failed error : %x\n", ret);
        return ret;
    }

    // register terminate signals
    netos_gcd_register_term_signal(ctx->gcd_ctx, netos_terminate_handler, ctx);

    // run the gcd
    netos_gcd_run(ctx->gcd_ctx);

    // deinitialize netos control interface
    netos_ctrl_intf_deinit(ctx->ctrl_intf);

    // deinitialize protocols
    netos_deinitialize_protocols(ctx->gcd_ctx);

    // deinitialize all the interfaces
    netos_deinitialize_interfaces(ctx);

    // deinitialize the event manager
    netos_event_mgr_deinit();

    // freeup rules after all the users of rules are stopped
    if (ctx->config.fw_config.enable) {
        netos_rule_config_free(&ctx->rules);
    }

    // make sure first all the users of the statistics
    // are closed and then deinitialize statistics
    netos_statistics_deinit();

    // deinitialize the GCD
    netos_gcd_deinit(ctx->gcd_ctx);

    // deinitialize ATU
    netos_swt_atu_deinit();

    netos_config_free(&ctx->config);

    netos_free_cmdargs(&ctx->cmdargs);

    free(ctx);

    return ret;
}

