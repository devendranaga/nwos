#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/mman.h>
#include "netos_status.h"
#include "pcapng_intf.h"
#include "netos_log.h"

// defines endian
#define NETOS_PCAPNG_ENDIAN_BE 0x4d3c2b1a
#define NETOS_PCAPNG_ENDIAN_LE 0x1a2b3c4d

// defines list of packet blocks
#define NETOS_PCAPNG_IDB    0x01
#define NETOS_PCAPNG_SPB    0x03
#define NETOS_PCAPNG_NRB    0x04
#define NETOS_PCAPNG_ISB    0x05
#define NETOS_PCAPNG_EPB    0x06
#define NETOS_PCAPNG_DSB    0x0a

#define NETOS_IDB_OPT_IFNAME 2
#define NETOS_IDB_OPT_IFDESC 3
#define NETOS_IDB_OPT_TSRESOL 9
#define NETOS_IDB_OPT_IFFILTER 11
#define NETOS_IDB_OPT_OS 12
#define NETOS_IDB_OPT_FCS_LEN 13

#define NETOS_SHB_OPT_COMMENT   0x01
#define NETOS_SHB_OPT_HW        0x02
#define NETOS_SHB_OPT_OS        0x03
#define NETOS_SHB_OPT_APP       0x04

#define NETOS_EPB_OPT_COMMENT   0x01

#define NETOS_NRB_REC_IPV4 1
#define NETOS_NRB_REC_IPV6 2

#define NETOS_ISB_OPT_COMMENT 0x01
#define NETOS_ISB_OPT_START_TIME 0x02
#define NETOS_ISB_OPT_END_TIME 0x03
#define NETOS_ISB_OPT_PKT_RECV 0x04
#define NETOS_ISB_OPT_PKT_DROP 0x05
#define NETOS_ISB_OPT_FILTER_ACCEPT 0x06
#define NETOS_ISB_OPT_OS_DROP 0x07
#define NETOS_ISB_OPT_USR_DELIV 0x08

/**
 * @brief - Defines an SHB block typecasted to the mapped memory
 */
typedef struct __attribute__ ((__packed__)) {
    uint32_t block_type;
    uint32_t block_total_len;
    uint32_t byte_order_magic;
    uint16_t major_version;
    uint16_t minor_version;
    uint64_t section_len;
} netos_pcapng_shb_t;

typedef struct {
    char    *ifname;
    char    *ifdesc;
    uint8_t ts_resol;
    char    *iffilter;
    char    *os;
    uint8_t fcs_len;
} netos_pcapng_idb_opt_t;

typedef struct {
    uint16_t                link_type;
    uint32_t                snaplen;
    netos_pcapng_idb_opt_t  idb_opt;
} netos_pcapng_idb_t;

typedef struct {
    uint32_t secrets_type;
    uint32_t secrets_length;
    uint8_t *secrets_data;
} netos_pcapng_dsb_t;

typedef struct {
    uint16_t rec_type;
    uint16_t rec_len;
    uint8_t *rec;
} netos_pcapng_nrb_t;

typedef struct {
    uint32_t        intf_id;
    uint64_t        timestamp;
    struct {
        char        *comment;
        uint64_t    start_time;
        uint64_t    end_time;
        uint64_t    pkts_rx;
        uint64_t    pkts_dropped;
        uint64_t    filter_accept;
        uint64_t    os_drop;
        uint64_t    usr_deliv;
    } options;
} netos_pcapng_isb_t;

typedef struct {
    uint32_t    intf_id;
    uint32_t    ts_high;
    uint32_t    ts_low;
    uint32_t    captured_len;
    uint32_t    original_len;
    uint8_t     *pkt_data;
} netos_pcapng_epb_t;

typedef struct {
    uint32_t    original_len;
    uint8_t     *packet_data;
} netos_pcapng_spb_t;

typedef struct {
    bool                big_endian;
    char                *comment;
    char                *hw;
    char                *os;
    char                *app;
    netos_pcapng_idb_t  idb;
    netos_pcapng_epb_t  epb;
    netos_pcapng_dsb_t  dsb;
    netos_pcapng_nrb_t  nrb;
    netos_pcapng_isb_t  isb;
    netos_pcapng_spb_t  spb;
} netos_pcapng_file_record_t;

/**
 * @brief - Defines pcapng context.
 */
typedef struct {
    int                             fd;
    void                            *mapped_memory;
    uint32_t                        file_size;
    void                            *user_ctx;
    uint32_t                        offset;
    netos_pcapng_file_record_t      rec;
    netos_pcapng_parse_callbacks_t  *parse_cb_data;
} netos_pcapng_ctx_t;

// Simple compile-time endianness check
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    // Big-endian: No transformation needed
    #define NETOS_NTOHL(x) ((uint32_t)(x))
#else
    // Little-endian: Mask and shift the bytes
    #define NETOS_NTOHL(x) ( \
        (((uint32_t)(x) & 0x000000FF) << 24) | \
        (((uint32_t)(x) & 0x0000FF00) << 8)  | \
        (((uint32_t)(x) & 0x00FF0000) >> 8)  | \
        (((uint32_t)(x) & 0xFF000000) >> 24)   \
    )
#endif

static inline uint16_t netos_pcapng_get_u16(netos_pcapng_ctx_t *ctx)
{
    uint16_t val = 0;
    uint8_t *pkt = ctx->mapped_memory;

    if (ctx->rec.big_endian) {
        val = (pkt[ctx->offset] << 8) | (pkt[ctx->offset + 1]);
    } else {
        val = (pkt[ctx->offset + 1] << 8) | (pkt[ctx->offset]);
    }

    ctx->offset += 2;

    return val;
}

static inline uint32_t netos_pcapng_get_u32(netos_pcapng_ctx_t *ctx)
{
    uint32_t val = 0;
    uint8_t *pkt = ctx->mapped_memory;

    if (ctx->rec.big_endian) {
        val = (pkt[ctx->offset] << 24) |
              (pkt[ctx->offset + 1] << 16) |
              (pkt[ctx->offset + 2] << 8) |
              (pkt[ctx->offset + 3]);
    } else {
        val = (pkt[ctx->offset + 3] << 24) |
              (pkt[ctx->offset + 2] << 16) |
              (pkt[ctx->offset + 1] << 8) |
              (pkt[ctx->offset]);
    }

    ctx->offset += 4;

    return val;
}

static inline uint64_t netos_pcapng_get_u64(netos_pcapng_ctx_t *ctx)
{
    uint64_t val = 0;
    uint8_t *pkt = ctx->mapped_memory;

    if (ctx->rec.big_endian) {
        val = ((uint64_t)(pkt[ctx->offset]) << 56)      |
              ((uint64_t)(pkt[ctx->offset + 1]) << 48)  |
              ((uint64_t)(pkt[ctx->offset + 2]) << 40)  |
              ((uint64_t)(pkt[ctx->offset + 3]) << 32)  |
              (pkt[ctx->offset + 4] << 24)              |
              (pkt[ctx->offset + 5] << 16)              |
              (pkt[ctx->offset + 6] << 8)               |
              (pkt[ctx->offset + 7]);
    } else {
        val = ((uint64_t)(pkt[ctx->offset + 7]) << 56)  |
              ((uint64_t)(pkt[ctx->offset + 6]) << 48)  |
              ((uint64_t)(pkt[ctx->offset + 5]) << 40)  |
              ((uint64_t)(pkt[ctx->offset + 4]) << 32)  |
              (pkt[ctx->offset + 3] << 24)              |
              (pkt[ctx->offset + 2] << 16)              |
              (pkt[ctx->offset + 1] << 8)               |
              (pkt[ctx->offset]);
    }

    ctx->offset += 8;

    return val;
}

static inline void netos_pcapng_get_bytes(netos_pcapng_ctx_t *ctx, uint8_t *bytes, uint32_t len)
{
    memcpy(bytes, ctx->mapped_memory + ctx->offset, len);
    ctx->offset += len;
}

static inline uint32_t netos_pcapng_get_len_pad(uint32_t len)
{
    uint32_t len_pad = 0;

    if (len % 4 != 0) {
        len_pad = (len + 3) & ~3U;
    } else {
        len_pad = len;
    }

    return len_pad;
}

static netos_status_t netos_pcapng_parse_shb(netos_pcapng_ctx_t *ctx,
                                             netos_pcapng_shb_t *shb,
                                             bool *no_options)
{
    uint32_t val_32;

    *no_options = false;

    val_32 = netos_pcapng_get_u32(ctx);
    if (val_32 != shb->block_total_len) {
        // may be options
        uint16_t opt_type;
        uint16_t opt_len;

        ctx->offset -= 4;

        do {
            opt_type = netos_pcapng_get_u16(ctx);
            opt_len = netos_pcapng_get_u16(ctx);

            switch (opt_type) {
                case 0: {
                    if (opt_len == 0) {
                        val_32 = netos_pcapng_get_u32(ctx);
                        if (val_32 == shb->block_total_len) {
                            return NETOS_STATUS_SUCCESS;
                        }
                        return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                    }
                } break;
                case NETOS_SHB_OPT_COMMENT: {
                    ctx->rec.comment = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!ctx->rec.comment) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(ctx->rec.comment, ctx->mapped_memory + ctx->offset, opt_len);
                    ctx->rec.comment[opt_len] = '\0';
                    free(ctx->rec.comment);
                } break;
                case NETOS_SHB_OPT_HW: {
                    ctx->rec.hw = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!ctx->rec.hw) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(ctx->rec.hw, ctx->mapped_memory + ctx->offset, opt_len);
                    ctx->rec.hw[opt_len] = '\0';
                    free(ctx->rec.hw);
                } break;
                case NETOS_SHB_OPT_OS: {
                    ctx->rec.os = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!ctx->rec.os) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(ctx->rec.os, ctx->mapped_memory + ctx->offset, opt_len);
                    ctx->rec.os[opt_len] = '\0';
                    free(ctx->rec.os);
                } break;
                case NETOS_SHB_OPT_APP: {
                    ctx->rec.app = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!ctx->rec.app) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(ctx->rec.app, ctx->mapped_memory + ctx->offset, opt_len);
                    ctx->rec.app[opt_len] = '\0';
                    free(ctx->rec.app);
                } break;
                default:
                    fprintf(stderr, "Invalid opt_type %04x opt_len %d\n", opt_type, opt_len);
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                break;
            }

            ctx->offset += netos_pcapng_get_len_pad(opt_len);
        } while (1);

    } else {
        // no options
        *no_options = true;
        return NETOS_STATUS_SUCCESS;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_pcapng_parse_idb(netos_pcapng_ctx_t *ctx,
                                             uint32_t block_total_len)
{
    uint32_t block_len;

    ctx->rec.idb.link_type = netos_pcapng_get_u16(ctx);
    ctx->offset += 2; // reserved bytes

    ctx->rec.idb.snaplen = netos_pcapng_get_u32(ctx);
    block_len = netos_pcapng_get_u32(ctx);

    if (block_len == block_total_len) {
        return NETOS_STATUS_SUCCESS;
    } else {
        // contain options
        uint16_t opt_type;
        uint16_t opt_len;

        ctx->offset -= 4;
        do {
            opt_type = netos_pcapng_get_u16(ctx);
            opt_len = netos_pcapng_get_u16(ctx);

            netos_pcapng_idb_opt_t *idb_opt = &ctx->rec.idb.idb_opt;

            switch (opt_type) {
                case 0: {
                    if (opt_len == 0) {
                        block_len = netos_pcapng_get_u32(ctx);
                        if (block_len != block_total_len) {
                            return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                        }

                        return NETOS_STATUS_SUCCESS;
                    }
                } break;
                case NETOS_IDB_OPT_IFNAME: {
                    idb_opt->ifname = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!idb_opt->ifname) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(idb_opt->ifname, ctx->mapped_memory + ctx->offset, opt_len);
                    idb_opt->ifname[opt_len] = '\0';
                    free(idb_opt->ifname);
                } break;
                case NETOS_IDB_OPT_IFDESC: {
                    idb_opt->ifdesc = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!idb_opt->ifdesc) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(idb_opt->ifdesc, ctx->mapped_memory + ctx->offset, opt_len);
                    idb_opt->ifdesc[opt_len] = '\0';
                    free(idb_opt->ifdesc);
                } break;
                case NETOS_IDB_OPT_TSRESOL: {
                    idb_opt->ts_resol = *(uint8_t *)(ctx->mapped_memory + ctx->offset);
                } break;
                case NETOS_IDB_OPT_IFFILTER: {
                    idb_opt->iffilter = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!idb_opt->iffilter) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(idb_opt->iffilter, ctx->mapped_memory + ctx->offset, opt_len);
                    idb_opt->iffilter[opt_len] = '\0';
                    free(idb_opt->iffilter);
                } break;
                case NETOS_IDB_OPT_OS: {
                    idb_opt->os = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!idb_opt->os) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(idb_opt->os, ctx->mapped_memory + ctx->offset, opt_len);
                    idb_opt->os[opt_len] = '\0';
                    free(idb_opt->os);
                } break;
                case NETOS_IDB_OPT_FCS_LEN: {
                    idb_opt->fcs_len = *(uint8_t *)(ctx->mapped_memory + ctx->offset);
                } break;
                default:
                    netos_log_error("%s: %u: unknown opt_type %04x opt_len %d\n", __func__, __LINE__, opt_type, opt_len);
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
            }

            ctx->offset += netos_pcapng_get_len_pad(opt_len);
        } while (1);
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_pcapng_parse_epb(netos_pcapng_ctx_t *ctx,
                                             uint32_t block_total_len,
                                             bool *no_options)
{
    uint32_t block_len;

    *no_options = false;

    ctx->rec.epb.intf_id        = netos_pcapng_get_u32(ctx);
    ctx->rec.epb.ts_high        = netos_pcapng_get_u32(ctx);
    ctx->rec.epb.ts_low         = netos_pcapng_get_u32(ctx);
    ctx->rec.epb.captured_len   = netos_pcapng_get_u32(ctx);
    ctx->rec.epb.original_len   = netos_pcapng_get_u32(ctx);
    ctx->rec.epb.pkt_data       = (uint8_t *)(ctx->mapped_memory + ctx->offset);

    netos_pcapng_frame_t frame = {
        .original_len   = ctx->rec.epb.original_len,
        .captured_len   = ctx->rec.epb.captured_len,
        .pkt            = ctx->rec.epb.pkt_data,
    };
    ctx->offset += netos_pcapng_get_len_pad(ctx->rec.epb.captured_len);

    block_len = netos_pcapng_get_u32(ctx);
    if (block_len != block_total_len) {
        // options
        ctx->offset -= 4;

        uint16_t opt_type;
        uint16_t opt_len;

        do {
            opt_type = netos_pcapng_get_u16(ctx);
            opt_len = netos_pcapng_get_u16(ctx);

            if ((opt_type == 0) && (opt_len == 0)) {
                block_len = netos_pcapng_get_u32(ctx);
                if (block_len != block_total_len) {
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                }

                return NETOS_STATUS_SUCCESS;
            }

            switch (opt_type) {
                case NETOS_EPB_OPT_COMMENT: {
                    char *comment = calloc(1, sizeof(char) * (opt_len + 1));
                    if (!comment) {
                        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                    }

                    memcpy(comment, ctx->mapped_memory + ctx->offset, opt_len);
                    comment[opt_len] = '\0';

                    ctx->offset += netos_pcapng_get_len_pad(opt_len);
                    free(comment);
                } break;
                default:
                    netos_log_error("unknown opt_type %x opt_len %d\n", opt_type, opt_len);
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
            }
        } while (1);
        ctx->offset += netos_pcapng_get_len_pad(opt_len);

    } else if (block_len == block_total_len) {
        *no_options = true;
    }

    ctx->parse_cb_data->parse_cb(ctx->user_ctx, &frame);

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_pcapng_parse_dsb(netos_pcapng_ctx_t *ctx,
                                             uint32_t block_total_len,
                                             bool *no_options)
{
    uint32_t block_len;

    ctx->rec.dsb.secrets_type = netos_pcapng_get_u32(ctx);
    ctx->rec.dsb.secrets_length = netos_pcapng_get_u32(ctx);
    ctx->rec.dsb.secrets_data = (uint8_t *)(ctx->mapped_memory + ctx->offset);

    ctx->offset += netos_pcapng_get_len_pad(ctx->rec.dsb.secrets_length);

    block_len = netos_pcapng_get_u32(ctx);

    if (block_len == block_total_len) {
        // no options
        return NETOS_STATUS_SUCCESS;
    }

    return NETOS_STATUS_SUCCESS;
}

#if defined(PCAPNG_ISB_PRINT)
static void netos_pcapng_print_isb(netos_pcapng_ctx_t *ctx)
{
    printf("ISB:\n");
    printf("\t comment: %s\n", ctx->rec.isb.options.comment);
    printf("\t start_time: %lu\n", ctx->rec.isb.options.start_time);
    printf("\t end_time: %lu\n", ctx->rec.isb.options.end_time);
    printf("\t pkt_recv: %lu\n", ctx->rec.isb.options.pkts_rx);
    printf("\t pkt_dropped: %lu\n", ctx->rec.isb.options.pkts_dropped);
}
#endif

static netos_status_t netos_pcapng_parse_isb(netos_pcapng_ctx_t *ctx,
                                             uint32_t block_total_len,
                                             bool *no_options)
{
    uint32_t block_len;

    ctx->rec.isb.intf_id = netos_pcapng_get_u32(ctx);
    ctx->rec.isb.timestamp = netos_pcapng_get_u64(ctx);

    uint16_t opt_type;
    uint16_t opt_len;

    do {
        opt_type = netos_pcapng_get_u16(ctx);
        opt_len = netos_pcapng_get_u16(ctx);

        if ((opt_type == 0) && (opt_len == 0)) {
            block_len = netos_pcapng_get_u32(ctx);

            if ((uint32_t)block_total_len != block_len) {
                return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
            } else {
#if defined(PCAPNG_ISB_PRINT)
                netos_pcapng_print_isb(ctx);
#endif
                return NETOS_STATUS_SUCCESS;
            }
        }

        switch (opt_type) {
            case NETOS_ISB_OPT_COMMENT:
                if (ctx->rec.isb.options.comment) {
                    free(ctx->rec.isb.options.comment);
                }
                ctx->rec.isb.options.comment = calloc(1, opt_len + 1);
                if (!ctx->rec.isb.options.comment) {
                    return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                }

                netos_pcapng_get_bytes(ctx, (uint8_t *)ctx->rec.isb.options.comment, opt_len);
                ctx->rec.isb.options.comment[opt_len] = '\0';
            break;
            case NETOS_ISB_OPT_START_TIME:
                ctx->rec.isb.options.start_time = netos_pcapng_get_u64(ctx);
            break;
            case NETOS_ISB_OPT_END_TIME:
                ctx->rec.isb.options.end_time = netos_pcapng_get_u64(ctx);
            break;
            case NETOS_ISB_OPT_PKT_RECV:
                ctx->rec.isb.options.pkts_rx = netos_pcapng_get_u64(ctx);
            break;
            case NETOS_ISB_OPT_PKT_DROP:
                ctx->rec.isb.options.pkts_dropped = netos_pcapng_get_u64(ctx);
            break;
            case NETOS_ISB_OPT_FILTER_ACCEPT:
                ctx->rec.isb.options.filter_accept = netos_pcapng_get_u64(ctx);
            break;
            case NETOS_ISB_OPT_OS_DROP:
                ctx->rec.isb.options.os_drop = netos_pcapng_get_u64(ctx);
            break;
            case NETOS_ISB_OPT_USR_DELIV:
                ctx->rec.isb.options.usr_deliv = netos_pcapng_get_u64(ctx);
            break;
            default:
                netos_log_error("unknown option <%d>\n", opt_type);
                return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
        }
        if (opt_len % 4 != 0) {
            uint32_t pad = (opt_len + 3) & ~3;
            ctx->offset += pad;
        }
    } while (1);

    block_len = netos_pcapng_get_u32(ctx);
    if (block_len == block_total_len) {
        return NETOS_STATUS_SUCCESS;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_pcapng_parse_nrb(netos_pcapng_ctx_t *ctx,
                                             uint32_t block_total_len,
                                             bool *no_options)
{
    uint32_t block_len;

    do {
        ctx->rec.nrb.rec_type = netos_pcapng_get_u16(ctx);
        ctx->rec.nrb.rec_len = netos_pcapng_get_u16(ctx);

        if ((ctx->rec.nrb.rec_type == 0) &&
            (ctx->rec.nrb.rec_len == 0)) {
            break;
        }

        switch (ctx->rec.nrb.rec_type) {
            case NETOS_NRB_REC_IPV4: {
                netos_pcapng_dns_lookup_data_t dns;

                dns.is_ipv4 = true;
                dns.bytes.ipaddr = netos_pcapng_get_u32(ctx);
                dns.bytes.ipaddr = NETOS_NTOHL(dns.bytes.ipaddr);
                dns.ipaddr_str = calloc(1, sizeof(char) * (ctx->rec.nrb.rec_len + 1));
                if (!dns.ipaddr_str) {
                    return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                }
                dns.ipaddr_str[ctx->rec.nrb.rec_len - 4] = '\0';

                ctx->parse_cb_data->dns_cb(ctx->user_ctx, &dns);

                free(dns.ipaddr_str);

                ctx->offset += netos_pcapng_get_len_pad(ctx->rec.nrb.rec_len - 4);
            } break;
            case NETOS_NRB_REC_IPV6: {
                netos_pcapng_dns_lookup_data_t dns;

                dns.is_ipv4 = false;

                dns.bytes.ip6addr[15] = *(uint8_t *)(ctx->mapped_memory + ctx->offset);
                dns.bytes.ip6addr[14] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 1);
                dns.bytes.ip6addr[13] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 2);
                dns.bytes.ip6addr[12] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 3);
                dns.bytes.ip6addr[11] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 4);
                dns.bytes.ip6addr[10] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 5);
                dns.bytes.ip6addr[9] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 6);
                dns.bytes.ip6addr[8] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 7);
                dns.bytes.ip6addr[7] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 8);
                dns.bytes.ip6addr[6] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 9);
                dns.bytes.ip6addr[5] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 10);
                dns.bytes.ip6addr[4] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 11);
                dns.bytes.ip6addr[3] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 12);
                dns.bytes.ip6addr[2] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 13);
                dns.bytes.ip6addr[1] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 14);
                dns.bytes.ip6addr[0] = *(uint8_t *)(ctx->mapped_memory + ctx->offset + 15);

                ctx->offset += 16;

                dns.ipaddr_str = calloc(1, sizeof(char) * (ctx->rec.nrb.rec_len - 16));
                if (!dns.ipaddr_str) {
                    return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
                }

                memcpy(dns.ipaddr_str, ctx->mapped_memory + ctx->offset, ctx->rec.nrb.rec_len - 16);
                dns.ipaddr_str[ctx->rec.nrb.rec_len - 16] = '\0';

                ctx->parse_cb_data->dns_cb(ctx->user_ctx, &dns);

                free(dns.ipaddr_str);

                ctx->offset += netos_pcapng_get_len_pad(ctx->rec.nrb.rec_len - 16);
            } break;
        }
    } while (1);

    block_len = netos_pcapng_get_u32(ctx);
    if (block_len == block_total_len) {
        return NETOS_STATUS_SUCCESS;
    }

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_pcapng_parse_spb(netos_pcapng_ctx_t *ctx,
                                             uint32_t block_total_len,
                                             bool *no_options)
{
    netos_pcapng_spb_t spb;
    uint32_t block_len;

    spb.original_len = netos_pcapng_get_u32(ctx);
    spb.packet_data = (uint8_t *)(ctx->mapped_memory + ctx->offset);
    block_len = netos_pcapng_get_u32(ctx);

    if (block_len != block_total_len) {
        fprintf(stderr, "invalid spb block length\n");
        return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
    }

    netos_pcapng_frame_t frame = {
        .original_len   = spb.original_len,
        .captured_len   = spb.original_len,
        .pkt            = spb.packet_data,
    };

    ctx->parse_cb_data->parse_cb(ctx->user_ctx, &frame);

    return NETOS_STATUS_SUCCESS;
}

static netos_status_t netos_pcapng_parse_blocks(netos_pcapng_ctx_t *ctx)
{
    uint32_t block_type;
    uint32_t block_total_len;
    bool has_options;
    netos_status_t ret;

    do {
        block_type = netos_pcapng_get_u32(ctx);
        block_total_len = netos_pcapng_get_u32(ctx);

        switch (block_type) {
            case 0: {
                return NETOS_STATUS_SUCCESS;
            } break;
            case NETOS_PCAPNG_IDB: {
                ret = netos_pcapng_parse_idb(ctx, block_total_len);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                }
            } break;
            case NETOS_PCAPNG_SPB: {
                ret = netos_pcapng_parse_spb(ctx, block_total_len, &has_options);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                }
            } break;
            case NETOS_PCAPNG_NRB: {
                ret = netos_pcapng_parse_nrb(ctx, block_total_len, &has_options);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                }
            } break;
            case NETOS_PCAPNG_ISB: {
                ret = netos_pcapng_parse_isb(ctx, block_total_len, &has_options);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                }
            } break;
            case NETOS_PCAPNG_EPB: {
                has_options = false;

                ret = netos_pcapng_parse_epb(ctx, block_total_len, &has_options);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                }
            } break;
            case NETOS_PCAPNG_DSB: {
                ret = netos_pcapng_parse_dsb(ctx, block_total_len, &has_options);
                if (ret != NETOS_STATUS_SUCCESS) {
                    return NETOS_STATUS_PCAPNG_INVAL_PKT_BLOCK;
                }
            } break;
            default:
                netos_log_error("%s: Unknown block_type %08x and block_total_len %d\n",
                                __func__, block_type, block_total_len);
                return -1;
        }
    } while (ctx->offset < ctx->file_size);

    return NETOS_STATUS_SUCCESS;
}

netos_status_t netos_pcapng_ctx_parse(const char *filename,
                                      void *user_ctx,
                                      netos_pcapng_parse_callbacks_t *parse_cb)
{
    netos_pcapng_ctx_t *ctx;
    struct stat st;
    netos_status_t res;
    int ret;

    ret = stat(filename, &st);
    if (ret != 0) {
        return NETOS_STATUS_PCAPNG_FILESIZE_UNKNOWN;
    }

    ctx = calloc(1, sizeof(netos_pcapng_ctx_t));
    if (!ctx) {
        return NETOS_STATUS_MEMORY_ALLOC_FAILURE;
    }

    ctx->file_size = (uint32_t)st.st_size;
    ctx->fd = -1;

    ctx->parse_cb_data = parse_cb;

    ctx->fd = open(filename, O_RDONLY);
    if (ctx->fd < 0) {
        res = NETOS_STATUS_PCAPNG_INVAL_FILE;
        goto err;
    }

    ctx->mapped_memory = mmap(NULL, (size_t)st.st_size,
                              PROT_READ,
                              MAP_SHARED,
                              ctx->fd,
                              0);
    if (ctx->mapped_memory == MAP_FAILED) {
        res = NETOS_STATUS_FILE_OPEN_VIA_MMAP_FAILURE;
        // fallback to normal file i/o
        goto err;
    }

    netos_pcapng_shb_t *shb = (netos_pcapng_shb_t *)ctx->mapped_memory;

    if (shb->byte_order_magic == NETOS_PCAPNG_ENDIAN_BE) {
        ctx->rec.big_endian = true;
    } else if (shb->byte_order_magic == NETOS_PCAPNG_ENDIAN_LE) {
        ctx->rec.big_endian = false;
    } else {
        res = NETOS_STATUS_PCAPNG_INVAL_PCAPNG_MAGIC;
        goto err;
    }

    ctx->offset += sizeof(netos_pcapng_shb_t);

    bool no_options = false;
    res = netos_pcapng_parse_shb(ctx, shb, &no_options);
    if (res != NETOS_STATUS_SUCCESS) {
        goto err;
    }

    res = netos_pcapng_parse_blocks(ctx);
    if (res != NETOS_STATUS_SUCCESS) {
        goto err;
    }

err:
    if (ctx) {
        if (ctx->fd >= 0) {
            close(ctx->fd);
        }
        if (ctx->mapped_memory) {
            munmap(ctx->mapped_memory, (size_t)st.st_size);
        }
        free(ctx);
    }

    return res;
}

