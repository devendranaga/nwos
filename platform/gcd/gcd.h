#ifndef NETOS_GCD_H
#define NETOS_GCD_H

#include <stdbool.h>
#include <stdint.h>

typedef void (*netos_timer_callback)(void *ctx);
typedef void (*netos_socket_callback)(int fd, void *ctx);
typedef void (*netos_signal_callback)(int sig, void *ctx);

typedef struct netos_gcd_timer {
    long int                sec;
    long int                nsec;
    void                    *timer_ctx;
    netos_timer_callback    timer_cb;
    int                     fd;
    struct netos_gcd_timer  *next;
} netos_gcd_timer_t;

typedef struct {
    netos_gcd_timer_t       *timers;
} netos_gcd_timer_ctx_t;

typedef struct netos_gcd_socket {
    int                     fd;
    void                    *sock_ctx;
    netos_socket_callback   sock_cb;
    struct netos_gcd_socket *next;
} netos_gcd_socket_t;

typedef struct {
    netos_gcd_socket_t      *sockets;
} netos_gcd_socket_ctx_t;

typedef struct {
    int                     fd;
    void                    *ctx;
    netos_signal_callback   signal_cb;
} netos_gcd_signal_ctx_t;

typedef struct {
    int                     epoll_fd;
    bool                    terminate;
    netos_gcd_timer_ctx_t   timer_ctx;
    netos_gcd_socket_ctx_t  socket_ctx;
    netos_gcd_signal_ctx_t  signal_ctx;
} netos_gcd_ctx_t;

/**
 * @brief - Initialize GCD context.
 *
 * @return pointer to netos_gcd_ctx_t.
 */
netos_gcd_ctx_t *netos_gcd_ctx_init(void);

netos_status_t netos_gcd_socket_set_callback(netos_gcd_ctx_t *gcd_ctx,
                                             int fd,
                                             void *sock_ctx,
                                             netos_socket_callback callback);

netos_status_t netos_gcd_timer_set_callback(netos_gcd_ctx_t *gcd_ctx,
                                            long int sec,
                                            long int nsec,
                                            void *timer_ctx,
                                            netos_timer_callback callback);

void netos_gcd_register_term_signal(netos_gcd_ctx_t *ctx,
                                    netos_signal_callback signal_cb,
                                    void *user_data);

void netos_gcd_run(netos_gcd_ctx_t *gcd_ctx);

void netos_gcd_terminate(netos_gcd_ctx_t *gcd_ctx);

void netos_gcd_deinit(netos_gcd_ctx_t *gcd_ctx);

#endif

