#ifndef NETOS_UNIX_INTF_H
#define NETOS_UNIX_INTF_H

int netos_unix_intf_udp_server_socket_init(const char *path);

ssize_t netos_unix_intf_udp_send(int fd,
                                 const char *path,
                                 const uint8_t *msg,
                                 uint32_t msg_len);

ssize_t netos_unix_intf_udp_recv(int fd,
                                 char *path,
                                 uint32_t path_len,
                                 uint8_t *msg,
                                 uint32_t msg_len);

void netos_unix_intf_udp_close(int fd, const char *path);

#endif

