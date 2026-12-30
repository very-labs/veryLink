#ifndef VLINK_PLATFORM_OS_H
#define VLINK_PLATFORM_OS_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <bcrypt.h>
#include <direct.h>
#include <io.h>

typedef ptrdiff_t ssize_t;
typedef ULONG nfds_t;
typedef ADDRESS_FAMILY sa_family_t;

#ifndef IF_NAMESIZE
#define IF_NAMESIZE 256
#endif

#ifndef SHUT_RDWR
#define SHUT_RDWR SD_BOTH
#endif
#ifndef SHUT_WR
#define SHUT_WR SD_SEND
#endif
#ifndef SHUT_RD
#define SHUT_RD SD_RECEIVE
#endif

#ifndef EWOULDBLOCK
#define EWOULDBLOCK EAGAIN
#endif

static inline void vl_os_init(void) {
    static volatile LONG started = 0;
    if (InterlockedCompareExchange(&started, 1, 0) == 0) {
        WSADATA wsa;
        (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    }
}

static inline int vl_wsa_to_errno(int wsa_err) {
    switch (wsa_err) {
        case WSAEWOULDBLOCK: return EAGAIN;
        case WSAEINPROGRESS:
        case WSAEALREADY:    return EINPROGRESS;
        case WSAEINTR:       return EINTR;
        case WSAECONNREFUSED:return ECONNREFUSED;
        case WSAECONNRESET:  return ECONNRESET;
        case WSAEADDRINUSE:  return EADDRINUSE;
        case WSAETIMEDOUT:   return ETIMEDOUT;
        case WSAENOTCONN:    return ENOTCONN;
        case WSAEMSGSIZE:    return EMSGSIZE;
        default:             return EIO;
    }
}

static inline int vl_sock_close(int fd) {
    if (fd < 0) return 0;
    return closesocket((SOCKET)(uintptr_t)fd);
}

static inline int vl_sock_set_nonblock(int fd) {
    u_long mode = 1;
    if (ioctlsocket((SOCKET)(uintptr_t)fd, FIONBIO, &mode) != 0) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return 0;
}

static inline int vl_sock_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    int r = setsockopt((SOCKET)(uintptr_t)fd, level, optname, (const char *)optval, (int)optlen);
    if (r != 0) errno = vl_wsa_to_errno(WSAGetLastError());
    return r;
}

static inline int vl_sock_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    int len = optlen ? (int)*optlen : 0;
    int r = getsockopt((SOCKET)(uintptr_t)fd, level, optname, (char *)optval, optlen ? &len : NULL);
    if (optlen) *optlen = (socklen_t)len;
    if (r != 0) errno = vl_wsa_to_errno(WSAGetLastError());
    return r;
}

static inline ssize_t vl_sock_read(int fd, void *buf, size_t len) {
    int r = recv((SOCKET)(uintptr_t)fd, (char *)buf, len > 0x7fffffffu ? 0x7fffffff : (int)len, 0);
    if (r < 0) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return (ssize_t)r;
}

static inline ssize_t vl_sock_write(int fd, const void *buf, size_t len) {
    int r = send((SOCKET)(uintptr_t)fd, (const char *)buf, len > 0x7fffffffu ? 0x7fffffff : (int)len, 0);
    if (r < 0) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return (ssize_t)r;
}

static inline ssize_t vl_sock_sendto(int fd, const void *buf, size_t len, int flags,
                                     const struct sockaddr *to, socklen_t tolen) {
    int r = sendto((SOCKET)(uintptr_t)fd, (const char *)buf, (int)len, flags, to, (int)tolen);
    if (r < 0) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return (ssize_t)r;
}

static inline ssize_t vl_sock_recvfrom(int fd, void *buf, size_t len, int flags,
                                       struct sockaddr *from, socklen_t *fromlen) {
    int flen = fromlen ? (int)*fromlen : 0;
    int r = recvfrom((SOCKET)(uintptr_t)fd, (char *)buf, (int)len, flags, from, fromlen ? &flen : NULL);
    if (fromlen) *fromlen = (socklen_t)flen;
    if (r < 0) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return (ssize_t)r;
}

static inline int vl_sock_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    int r = connect((SOCKET)(uintptr_t)fd, addr, (int)addrlen);
    if (r != 0) {
        /* Nonblocking Winsock connect reports pending completion as
         * WSAEWOULDBLOCK. Only reads/writes should translate that to EAGAIN. */
        int err = WSAGetLastError();
        errno = err == WSAEWOULDBLOCK ? EINPROGRESS : vl_wsa_to_errno(err);
        return -1;
    }
    return 0;
}

static inline int vl_sock_accept(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    int alen = addrlen ? (int)*addrlen : 0;
    SOCKET s = accept((SOCKET)(uintptr_t)fd, addr, addrlen ? &alen : NULL);
    if (addrlen) *addrlen = (socklen_t)alen;
    if (s == INVALID_SOCKET) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return (int)s;
}

static inline int vl_sock_socket(int domain, int type, int proto) {
    vl_os_init();
    SOCKET s = socket(domain, type, proto);
    if (s == INVALID_SOCKET) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return (int)s;
}

static inline int vl_sock_bind(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    int r = bind((SOCKET)(uintptr_t)fd, addr, (int)addrlen);
    if (r != 0) errno = vl_wsa_to_errno(WSAGetLastError());
    return r;
}

static inline int vl_sock_listen(int fd, int backlog) {
    int r = listen((SOCKET)(uintptr_t)fd, backlog);
    if (r != 0) errno = vl_wsa_to_errno(WSAGetLastError());
    return r;
}

static inline int vl_sock_getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    int alen = addrlen ? (int)*addrlen : 0;
    int r = getsockname((SOCKET)(uintptr_t)fd, addr, addrlen ? &alen : NULL);
    if (addrlen) *addrlen = (socklen_t)alen;
    if (r != 0) errno = vl_wsa_to_errno(WSAGetLastError());
    return r;
}

static inline int vl_sock_getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    int alen = addrlen ? (int)*addrlen : 0;
    int r = getpeername((SOCKET)(uintptr_t)fd, addr, addrlen ? &alen : NULL);
    if (addrlen) *addrlen = (socklen_t)alen;
    if (r != 0) errno = vl_wsa_to_errno(WSAGetLastError());
    return r;
}

static inline int vl_sock_dup(int fd) {
    WSAPROTOCOL_INFOW info;
    if (WSADuplicateSocketW((SOCKET)(uintptr_t)fd, GetCurrentProcessId(), &info) != 0) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
    if (s == INVALID_SOCKET) {
        errno = vl_wsa_to_errno(WSAGetLastError());
        return -1;
    }
    return (int)s;
}

static inline int vl_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms) {
    if (nfds == 0) {
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
        return 0;
    }
    int r = WSAPoll(fds, (ULONG)nfds, timeout_ms);
    if (r < 0) errno = vl_wsa_to_errno(WSAGetLastError());
    return r;
}

static inline uint64_t vl_monotonic_ms(void) {
    return (uint64_t)GetTickCount64();
}

static inline int vl_random_bytes(void *buf, size_t len) {
    if (len == 0) return 0;
    return BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
}

static inline int vl_sock_shutdown(int fd, int how) {
    if (fd < 0) return 0;
    return shutdown((SOCKET)(uintptr_t)fd, how);
}

#ifdef VLINK_OS_SOCKET_MACROS
#define poll(fds, n, ms)              vl_poll((fds), (n), (ms))
#define socket(d, t, p)               vl_sock_socket((d), (t), (p))
#define bind(fd, a, l)                vl_sock_bind((fd), (a), (l))
#define listen(fd, b)                 vl_sock_listen((fd), (b))
#define connect(fd, a, l)             vl_sock_connect((fd), (a), (l))
#define sendto(fd, b, l, f, a, al)    vl_sock_sendto((fd), (b), (l), (f), (a), (al))
#define recvfrom(fd, b, l, f, a, al)  vl_sock_recvfrom((fd), (b), (l), (f), (a), (al))
#define setsockopt(fd, lv, o, v, l)   vl_sock_setsockopt((fd), (lv), (o), (v), (l))
#define getsockopt(fd, lv, o, v, l)   vl_sock_getsockopt((fd), (lv), (o), (v), (l))
#define getsockname(fd, a, l)         vl_sock_getsockname((fd), (a), (l))
#define getpeername(fd, a, l)         vl_sock_getpeername((fd), (a), (l))
#define shutdown(fd, how)             vl_sock_shutdown((fd), (how))
#endif

#elif defined(ESP_PLATFORM) /* ESP-IDF (LwIP + FreeRTOS) */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <lwip/inet.h>
#include <lwip/netdb.h>
#include <lwip/sockets.h>
#include <esp_random.h>
#include <esp_timer.h>

#ifndef IF_NAMESIZE
#define IF_NAMESIZE 16
#endif
#ifndef IN6_ARE_ADDR_EQUAL
#define IN6_ARE_ADDR_EQUAL(a, b) (memcmp((a), (b), 16) == 0)
#endif
static inline unsigned int vl_esp_if_nametoindex(const char *name) { (void)name; return 0; }
static inline char *vl_esp_if_indextoname(unsigned int idx, char *buf) { (void)idx; (void)buf; return NULL; }
#define if_nametoindex(name) vl_esp_if_nametoindex(name)
#define if_indextoname(idx, buf) vl_esp_if_indextoname((idx), (buf))

#ifndef POLLIN
#define POLLIN   0x0001
#define POLLOUT  0x0004
#define POLLERR  0x0008
#define POLLHUP  0x0010
#define POLLNVAL 0x0020
struct pollfd {
    int fd;
    short events;
    short revents;
};
typedef unsigned int nfds_t;
#endif

static inline void vl_os_init(void) {}
static inline int vl_sock_close(int fd) { return fd >= 0 ? close(fd) : 0; }
static inline int vl_sock_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0) ? 0 : -1;
}
static inline int vl_sock_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    return setsockopt(fd, level, optname, optval, optlen);
}
static inline int vl_sock_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    return getsockopt(fd, level, optname, optval, optlen);
}
static inline ssize_t vl_sock_read(int fd, void *buf, size_t len) { return recv(fd, buf, len, 0); }
static inline ssize_t vl_sock_write(int fd, const void *buf, size_t len) {
#ifdef MSG_NOSIGNAL
    return send(fd, buf, len, MSG_NOSIGNAL);
#else
    return send(fd, buf, len, 0);
#endif
}
static inline ssize_t vl_sock_sendto(int fd, const void *buf, size_t len, int flags,
                                     const struct sockaddr *to, socklen_t tolen) {
    return sendto(fd, buf, len, flags, to, tolen);
}
static inline ssize_t vl_sock_recvfrom(int fd, void *buf, size_t len, int flags,
                                       struct sockaddr *from, socklen_t *fromlen) {
    return recvfrom(fd, buf, len, flags, from, fromlen);
}
static inline int vl_sock_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    return connect(fd, addr, addrlen);
}
static inline int vl_sock_accept(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    return accept(fd, addr, addrlen);
}
static inline int vl_sock_socket(int domain, int type, int proto) { return socket(domain, type, proto); }
static inline int vl_sock_bind(int fd, const struct sockaddr *addr, socklen_t addrlen) { return bind(fd, addr, addrlen); }
static inline int vl_sock_listen(int fd, int backlog) { return listen(fd, backlog); }
static inline int vl_sock_getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    return getsockname(fd, addr, addrlen);
}
static inline int vl_sock_getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    return getpeername(fd, addr, addrlen);
}
static inline int vl_sock_dup(int fd) { (void)fd; errno = ENOSYS; return -1; }
static inline int vl_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms) {
    fd_set rfds, wfds, efds;
    int maxfd = -1;
    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    FD_ZERO(&efds);
    for (nfds_t i = 0; i < nfds; i++) {
        fds[i].revents = 0;
        if (fds[i].fd < 0 || fds[i].fd >= FD_SETSIZE) continue;
        if (fds[i].events & POLLIN) FD_SET(fds[i].fd, &rfds);
        if (fds[i].events & POLLOUT) FD_SET(fds[i].fd, &wfds);
        FD_SET(fds[i].fd, &efds);
        if (fds[i].fd > maxfd) maxfd = fds[i].fd;
    }
    struct timeval tv, *tvp = NULL;
    if (timeout_ms >= 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        tvp = &tv;
    }
    int rc = select(maxfd + 1, &rfds, &wfds, &efds, tvp);
    if (rc <= 0) return rc;
    int ready = 0;
    for (nfds_t i = 0; i < nfds; i++) {
        if (fds[i].fd < 0 || fds[i].fd >= FD_SETSIZE) continue;
        short rev = 0;
        if (FD_ISSET(fds[i].fd, &rfds)) rev |= POLLIN;
        if (FD_ISSET(fds[i].fd, &wfds)) rev |= POLLOUT;
        if (FD_ISSET(fds[i].fd, &efds)) rev |= POLLERR;
        fds[i].revents = rev;
        if (rev) ready++;
    }
    return ready;
}
static inline uint64_t vl_monotonic_ms(void) {
    return (uint64_t)(esp_timer_get_time() / 1000ULL);
}
static inline int vl_random_bytes(void *buf, size_t len) {
    esp_fill_random(buf, len);
    return 0;
}

#else /* POSIX */

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static inline void vl_os_init(void) {}
static inline int vl_sock_close(int fd) { return fd >= 0 ? close(fd) : 0; }
static inline int vl_sock_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0) ? 0 : -1;
}
static inline int vl_sock_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    return setsockopt(fd, level, optname, optval, optlen);
}
static inline int vl_sock_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    return getsockopt(fd, level, optname, optval, optlen);
}
static inline ssize_t vl_sock_read(int fd, void *buf, size_t len) { return read(fd, buf, len); }
static inline ssize_t vl_sock_write(int fd, const void *buf, size_t len) {
#ifdef MSG_NOSIGNAL
    return send(fd, buf, len, MSG_NOSIGNAL);
#else
    return write(fd, buf, len);
#endif
}
static inline ssize_t vl_sock_sendto(int fd, const void *buf, size_t len, int flags,
                                     const struct sockaddr *to, socklen_t tolen) {
    return sendto(fd, buf, len, flags, to, tolen);
}
static inline ssize_t vl_sock_recvfrom(int fd, void *buf, size_t len, int flags,
                                       struct sockaddr *from, socklen_t *fromlen) {
    return recvfrom(fd, buf, len, flags, from, fromlen);
}
static inline int vl_sock_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    return connect(fd, addr, addrlen);
}
static inline int vl_sock_accept(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    return accept(fd, addr, addrlen);
}
static inline int vl_sock_socket(int domain, int type, int proto) { return socket(domain, type, proto); }
static inline int vl_sock_bind(int fd, const struct sockaddr *addr, socklen_t addrlen) { return bind(fd, addr, addrlen); }
static inline int vl_sock_listen(int fd, int backlog) { return listen(fd, backlog); }
static inline int vl_sock_getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    return getsockname(fd, addr, addrlen);
}
static inline int vl_sock_getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    return getpeername(fd, addr, addrlen);
}
static inline int vl_sock_dup(int fd) {
#ifdef F_DUPFD_CLOEXEC
    return fcntl(fd, F_DUPFD_CLOEXEC, 0);
#else
    return dup(fd);
#endif
}
static inline int vl_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms) { return poll(fds, nfds, timeout_ms); }
static inline uint64_t vl_monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}
static inline int vl_random_bytes(void *buf, size_t len) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(buf, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

#endif /* _WIN32 */
#endif /* VLINK_PLATFORM_OS_H */
