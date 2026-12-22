#include "vlink_usb/usbmux.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#define USBMUX_VERSION_PLIST 1u
#define USBMUX_TYPE_PLIST    8u

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static size_t frame_plist(uint8_t *buf, size_t cap, uint32_t tag, const char *xml) {
    if (!buf || !xml) return 0;
    size_t xml_len = strlen(xml);
    size_t total = 16u + xml_len;
    if (total > cap || total > 0x00100000u) return 0;
    put_le32(buf + 0, (uint32_t)total);
    put_le32(buf + 4, USBMUX_VERSION_PLIST);
    put_le32(buf + 8, USBMUX_TYPE_PLIST);
    put_le32(buf + 12, tag);
    memcpy(buf + 16, xml, xml_len);
    return total;
}

size_t vlink_usbmux_build_list_devices(uint8_t *buf, size_t cap, uint32_t tag) {
    static const char kXml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>"
        "<key>MessageType</key><string>ListDevices</string>"
        "<key>ClientVersionString</key><string>veryLink-usb</string>"
        "<key>ProgName</key><string>veryLink</string>"
        "</dict></plist>\n";
    return frame_plist(buf, cap, tag, kXml);
}

size_t vlink_usbmux_build_connect(uint8_t *buf, size_t cap, uint32_t tag,
                                  int device_id, uint16_t device_port_host_order) {
    if (device_id <= 0 || device_port_host_order == 0) return 0;
    /* usbmuxd expects PortNumber in network byte order (big-endian 16-bit integer). */
    uint16_t net_port = htons(device_port_host_order);
    char xml[512];
    int n = snprintf(
        xml, sizeof xml,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>"
        "<key>MessageType</key><string>Connect</string>"
        "<key>DeviceID</key><integer>%d</integer>"
        "<key>PortNumber</key><integer>%u</integer>"
        "<key>ClientVersionString</key><string>veryLink-usb</string>"
        "<key>ProgName</key><string>veryLink</string>"
        "</dict></plist>\n",
        device_id, (unsigned)net_port);
    if (n <= 0 || (size_t)n >= sizeof xml) return 0;
    return frame_plist(buf, cap, tag, xml);
}

int vlink_usbmux_parse_result(const char *plist_xml, int *out_number) {
    if (!plist_xml || !out_number) return -1;
    const char *k = strstr(plist_xml, "<key>Number</key>");
    if (!k) return -1;
    const char *iv = strstr(k, "<integer>");
    if (!iv) return -1;
    iv += 9;
    char *end = NULL;
    errno = 0;
    long v = strtol(iv, &end, 10);
    if (!end || end == iv || errno == ERANGE || v < INT_MIN || v > INT_MAX ||
        strncmp(end, "</integer>", 10) != 0) {
        return -1;
    }
    *out_number = (int)v;
    return 0;
}

static int extract_xml_value(const char *block, const char *block_end,
                             const char *key_tag, const char *val_open, const char *val_close,
                             char *out, size_t cap) {
    const char *k = strstr(block, key_tag);
    if (!k || k >= block_end) return 0;
    const char *v = strstr(k, val_open);
    if (!v || v >= block_end) return 0;
    v += strlen(val_open);
    const char *e = strstr(v, val_close);
    if (!e || e > block_end) return 0;
    size_t len = (size_t)(e - v);
    if (len >= cap) len = cap - 1;
    memcpy(out, v, len);
    out[len] = '\0';
    return 1;
}

int vlink_usbmux_parse_device_list(const char *plist_xml, vlink_usb_device *out,
                                   int cap, int usb_only) {
    if (!plist_xml || !out || cap <= 0) return 0;
    const char *xml_end = plist_xml + strlen(plist_xml);
    int count = 0;
    const char *cursor = plist_xml;
    while (count < cap) {
        const char *dev = strstr(cursor, "<key>DeviceID</key>");
        if (!dev) break;
        const char *next_dev = strstr(dev + 19, "<key>DeviceID</key>");
        const char *block_end = next_dev ? next_dev : xml_end;

        char id_str[32] = {0};
        char serial[64] = {0};
        char conn_type[32] = {0};
        if (extract_xml_value(dev, block_end, "<key>DeviceID</key>", "<integer>", "</integer>",
                              id_str, sizeof id_str)) {
            char *endp = NULL;
            long did_l = strtol(id_str, &endp, 10);
            int did = (endp && endp != id_str && did_l > 0 && did_l <= 0x7fffffffL) ? (int)did_l : 0;
            (void)extract_xml_value(dev, block_end, "<key>SerialNumber</key>", "<string>", "</string>",
                                    serial, sizeof serial);
            (void)extract_xml_value(dev, block_end, "<key>ConnectionType</key>", "<string>", "</string>",
                                    conn_type, sizeof conn_type);
            int is_usb = (conn_type[0] == '\0' || strcmp(conn_type, "USB") == 0) ? 1 : 0;
            if (did > 0 && (!usb_only || is_usb)) {
                memset(&out[count], 0, sizeof out[count]);
                out[count].device_id = did;
                snprintf(out[count].serial, sizeof out[count].serial, "%s", serial);
                out[count].is_usb = is_usb;
                count++;
            }
        }
        if (!next_dev) break;
        cursor = next_dev;
    }
    return count;
}

static int send_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
#ifdef _WIN32
        int n = send((SOCKET)fd, (const char *)(buf + sent), chunk > 65536u ? 65536 : (int)chunk, 0);
        if (n <= 0) return -1;
#else
        ssize_t n = send(fd, (const char *)(buf + sent), chunk, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
#endif
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all_fd(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        size_t chunk = len - got;
#ifdef _WIN32
        int n = recv((SOCKET)fd, (char *)(buf + got), chunk > 65536u ? 65536 : (int)chunk, 0);
        if (n <= 0) return -1;
#else
        ssize_t n = recv(fd, (char *)(buf + got), chunk, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
#endif
        got += (size_t)n;
    }
    return 0;
}

int vlink_usbmux_connect_daemon(void) {
#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    DWORD tv_ms = 5000;
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv_ms, sizeof tv_ms);
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv_ms, sizeof tv_ms);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(27015);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0 || s > (SOCKET)INT_MAX) {
        closesocket(s);
        return -1;
    }
    return (int)s;
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct sockaddr_un su;
    memset(&su, 0, sizeof su);
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof su.sun_path, "/var/run/usbmuxd");
    if (connect(fd, (struct sockaddr *)&su, sizeof su) != 0) {
        close(fd);
        return -1;
    }
    return fd;
#endif
}

static char *usbmux_recv_plist(int fd, uint32_t expected_tag) {
    uint8_t hdr[16];
    if (recv_all_fd(fd, hdr, sizeof hdr) != 0) return NULL;
    uint32_t total = get_le32(hdr);
    uint32_t ver = get_le32(hdr + 4);
    uint32_t typ = get_le32(hdr + 8);
    uint32_t tag = get_le32(hdr + 12);
    if (total < 16u || total > 0x00100000u || ver != USBMUX_VERSION_PLIST ||
        typ != USBMUX_TYPE_PLIST || (expected_tag != 0 && tag != expected_tag)) {
        return NULL;
    }
    size_t body_len = (size_t)(total - 16u);
    char *xml = (char *)malloc(body_len + 1u);
    if (!xml) return NULL;
    if (body_len > 0 && recv_all_fd(fd, (uint8_t *)xml, body_len) != 0) {
        free(xml);
        return NULL;
    }
    xml[body_len] = '\0';
    if (memchr(xml, '\0', body_len) != NULL) {
        free(xml);
        return NULL;
    }
    return xml;
}

int vlink_usbmux_list_devices(vlink_usb_device *out, int cap) {
    int fd = vlink_usbmux_connect_daemon();
    if (fd < 0) return -1;
    uint8_t req[512];
    size_t n = vlink_usbmux_build_list_devices(req, sizeof req, 1u);
    if (!n || send_all_fd(fd, req, n) != 0) {
#ifdef _WIN32
        closesocket((SOCKET)fd);
#else
        close(fd);
#endif
        return -1;
    }
    char *xml = usbmux_recv_plist(fd, 1u);
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close(fd);
#endif
    if (!xml) return -1;
    int count = vlink_usbmux_parse_device_list(xml, out, cap, 1);
    free(xml);
    return count;
}

int vlink_usbmux_connect_port(int device_id, uint16_t device_port_host_order) {
    int fd = vlink_usbmux_connect_daemon();
    if (fd < 0) return -1;
    uint8_t req[640];
    size_t n = vlink_usbmux_build_connect(req, sizeof req, 2u, device_id, device_port_host_order);
    if (!n || send_all_fd(fd, req, n) != 0) {
#ifdef _WIN32
        closesocket((SOCKET)fd);
#else
        close(fd);
#endif
        return -1;
    }
    char *xml = usbmux_recv_plist(fd, 2u);
    int res = -1;
    int ok = (xml && vlink_usbmux_parse_result(xml, &res) == 0 && res == 0);
    free(xml);
    if (!ok) {
#ifdef _WIN32
        closesocket((SOCKET)fd);
#else
        close(fd);
#endif
        return -1;
    }
    return fd;
}
