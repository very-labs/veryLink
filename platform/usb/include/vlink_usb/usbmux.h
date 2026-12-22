#ifndef VLINK_USB_USBMUX_H
#define VLINK_USB_USBMUX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Standalone cross-platform Apple usbmuxd plist wire client (optional module `vlink_usb`).
 * Connects to `/var/run/usbmuxd` (macOS/Linux) or `127.0.0.1:27015` (Windows AMDS),
 * enumerates USB-attached iOS devices, and opens a TCP-like byte-stream fd to any port
 * on the device — ready to plug directly into veryLink's pluggable carrier layer.
 */
#define VLINK_USBMUX_MAX_DEVICES 16

typedef struct vlink_usb_device {
    int device_id;
    char serial[64];
    int is_usb;  /* 1 = USB, 0 = Network/other */
} vlink_usb_device;

/* Wire builders (pure, zero I/O, unit-testable): 16-byte usbmuxd header + XML plist.
 * Returns total frame bytes written, or 0 if buffer too small. */
size_t vlink_usbmux_build_list_devices(uint8_t *buf, size_t cap, uint32_t tag);
size_t vlink_usbmux_build_connect(uint8_t *buf, size_t cap, uint32_t tag,
                                  int device_id, uint16_t device_port_host_order);

/* Wire parsers (pure, zero I/O, unit-testable):
 * Parse usbmuxd Result plist `<key>Number</key><integer>N</integer>`; returns 0 on parse ok. */
int vlink_usbmux_parse_result(const char *plist_xml, int *out_number);
/* Parse usbmuxd DeviceList plist; writes up to `cap` USB devices (or all if usb_only == 0). */
int vlink_usbmux_parse_device_list(const char *plist_xml, vlink_usb_device *out,
                                   int cap, int usb_only);

/* Live daemon helpers:
 * Open socket to local usbmuxd daemon (`/var/run/usbmuxd` on POSIX, `127.0.0.1:27015` on Windows).
 * Returns fd >= 0 on success, -1 if daemon is unavailable. */
int vlink_usbmux_connect_daemon(void);

/* Query local usbmuxd for currently attached USB iOS devices. Returns count (>=0) or -1 on error. */
int vlink_usbmux_list_devices(vlink_usb_device *out, int cap);

/* Open a live USB tunnel fd to `device_port_host_order` on `device_id`.
 * Returns connected stream fd >= 0 on success, -1 on failure. */
int vlink_usbmux_connect_port(int device_id, uint16_t device_port_host_order);

#ifdef __cplusplus
}
#endif

#endif
