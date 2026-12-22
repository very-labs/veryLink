#ifndef VLINK_WIN_AMDS_H
#define VLINK_WIN_AMDS_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Standalone Windows Apple Mobile Device Service (AMDS / usbmuxd) status & helper module.
 * Distilled from LiveTrans's mobile_mirror_win / mobile_kvm_layout state machine so any
 * Windows host app using `vlink_usb` can detect missing/stopped AMDS and offer 1-click start
 * or installer guidance without coupling Windows service code into `vlink_core`.
 */
typedef enum {
    VLINK_AMDS_READY = 0,
    VLINK_AMDS_NEED_INSTALL = 1,
    VLINK_AMDS_NEED_START = 2,
    VLINK_AMDS_NOT_WINDOWS = 3
} vlink_amds_stage;

typedef struct vlink_amds_status {
    int installed;
    int running;
    int stage;  /* vlink_amds_stage */
} vlink_amds_status;

/* Pure state-machine classifier (unit-testable on all platforms). */
vlink_amds_stage vlink_amds_classify(int is_windows, int installed, int running);

/* Query current host AMDS service status (returns VLINK_AMDS_NOT_WINDOWS on macOS/Linux). */
vlink_amds_status vlink_win_amds_query(void);

/* Human-readable status guidance string (UTF-8). */
const char *vlink_amds_stage_hint(vlink_amds_stage stage);

/* Windows-only: request UAC elevation to start "Apple Mobile Device Service" via sc.exe.
 * Returns 0 if ShellExecuteW succeeded, -1 otherwise (always -1 on non-Windows). */
int vlink_win_amds_start_elevated(void);

#ifdef __cplusplus
}
#endif

#endif
