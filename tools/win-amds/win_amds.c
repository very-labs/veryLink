#include "vlink_win_amds.h"

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>

static const wchar_t *const kAmdsNames[] = {
    L"Apple Mobile Device Service",
    L"Apple Mobile Device"
};

static const wchar_t *find_installed_amds_name(int *out_running) {
    if (out_running) *out_running = 0;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return NULL;
    const wchar_t *found = NULL;
    for (size_t i = 0; i < sizeof(kAmdsNames) / sizeof(kAmdsNames[0]); ++i) {
        SC_HANDLE svc = OpenServiceW(scm, kAmdsNames[i], SERVICE_QUERY_STATUS);
        if (svc) {
            found = kAmdsNames[i];
            SERVICE_STATUS_PROCESS ssp;
            DWORD needed = 0;
            if (out_running &&
                QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp,
                                     sizeof ssp, &needed) &&
                ssp.dwCurrentState == SERVICE_RUNNING) {
                *out_running = 1;
            }
            CloseServiceHandle(svc);
            break;
        }
    }
    CloseServiceHandle(scm);
    return found;
}
#endif

vlink_amds_stage vlink_amds_classify(int is_windows, int installed, int running) {
    if (!is_windows) return VLINK_AMDS_NOT_WINDOWS;
    if (!installed) return VLINK_AMDS_NEED_INSTALL;
    if (!running) return VLINK_AMDS_NEED_START;
    return VLINK_AMDS_READY;
}

vlink_amds_status vlink_win_amds_query(void) {
    vlink_amds_status st = {0, 0, VLINK_AMDS_NOT_WINDOWS};
#ifdef _WIN32
    int running = 0;
    const wchar_t *name = find_installed_amds_name(&running);
    st.installed = name ? 1 : 0;
    st.running = running;
    st.stage = (int)vlink_amds_classify(1, st.installed, st.running);
#endif
    return st;
}

const char *vlink_amds_stage_hint(vlink_amds_stage stage) {
    switch (stage) {
    case VLINK_AMDS_READY:
        return "Apple Mobile Device Service (AMDS) is running";
    case VLINK_AMDS_NEED_INSTALL:
        return "Apple Mobile Device Service (AMDS) is not installed; install Apple Devices / iTunes AMDS MSI";
    case VLINK_AMDS_NEED_START:
        return "Apple Mobile Device Service (AMDS) is installed but stopped; start service with elevation";
    case VLINK_AMDS_NOT_WINDOWS:
        return "Non-Windows host uses native /var/run/usbmuxd";
    default:
        return "Unknown AMDS state";
    }
}

int vlink_win_amds_start_elevated(void) {
#ifdef _WIN32
    const wchar_t *svc_name = find_installed_amds_name(NULL);
    if (!svc_name) return -1;
    wchar_t sys_dir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sys_dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 16) return -1;
    wchar_t sc_path[MAX_PATH + 16];
    if (swprintf(sc_path, MAX_PATH + 16, L"%ls\\sc.exe", sys_dir) < 0) return -1;
    wchar_t args[128];
    if (swprintf(args, 128, L"start \"%ls\"", svc_name) < 0) return -1;
    HINSTANCE r = ShellExecuteW(NULL, L"runas", sc_path, args, NULL, SW_HIDE);
    return ((intptr_t)r > 32) ? 0 : -1;
#else
    return -1;
#endif
}
