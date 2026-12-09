// ak820pro, Windows only: see win_devtree.h. Every call here reads the
// Configuration Manager's records; none opens a device.
#ifdef _WIN32

#include "win_devtree.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include <initguid.h>
#include <windows.h>
#include <cfgmgr32.h>
#include <devpropdef.h>

// Defined here under our own names, so no header's version matters.
// DEVPKEY_Device_LocationPaths
DEFINE_DEVPROPKEY(AK_LocationPaths, 0xa45c254e, 0xdf1c, 0x4efd, 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0, 37);
// DEVPKEY_Device_LastArrivalDate
DEFINE_DEVPROPKEY(AK_LastArrivalDate, 0x83da6326, 0x97a6, 0x4088, 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29, 102);
// DEVPKEY_Device_InstanceId
DEFINE_DEVPROPKEY(AK_InstanceId, 0x78c34fc8, 0x104a, 0x4aca, 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57, 256);
// GUID_DEVINTERFACE_HID
DEFINE_GUID(AK_GUID_HID, 0x4d1e55b2, 0xf16f, 0x11cf, 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30);

static void say(char *why, size_t cap, const char *msg) {
    if (why && cap) snprintf(why, cap, "%s", msg);
}

static void sayn(char *why, size_t cap, const char *fmt, unsigned long a) {
    if (why && cap) snprintf(why, cap, fmt, a);
}

// A NUL-separated, double-NUL-terminated list of device IDs (the USB
// enumerator's present devices), or NULL. Sized and fetched again while it
// grows in between.
static wchar_t *usb_ids(char *why, size_t cap) {
    ULONG flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
    for (int tries = 0; tries < 4; tries++) {
        ULONG     len = 0;
        CONFIGRET cr  = CM_Get_Device_ID_List_SizeW(&len, L"USB", flags);
        if (cr != CR_SUCCESS) {
            sayn(why, cap, "the USB device list couldn't be sized (CONFIGRET %lu)", cr);
            return NULL;
        }
        wchar_t *buf = calloc((size_t)len + 2, sizeof(wchar_t));
        if (!buf) return NULL;
        cr = CM_Get_Device_ID_ListW(L"USB", buf, len, flags);
        if (cr == CR_SUCCESS) return buf;
        free(buf);
        if (cr != CR_BUFFER_SMALL) {
            sayn(why, cap, "the USB device list couldn't be read (CONFIGRET %lu)", cr);
            return NULL;
        }
    }
    say(why, cap, "the USB device list kept changing while it was read");
    return NULL;
}

// The present HID interfaces' paths, the same kind of list.
static wchar_t *hid_interfaces(char *why, size_t cap) {
    for (int tries = 0; tries < 4; tries++) {
        ULONG     len = 0;
        CONFIGRET cr  = CM_Get_Device_Interface_List_SizeW(&len, (LPGUID)&AK_GUID_HID, NULL, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
        if (cr != CR_SUCCESS) {
            sayn(why, cap, "the HID interface list couldn't be sized (CONFIGRET %lu)", cr);
            return NULL;
        }
        wchar_t *buf = calloc((size_t)len + 2, sizeof(wchar_t));
        if (!buf) return NULL;
        cr = CM_Get_Device_Interface_ListW((LPGUID)&AK_GUID_HID, NULL, buf, len, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
        if (cr == CR_SUCCESS) return buf;
        free(buf);
        if (cr != CR_BUFFER_SMALL) {
            sayn(why, cap, "the HID interface list couldn't be read (CONFIGRET %lu)", cr);
            return NULL;
        }
    }
    say(why, cap, "the HID interface list kept changing while it was read");
    return NULL;
}

// A device node's property, into `buf`; its type must be `want`.
static bool node_property(DEVINST inst, const DEVPROPKEY *key, DEVPROPTYPE want, void *buf, ULONG *size) {
    DEVPROPTYPE type = 0;
    return CM_Get_DevNode_PropertyW(inst, key, &type, (PBYTE)buf, size, 0) == CR_SUCCESS && type == want;
}

// The first of a node's location paths, as UTF-8.
static bool first_location(DEVINST inst, char *out, size_t cap) {
    wchar_t paths[2048];
    ULONG   size = sizeof(paths) - 2 * sizeof(wchar_t);
    memset(paths, 0, sizeof(paths));
    if (!node_property(inst, &AK_LocationPaths, DEVPROP_TYPE_STRING_LIST, paths, &size)) return false;
    if (!paths[0]) return false;
    return WideCharToMultiByte(CP_UTF8, 0, paths, -1, out, (int)cap, NULL, NULL) > 0;
}

int win_bootloader_at(uint16_t vid, uint16_t pid, const char *location, unsigned long long *arrival, char *hid_path, size_t path_cap, char *why, size_t why_cap) {
    *arrival = 0;
    if (hid_path && path_cap) hid_path[0] = 0;
    if (why && why_cap) why[0] = 0;
    wchar_t prefix[32];
    swprintf(prefix, 32, L"USB\\VID_%04X&PID_%04X\\", vid, pid);
    size_t   plen = wcslen(prefix);
    wchar_t *ids  = usb_ids(why, why_cap);
    if (!ids) return -1;
    int     count = 0;
    DEVINST found = 0;
    for (wchar_t *id = ids; *id; id += wcslen(id) + 1) {
        // The USB device itself: `USB\VID_..&PID_..\<its ID>`; a composite
        // device's functions (`&MI_..`) don't match the prefix.
        if (_wcsnicmp(id, prefix, plen) != 0) continue;
        DEVINST inst = 0;
        if (CM_Locate_DevNodeW(&inst, id, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS) continue; // gone meanwhile
        count++;
        found = inst;
    }
    free(ids);
    if (count != 1) {
        sayn(why, why_cap, "%lu devices with this VID and PID are on USB", (unsigned long)count);
        return count;
    }
    char here[1024];
    if (!first_location(found, here, sizeof(here))) {
        say(why, why_cap, "the device's location can't be read");
        return count;
    }
    if (strcmp(here, location) != 0) {
        say(why, why_cap, "the device isn't at the location");
        return count;
    }
    FILETIME ft   = {0};
    ULONG    size = sizeof(ft);
    if (!node_property(found, &AK_LastArrivalDate, DEVPROP_TYPE_FILETIME, &ft, &size) || size != sizeof(ft)) {
        say(why, why_cap, "the device's arrival time can't be read");
        return count;
    }
    *arrival = ((unsigned long long)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    if (!hid_path || !path_cap) return count;
    // Its one HID interface: the interface whose device node descends from
    // this USB device (directly, or through a composite device's function).
    wchar_t *ifs = hid_interfaces(why, why_cap);
    if (!ifs) return count;
    int     under = 0;
    wchar_t chosen[1024];
    chosen[0] = 0;
    for (wchar_t *p = ifs; *p; p += wcslen(p) + 1) {
        wchar_t     inst_id[512];
        ULONG       isz  = sizeof(inst_id) - sizeof(wchar_t);
        DEVPROPTYPE type = 0;
        memset(inst_id, 0, sizeof(inst_id));
        if (CM_Get_Device_Interface_PropertyW(p, &AK_InstanceId, &type, (PBYTE)inst_id, &isz, 0) != CR_SUCCESS || type != DEVPROP_TYPE_STRING) continue;
        DEVINST node = 0;
        if (CM_Locate_DevNodeW(&node, inst_id, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS) continue;
        for (int up = 0; up < 3; up++) {
            DEVINST parent = 0;
            if (CM_Get_Parent(&parent, node, 0) != CR_SUCCESS) break;
            if (parent == found) {
                under++;
                if (wcslen(p) < sizeof(chosen) / sizeof(chosen[0])) wcscpy(chosen, p);
                break;
            }
            node = parent;
        }
    }
    free(ifs);
    if (under != 1 || !chosen[0]) {
        sayn(why, why_cap, "the device has %lu HID interfaces, not one", (unsigned long)under);
        return count;
    }
    if (WideCharToMultiByte(CP_UTF8, 0, chosen, -1, hid_path, (int)path_cap, NULL, NULL) <= 0) {
        hid_path[0] = 0;
        say(why, why_cap, "the HID interface's path is too long");
    }
    return count;
}

#endif
