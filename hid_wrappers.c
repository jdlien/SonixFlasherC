#include "hid_wrappers.h"
#include <string.h>

static libusb_context *g_usb_ctx = NULL;

int hid_init(void) {
    return libusb_init(&g_usb_ctx);
}

int hid_exit(void) {
    if (g_usb_ctx) {
        libusb_exit(g_usb_ctx);
        g_usb_ctx = NULL;
    }
    return 0;
}

const wchar_t* hid_error(hid_device *dev) {
    return L"USB Control Transfer Error (Run utility with sudo)";
}

void hid_close(hid_device *dev) {
    if (dev) {
        libusb_release_interface(dev, 0);
        libusb_close(dev);
    }
}

hid_device* hid_open(uint16_t vendor_id, uint16_t product_id, const wchar_t *serial_number) {
    if (!g_usb_ctx) {
        if (hid_init() != 0) return NULL;
    }
    libusb_device_handle *handle = libusb_open_device_with_vid_pid(g_usb_ctx, vendor_id, product_id);
    if (!handle) return NULL;

    // Claim interface 0 (Sonix bootloaders expose flash capabilities here)
    if (libusb_claim_interface(handle, 0) < 0) {
        libusb_close(handle);
        return NULL;
    }
    return handle;
}

int hid_send_feature_report(hid_device *dev, const unsigned char *data, size_t length) {
    if (length == 0) return -1;
    unsigned char report_id = data[0];
    const unsigned char *payload = data;
    size_t payload_len = length;

    // Strip report ID 0 if present, matching hidapi's standard behavior
    if (report_id == 0x00) {
        payload++;
        payload_len--;
    }

    int res = libusb_control_transfer(
        dev,
        0x21,                    // bmRequestType: Class | Interface | Out
        0x09,                    // bRequest: SET_REPORT
        (0x03 << 8) | report_id, // wValue: Feature Report Type (0x03) | Report ID
        0,                       // wIndex: Interface 0
        (unsigned char *)payload,
        payload_len,
        1000                     // Timeout in ms
    );

    // A short transfer isn't the whole report.
    if (res >= 0 && (size_t)res == payload_len) {
        return (report_id == 0x00) ? (res + 1) : res;
    }
    return -1;
}

int hid_get_feature_report(hid_device *dev, unsigned char *data, size_t length) {
    if (length == 0) return -1;
    unsigned char report_id = data[0];

    int res = libusb_control_transfer(
        dev,
        0xA1,                    // bmRequestType: Class | Interface | In
        0x01,                    // bRequest: GET_REPORT
        (0x03 << 8) | report_id, // wValue: Feature Report Type (0x03) | Report ID
        0,                       // wIndex: Interface 0
        data + 1,                // Offset payload by 1 to preserve report ID byte position
        length - 1,
        1000                     // Timeout in ms
    );

    if (res >= 0) {
        data[0] = report_id;
        return res + 1;
    }
    return -1;
}

// Open the one device with this VID and PID at this bus and port path, and
// nothing else: the device list is read (libusb reads it from the system's
// registry), and only the matching device is opened. *elsewhere counts the
// devices with this VID and PID at other locations.
hid_device* hid_open_location(uint16_t vendor_id, uint16_t product_id, uint8_t bus, const uint8_t *ports, int nports, int *elsewhere, bool alone) {
    *elsewhere = 0;
    if (!g_usb_ctx) {
        if (hid_init() != 0) return NULL;
    }
    libusb_device **list;
    ssize_t n = libusb_get_device_list(g_usb_ctx, &list);
    if (n < 0) return NULL;
    libusb_device *found = NULL;
    for (ssize_t i = 0; i < n; i++) {
        struct libusb_device_descriptor d;
        if (libusb_get_device_descriptor(list[i], &d) != 0) continue;
        if (d.idVendor != vendor_id || d.idProduct != product_id) continue;
        uint8_t p[8];
        int     k = libusb_get_port_numbers(list[i], p, sizeof(p));
        if (libusb_get_bus_number(list[i]) == bus && k == nports && memcmp(p, ports, (size_t)k) == 0) {
            found = list[i];
        } else {
            (*elsewhere)++;
        }
    }
    libusb_device_handle *handle = NULL;
    // With `alone`, another device with this VID and PID anywhere means
    // nothing is opened: which one is meant can't be known.
    if (found && !(alone && *elsewhere > 0) && libusb_open(found, &handle) == 0) {
        if (libusb_claim_interface(handle, 0) < 0) {
            libusb_close(handle);
            handle = NULL;
        }
    }
    libusb_free_device_list(list, 1);
    return handle;
}

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

// The registry entry ID of the one USB device with this VID and PID at this
// macOS locationID, read from the registry with nothing opened: 1 and *out
// set when exactly one is there, 0 when none, -1 on an error or several.
int registry_id_at(uint16_t vendor_id, uint16_t product_id, uint32_t location, uint64_t *out) {
    CFMutableDictionaryRef m = IOServiceMatching("IOUSBHostDevice");
    if (!m) return -1;
    int v = vendor_id, p = product_id;
    CFNumberRef nv = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &v);
    CFNumberRef np = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &p);
    if (!nv || !np) {
        if (nv) CFRelease(nv);
        if (np) CFRelease(np);
        CFRelease(m);
        return -1;
    }
    CFDictionarySetValue(m, CFSTR("idVendor"), nv);
    CFDictionarySetValue(m, CFSTR("idProduct"), np);
    CFRelease(nv);
    CFRelease(np);
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS) return -1; // consumes m
    int           found = 0;
    io_service_t  s;
    while ((s = IOIteratorNext(it))) {
        CFTypeRef loc = IORegistryEntryCreateCFProperty(s, CFSTR("locationID"), kCFAllocatorDefault, 0);
        uint32_t  l   = 0;
        bool      ok  = loc && CFGetTypeID(loc) == CFNumberGetTypeID() && CFNumberGetValue((CFNumberRef)loc, kCFNumberSInt32Type, &l);
        if (loc) CFRelease(loc);
        if (!ok) {
            found = -1;
        } else if (l == location && found >= 0) {
            uint64_t id = 0;
            if (IORegistryEntryGetRegistryEntryID(s, &id) != KERN_SUCCESS || found == 1) {
                found = -1;
            } else {
                *out  = id;
                found = 1;
            }
        }
        IOObjectRelease(s);
    }
    IOObjectRelease(it);
    return found;
}
#endif
