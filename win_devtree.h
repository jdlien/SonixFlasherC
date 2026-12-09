// ak820pro (github.com/jdlien/ak820-pro), Windows only: the update-mode
// device found through the device tree, by its USB location, with nothing
// opened. hidapi's hid_open(vid, pid) enumerates, and so opens, every HID
// device on the machine (an APC UPS was wedged that way on the machine this
// was written for), so a checked flash opens only the one path found here.
#ifndef WIN_DEVTREE_H
#define WIN_DEVTREE_H

#include <stddef.h>
#include <stdint.h>

// The present USB devices with this VID and PID (the USB device nodes, not
// their interfaces): how many there are, or -1 when the device tree can't be
// read (`why` says why). When there is exactly one and it is at `location`
// (its first location path, `PCIROOT(..)#..#USB(n)`), `*arrival` is its last
// arrival time (a FILETIME, which changes at each appearance: the Windows
// counterpart of the Mac's registry entry ID), and `hid_path` its one HID
// interface's path; otherwise `hid_path` is empty and `why` says why.
int win_bootloader_at(uint16_t vid, uint16_t pid, const char *location, unsigned long long *arrival, char *hid_path, size_t path_cap, char *why, size_t why_cap);

#endif
