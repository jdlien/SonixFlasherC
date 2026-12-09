#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <getopt.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>
#include "win_devtree.h"
#else
#include <limits.h>
#include <unistd.h>
#endif
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <sys/time.h> // gettimeofday (MinGW-w64 has it too)

#include "sha256.h"

#ifdef USE_LIBUSB
#include "hid_wrappers.h"
#else
#include <hidapi.h>
#endif

#define REPORT_SIZE 64
#define USER_ROM_SIZE_SN32F260 30   // in KB
#define USER_ROM_SIZE_SN32F220 16   // in KB
#define USER_ROM_SIZE_SN32F230 32   // in KB
#define USER_ROM_SIZE_SN32F240 64   // in KB
#define USER_ROM_SIZE_SN32F240B 64  // in KB
#define USER_ROM_SIZE_SN32F240C 128 // in KB
#define USER_ROM_SIZE_SN32F280 128  // in KB
#define USER_ROM_SIZE_SN32F290 256  // in KB
#define USER_ROM_SIZE_KB(x) ((x) * 1024)

#define USER_ROM_PAGES_SN32F260 480
#define USER_ROM_PAGES_SN32F220 16
#define USER_ROM_PAGES_SN32F230 32
#define USER_ROM_PAGES_SN32F240 64
#define USER_ROM_PAGES_SN32F240B 1024
#define USER_ROM_PAGES_SN32F240C 128
#define USER_ROM_PAGES_SN32F280 128
#define USER_ROM_PAGES_SN32F290 256

#define QMK_OFFSET_DEFAULT 0x200
#define MIN_FIRMWARE 0x100

#define CMD_BASE 0x55AA
#define CMD_GET_FW_VERSION 0x1
#define CMD_COMPARE_CODE_OPTION 0x2
#define CMD_SET_ENCRYPTION_ALGO 0x3
#define CMD_ENABLE_ERASE 0x4
#define CMD_ENABLE_PROGRAM 0x5
#define CMD_GET_CHECKSUM 0x6
#define CMD_RETURN_USER_MODE 0x7
#define CMD_SET_CS 0x8
#define CMD_GET_CS 0x9
#define CMD_VERIFY(x) ((CMD_BASE << 8) | (x))

#define CMD_ACK 0xFAFAFAFA
#define LAST_CHUNK_OFFSET (REPORT_SIZE - sizeof(uint32_t))

#define SN240 1
#define SN260 2
#define SN240B 3
#define SN280 4
#define SN290 5
#define SN240C 6

#define CS0_0 0x0000
#define CS0_1 0xFFFF

#define CS1 0x5A5A
#define CS2 0xA5A5
#define CS3 0x55AA

#define SONIX_VID 0x0c45
#define SN229_PID 0x7900
#define SN239_PID SN229_PID
#define SN249_PID SN229_PID
#define SN248B_PID 0x7040
#define SN248C_PID 0x7160
#define SN268_PID 0x7010
#define SN289_PID 0x7120
#define SN299_PID 0x7140

#define EVISION_VID 0x320F
#define APPLE_VID 0x05ac

#define MAX_ATTEMPTS 5
#define RETRY_DELAY_MS 100

#define PROJECT_NAME "sonixflasher"
#define PROJECT_VER "2.0.8-ak820pro.12"

uint16_t           BLANK_CHECKSUM   = 0x0000;
uint16_t           CS0              = CS0_0;
uint16_t           USER_ROM_SIZE    = USER_ROM_SIZE_SN32F260;
uint16_t           USER_ROM_PAGES   = USER_ROM_PAGES_SN32F260;
long               MAX_FIRMWARE     = USER_ROM_SIZE_KB(USER_ROM_SIZE_SN32F260);
bool               flash_jumploader = false;
bool               debug            = false;
static uint16_t    code_option      = 0x0000; // Initial Code Option Table
int                chip;
int                cs_level;
const unsigned int known_isp_pids[] = {SN229_PID, SN239_PID, SN249_PID, SN248B_PID, SN248C_PID, SN268_PID, SN289_PID, SN299_PID};

// ---- ak820pro (github.com/jdlien/ak820-pro): the image checked in memory
// before the erase (--sha256, --length), one device by its USB location
// (--location), back to user mode with nothing erased (--reboot-only), and
// evidence files for the agent that starts this (--evidence). Without those
// options sonixflasher behaves as upstream's.

#define EXIT_REFUSED 2 // refused before the device was opened: nothing touched

static const char *evidence_dir     = NULL;
static const char *ev_mode          = "flash";
static const char *ev_stage         = "start"; // the last stage reached
// Why the stage failed: "board" (the bootloader answered this command, and
// said no: a NAK, a wrong checksum), "unrelated" (a reply to another
// command: this one's outcome is unknown), "transport" (a transfer that
// didn't complete: what the board did is unknown), or "none". Reset at each
// stage, so a cause is always this stage's.
static const char *ev_cause = "none";
static bool        ev_erase_started = false;   // the board may have been changed
static bool        ev_programmed    = false;   // every chunk sent
static const char *ev_checksum      = "none";  // "ok", "failed" or "none"
static bool        ev_rebooted      = false;
static char        ev_detail[256]   = "";
static char        ev_sha[65]       = "";
static long        ev_length        = 0;
static const char *ev_location      = "";
static const char *ev_file          = "";
static long        ev_start_sec = 0, ev_start_usec = 0;
static unsigned long long ev_registry_id = 0; // --registry-id, named in writer.json
static long               ev_test_flip   = -1; // --test-flip-byte, named in writer.json
static int                ev_launcher    = 0;  // the parent at the start (writer.json)

// The parent's PID, for the evidence (informational): on Windows the PID the
// process was started by, from a process snapshot (0 if it can't be read).
static int parent_pid(void) {
#ifdef _WIN32
    int    parent = 0;
    DWORD  me     = GetCurrentProcessId();
    HANDLE snap   = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    for (BOOL ok = Process32First(snap, &pe); ok; ok = Process32Next(snap, &pe)) {
        if (pe.th32ProcessID == me) {
            parent = (int)pe.th32ParentProcessID;
            break;
        }
    }
    CloseHandle(snap);
    return parent;
#else
    return (int)getppid();
#endif
}

// --not-after: the last moment, on the clock that keeps counting while the
// Mac sleeps (CLOCK_MONOTONIC, nanoseconds), a destructive command may be
// sent: the power reading the agent admitted is that old at most. 0: none.
// On Windows the clock is GetTickCount64's, in nanoseconds (it counts
// through sleep too), as the agent reads it.
static unsigned long long not_after_ns = 0;

static bool past_deadline(void) {
#ifdef __APPLE__
    return not_after_ns && clock_gettime_nsec_np(CLOCK_MONOTONIC) > not_after_ns;
#elif defined(_WIN32)
    return not_after_ns && GetTickCount64() * 1000000ULL > not_after_ns;
#else
    return false;
#endif
}

static void own_start_time(long *sec, long *usec) {
    *sec  = 0;
    *usec = 0;
#ifdef __APPLE__
    struct kinfo_proc kp;
    size_t            len    = sizeof(kp);
    int               mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getpid()};
    if (sysctl(mib, 4, &kp, &len, NULL, 0) == 0 && len == sizeof(kp)) {
        *sec  = (long)kp.kp_proc.p_starttime.tv_sec;
        *usec = (long)kp.kp_proc.p_starttime.tv_usec;
    }
#elif defined(_WIN32)
    // The creation time the kernel keeps, as the agent reads it
    // (GetProcessTimes), in Unix seconds and microseconds.
    FILETIME c, e, k, u;
    if (GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) {
        unsigned long long t     = ((unsigned long long)c.dwHighDateTime << 32) | c.dwLowDateTime;
        const unsigned long long EPOCH = 116444736000000000ULL; // 1970 in FILETIME ticks
        if (t > EPOCH) {
            unsigned long long us = (t - EPOCH) / 10;
            *sec                  = (long)(us / 1000000ULL);
            *usec                 = (long)(us % 1000000ULL);
        }
    }
#endif
}

#ifdef _WIN32
// Started by an agent with no console: every console event is ignored, as
// the signals are elsewhere (a logoff or shutdown still ends the process).
static BOOL WINAPI ignore_console_event(DWORD type) {
    (void)type;
    return TRUE;
}
#endif

// JSON string contents: quotes, backslashes and control characters escaped.
static void json_escape(char *out, size_t cap, const char *in) {
    size_t o = 0;
    for (; *in && o + 7 < cap; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
}

// Write-then-rename, synced, so a reader sees all of a file or none of it.
static bool write_evidence(const char *name, const char *content, bool must_sync) {
    char tmp[4096], dst[4096];
    snprintf(tmp, sizeof(tmp), "%s/.%s.tmp-%d", evidence_dir, name, (int)getpid());
    snprintf(dst, sizeof(dst), "%s/%s", evidence_dir, name);
#ifdef _WIN32
    // Created only if nothing is there (a leftover, or anything put in its
    // place, is deleted first, never written through), flushed to the disk,
    // then moved into place with the move itself written through.
    DeleteFileA(tmp);
    HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD  len = (DWORD)strlen(content), done = 0;
    bool   ok  = true;
    while (ok && done < len) {
        DWORD w = 0;
        ok      = WriteFile(h, content + done, len - done, &w, NULL) && w > 0;
        done += w;
    }
    bool flushed = ok && FlushFileBuffers(h);
    ok           = CloseHandle(h) && ok;
    if (!ok || (!flushed && must_sync)) {
        DeleteFileA(tmp);
        return false;
    }
    if (!flushed) fprintf(stderr, "WARNING: the evidence file couldn't be flushed.\n");
    if (!MoveFileExA(tmp, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileA(tmp);
        return false;
    }
    return true;
#else
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) return false;
    size_t len = strlen(content), done = 0;
    while (done < len) {
        ssize_t w = write(fd, content + done, len - done);
        if (w <= 0) {
            close(fd);
            unlink(tmp);
            return false;
        }
        done += (size_t)w;
    }
    if (fsync(fd) != 0 || close(fd) != 0 || rename(tmp, dst) != 0) {
        unlink(tmp);
        return false;
    }
    // writer.json must be durable before the device is opened: a failed
    // sync refuses. The result, once renamed into place, is the outcome: a
    // failed sync risks only its loss at a crash (read as no result, which
    // holds), never a different answer; so it's a warning there, and the
    // exit status always agrees with the file (codex, F2's verifies).
    int  dfd    = open(evidence_dir, O_RDONLY);
    bool synced = dfd >= 0 && fsync(dfd) == 0;
    if (dfd >= 0) close(dfd);
    if (!synced && must_sync) return false;
    if (!synced) fprintf(stderr, "WARNING: the evidence directory couldn't be synced.\n");
    return true;
#endif
}

// writer.json: who is about to open the device, and with which image.
static bool write_writer(void) {
    char file[2048], loc[256], buf[4096];
    json_escape(file, sizeof(file), ev_file);
    json_escape(loc, sizeof(loc), ev_location);
    snprintf(buf, sizeof(buf),
             "{\n  \"tool\": \"" PROJECT_NAME " " PROJECT_VER "\",\n  \"mode\": \"%s\",\n  \"pid\": %d,\n"
             "  \"start_sec\": %ld,\n  \"start_usec\": %ld,\n  \"sha256\": \"%s\",\n  \"length\": %ld,\n"
             "  \"location\": \"%s\",\n  \"registry_id\": %llu,\n  \"test_flip\": %ld,\n  \"launcher\": %d,\n"
             "  \"file\": \"%s\"\n}\n",
             ev_mode, (int)getpid(), ev_start_sec, ev_start_usec, ev_sha, ev_length, loc, ev_registry_id, ev_test_flip, ev_launcher, file);
    return write_evidence("writer.json", buf, true);
}

// writer-result.json: how it ended. Written last, after the device is closed.
static bool write_result(int code) {
    if (!evidence_dir) return true;
    char detail[600], buf[2048];
    json_escape(detail, sizeof(detail), ev_detail);
    snprintf(buf, sizeof(buf),
             "{\n  \"pid\": %d,\n  \"start_sec\": %ld,\n  \"start_usec\": %ld,\n  \"mode\": \"%s\",\n"
             "  \"exit\": %d,\n  \"stage\": \"%s\",\n  \"cause\": \"%s\",\n  \"erase_started\": %s,\n  \"programmed\": %s,\n"
             "  \"checksum\": \"%s\",\n  \"rebooted\": %s,\n  \"sha256\": \"%s\",\n  \"detail\": \"%s\",\n"
             "  \"parent\": %d,\n  \"ended_sec\": %ld\n}\n",
             (int)getpid(), ev_start_sec, ev_start_usec, ev_mode, code, ev_stage, ev_cause, ev_erase_started ? "true" : "false",
             ev_programmed ? "true" : "false", ev_checksum, ev_rebooted ? "true" : "false", ev_sha, detail, parent_pid(), (long)time(NULL));
    if (!write_evidence("writer-result.json", buf, false)) {
        fprintf(stderr, "ERROR: Could not write %s/writer-result.json.\n", evidence_dir);
        return false;
    }
    return true;
}

static void ev_note(const char *stage, const char *detail) {
    ev_stage = stage;
    ev_cause = "none";
    if (detail) snprintf(ev_detail, sizeof(ev_detail), "%s", detail);
}

// "0x03133200" or "51589632" (a macOS locationID: the bus in the top byte,
// then a port per nibble), or "BUS-P.P.P".
#ifndef _WIN32 // Windows takes a location path (win_devtree.c)
static unsigned long long loc_numeric = 0; // the macOS locationID, when given that way

static bool parse_location(const char *s, uint8_t *bus, uint8_t *ports, int *nports) {
    char *end = NULL;
    *nports   = 0;
    if (strchr(s, '-')) {
        unsigned long b = strtoul(s, &end, 10);
        if (end == s || *end != '-' || b > 255) return false;
        *bus = (uint8_t)b;
        do {
            const char   *start = end + 1;
            unsigned long p     = strtoul(start, &end, 10);
            if (end == start || p == 0 || p > 255 || *nports == 7) return false;
            ports[(*nports)++] = (uint8_t)p;
        } while (*end == '.');
        return *end == '\0';
    }
    unsigned long long id = strtoull(s, &end, 0);
    if (end == s || *end != '\0' || id == 0 || id > 0xFFFFFFFFULL) return false;
    loc_numeric = id;
    *bus = (uint8_t)(id >> 24);
    int shift;
    for (shift = 20; shift >= 0; shift -= 4) {
        uint8_t nib = (uint8_t)((id >> shift) & 0xF);
        if (!nib) break;
        ports[(*nports)++] = nib;
    }
    // Nothing after the first empty nibble.
    if (shift >= 0 && (id & ((1ULL << (shift + 4)) - 1)) != 0) return false;
    return *nports > 0;
}
#endif

static void print_vidpid_table() {
    printf("Supported VID/PID pairs:\n");
    printf("+-----------------+------------+------------+\n");
    printf("|      Device     |    VID     |    PID     |\n");
    printf("+-----------------+------------+------------+\n");
    printf("| SONIX SN32F22x  | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN229_PID);
    printf("| SONIX SN32F23x  | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN239_PID);
    printf("| SONIX SN32F24x  | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN249_PID);
    printf("| SONIX SN32F24xB | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN248B_PID);
    printf("| SONIX SN32F24xC | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN248C_PID);
    printf("| SONIX SN32F26x  | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN268_PID);
    printf("| SONIX SN32F28x  | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN289_PID);
    printf("| SONIX SN32F29x  | 0x%04X     | 0x%04X     |\n", SONIX_VID, SN299_PID);
    printf("+-----------------+------------+------------+\n");
}

static void print_usage(char *m_name) {
    fprintf(stderr,
            "Usage: \n"
            "  %s <cmd> [options]\n"
            "where <cmd> is one of:\n"
            "  --vidpid -v      Set VID for device to flash \n"
            "  --offset -o      Set flashing offset (default: 0)\n"
            "  --file -f        Binary of the firmware to flash (*.bin extension) \n"
            "  --jumploader -j  Define if we are flashing a jumploader \n"
            "  --reboot -r      Request bootloader reboot in OEM firmware (options: sonix, evision, hfd) \n"
            "  --debug -d       Enable debug mode \n"
            "  --nooffset -k    Disable offset checks \n"
            "  --list-vidpid -l Display supported VID/PID pairs \n"
            "  --version -V     Print version information \n"
            "\n"
            "ak820pro options (github.com/jdlien/ak820-pro):\n"
            "  --location -L    Open only the device at this USB location: a macOS\n"
            "                   locationID (0x03133200) or BUS-PORT.PORT (3-1.3.3.2);\n"
            "                   on Windows the USB device's first location path\n"
            "                   (PCIROOT(0)#...#USB(3)), found through the device tree\n"
            "                   with nothing else opened (--sha256 and --reboot-only)\n"
            "  --sha256 -s      The image's SHA-256: the file is read once into memory,\n"
            "                   checked against it and --length before the device is\n"
            "                   opened, never padded, and flashed from memory\n"
            "  --length -n      The image's length in bytes (with --sha256)\n"
            "  --reboot-only -R Return the device at --location to user mode; nothing\n"
            "                   is erased\n"
            "  --evidence -e    A directory for writer.json (before the device is\n"
            "                   opened) and writer-result.json (at the end)\n"
            "  --registry-id -I  macOS: the registry entry ID of the device at --location;\n"
            "                   Windows: the USB device's last arrival time (a FILETIME);\n"
            "                   checked just before and after the open (required\n"
            "                   with --sha256 and --reboot-only)\n"
            "  --not-after -N NS  macOS and Windows, with --sha256 (required there): no\n"
            "                   destructive command after this time, in nanoseconds:\n"
            "                   CLOCK_MONOTONIC on the Mac, GetTickCount64 on Windows\n"
            "  --test-flip-byte -X OFFSET  With --sha256 and --evidence: flip one byte\n"
            "                   of the checked image before programming (a test of a\n"
            "                   retry: the board's checksum fails); named in writer.json\n"
            "  --test-writer -T SECONDS  With --evidence only: write the evidence and\n"
            "                   wait, opening nothing (the agent's teardown test)\n"
            "  Exit: 0 done, 1 failed after the device was opened, 2 refused before it.\n"
            "\n"
            "Examples: \n"
            ". Flash jumploader to device w/ vid/pid 0x0c45/0x7040 \n"
            "   sonixflasher --vidpid 0c45/7040 --file fw.bin -j\n"
            ". Flash fw to device w/ vid/pid 0x0c45/0x7040 and offset 0x200\n"
            "   sonixflasher --vidpid 0c45/7040 --file fw.bin -o 0x200\n"
            "\n"
            ""
            "",
            m_name);
}

// Display program version
static void display_version(char *m_name) {
    // The backend too: only the libusb build can open by --location.
#ifdef USE_LIBUSB
    fprintf(stderr, "%s " PROJECT_VER " (libusb)\n", m_name);
#else
    fprintf(stderr, "%s " PROJECT_VER " (hidapi)\n", m_name);
#endif
}

void cleanup(hid_device *handle) {
    if (handle) hid_close(handle);
    if (hid_exit() != 0) {
        fprintf(stderr, "ERROR: Could not close the device.\n");
    }
}

// The end of a run: the device closed, then the result written, then the
// exit, so a result file means this process is done with the device.
#define EXIT_UNRECORDED 4 // its result couldn't be written: the agent holds

void finish(hid_device *handle, int code) {
    cleanup(handle);
    if (!write_result(code)) exit(code == 0 ? EXIT_UNRECORDED : code);
    exit(code);
}

void error(hid_device *handle) {
    finish(handle, 1);
}

void clear_buffer(unsigned char *data, size_t length) {
    for (int i = 0; i < length; i++)
        data[i] = 0;
}

void print_buffer(unsigned char *data, size_t length) {
    printf("Sending Report...\n");
    for (int i = 0; i < length; i++)
        printf("%02x", data[i]);
    printf("\n");
}

bool read_response_16(unsigned char *data, uint32_t offset, uint16_t expected_result, uint16_t *resp) {
    uint16_t r = *resp;

    memcpy(&r, data + offset, sizeof(uint16_t));

    *resp = r;
    return r == expected_result;
}

bool read_response_32(unsigned char *data, uint32_t offset, uint32_t expected_result, uint32_t *resp) {
    uint32_t r = *resp;

    memcpy(&r, data + offset, sizeof(uint32_t));

    *resp = r;
    return r == expected_result;
}

void write_buffer_32(unsigned char *data, uint32_t cmd) {
    memcpy(data, &cmd, 4);
}

void write_buffer_16(unsigned char *data, uint16_t cmd) {
    memcpy(data, &cmd, 2);
}

uint16_t checksum16(const unsigned char *data, size_t size) {
    uint16_t sum = 0;
    size_t   i;

    for (i = 0; i + 1 < size; i += 2) {
        uint16_t value = data[i] | (data[i + 1] << 8);
        sum += value;
    }

    if (i < size) {
        sum += data[i];
    }

    return sum;
}

void print_data(const unsigned char *data, int length) {
    for (int i = 0; i < length; i++) {
        if (i % 16 == 0) {
            if (i > 0) {
                printf("\n");
            }
            printf("%04x: ", i); // Print address offset
        }
        printf("%02x ", data[i]);
    }
    printf("\n");
}

bool is_known_isp_pid(unsigned int pid) {
    size_t num_known_pids = sizeof(known_isp_pids) / sizeof(known_isp_pids[0]);
    for (size_t i = 0; i < num_known_pids; ++i) {
        if (pid == known_isp_pids[i]) {
            return true;
        }
    }
    return false;
}

bool hid_set_feature(hid_device *dev, unsigned char *data, size_t length) {
    if (length > REPORT_SIZE) {
        fprintf(stderr, "ERROR: Report can't be more than %d bytes!! (Attempted: %zu bytes)\n", REPORT_SIZE, length);
        ev_cause = "transport";
        return false;
    }

    if (debug) {
        printf("\n");
        printf("Sending payload...\n");
        print_data(data, length);
    }

    // Set Report ID to 0 before passing to hidapi.
    // Allocate a send buffer with an extra byte
    unsigned char send_buf[REPORT_SIZE + 1];

    // Set the Report ID byte (0x00) at the start of the buffer
    send_buf[0] = 0x00;

    // Copy the data into the buffer, starting from the second byte
    memcpy(send_buf + 1, data, length);

    // Send the feature report using the send buffer
    if (hid_send_feature_report(dev, send_buf, length + 1) < 0) {
        fprintf(stderr, "ERROR: Error while writing command 0x%02x! Reason: %ls\n", data[0], hid_error(dev));
        ev_cause = "transport";
        return false;
    }

    return true;
}
int sn32_decode_chip(unsigned char *data) {
    // data[8-11] holds the bootloader version
    if (data[8] == 32) {
        printf("Sonix SN32 Detected.\n");
        printf("\n");
        printf("Checking variant... ");

        int sn32_family;
        switch (data[9]) {
            case SN240:
                switch (data[11]) {
                    case 1:
                        printf("220 Detected!\n");
                        USER_ROM_SIZE  = USER_ROM_SIZE_SN32F220;
                        USER_ROM_PAGES = USER_ROM_PAGES_SN32F220;
                        MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                        CS0            = CS0_1;
                        BLANK_CHECKSUM = 0xe000;
                        sn32_family    = SN240;
                        break;
                    case 2:
                        printf("230 Detected!\n");
                        USER_ROM_SIZE  = USER_ROM_SIZE_SN32F230;
                        USER_ROM_PAGES = USER_ROM_PAGES_SN32F230;
                        MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                        CS0            = CS0_1;
                        BLANK_CHECKSUM = 0xc000;
                        sn32_family    = SN240;
                        break;
                    case 3:
                        printf("240 Detected!\n");
                        USER_ROM_SIZE  = USER_ROM_SIZE_SN32F240;
                        USER_ROM_PAGES = USER_ROM_PAGES_SN32F240;
                        MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                        CS0            = CS0_1;
                        BLANK_CHECKSUM = 0x8000;
                        sn32_family    = SN240;
                        break;
                    default:
                        printf("\n");
                        fprintf(stderr, "ERROR: Unsupported 2xx variant: %d.%d.%d, we don't support this chip.\n", data[9], data[10], data[11]);
                        sn32_family = 0;
                        break;
                }
                break;
            case SN260:
                printf("260 Detected!\n");
                USER_ROM_SIZE  = USER_ROM_SIZE_SN32F260;
                USER_ROM_PAGES = USER_ROM_PAGES_SN32F260;
                MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                CS0            = CS0_0;
                BLANK_CHECKSUM = 0x8000;
                sn32_family    = SN260;
                break;
            case SN240B:
                printf("240B Detected!\n");
                USER_ROM_SIZE  = USER_ROM_SIZE_SN32F240B;
                USER_ROM_PAGES = USER_ROM_PAGES_SN32F240B;
                MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                CS0            = CS0_0;
                BLANK_CHECKSUM = 0x8000;
                sn32_family    = SN240B;
                break;
            case SN280:
                printf("280 Detected!\n");
                USER_ROM_SIZE  = USER_ROM_SIZE_SN32F280;
                USER_ROM_PAGES = USER_ROM_PAGES_SN32F280;
                MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                CS0            = CS0_1;
                BLANK_CHECKSUM = 0x0000;
                sn32_family    = SN280;
                break;
            case SN290:
                printf("290 Detected!\n");
                USER_ROM_SIZE  = USER_ROM_SIZE_SN32F290;
                USER_ROM_PAGES = USER_ROM_PAGES_SN32F290;
                MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                CS0            = CS0_1;
                BLANK_CHECKSUM = 0x0000;
                sn32_family    = SN290;
                break;
            case SN240C:
                printf("240C Detected!\n");
                USER_ROM_SIZE  = USER_ROM_SIZE_SN32F240C;
                USER_ROM_PAGES = USER_ROM_PAGES_SN32F240C;
                MAX_FIRMWARE   = USER_ROM_SIZE_KB(USER_ROM_SIZE);
                CS0            = CS0_1;
                BLANK_CHECKSUM = 0x0000;
                sn32_family    = SN240C;
                break;
            default:
                printf("\n");
                fprintf(stderr, "ERROR: Unsupported bootloader version: %d.%d.%d, we don't support this chip.\n", data[9], data[10], data[11]);
                sn32_family = 0;
                break;
        }

        return sn32_family;
    } else {
        fprintf(stderr, "ERROR: Unsupported family version: %d, we don't support this chip.\n", data[8]);
        return 0;
    }
}

bool sn32_check_isp_code_option(unsigned char *data) {
    uint16_t received_code_option = (data[12] << 8) | data[13];
    printf("Checking Code Option Table... Expected: 0x%04X Received: 0x%04X.\n", code_option, received_code_option);
    if (received_code_option != code_option) {
        printf("Updating Code Option Table from 0x%04X to 0x%04X\n", code_option, received_code_option);
        code_option = received_code_option;
        return false;
    }
    return true;
}

int sn32_get_code_security(unsigned char *data) {
    cs_level          = -1;
    uint16_t cs_value = (data[14] << 8) | data[15];

    switch (cs_value) {
        case CS0_0:
        case CS0_1:
            cs_level = 0;
            break;
        case CS1:
            cs_level = 1;
            break;
        case CS2:
            cs_level = 2;
            break;
        case CS3:
            cs_level = 3;
            break;
        default:
            fprintf(stderr, "ERROR: Unsupported Code Security value: 0x%04X, we don't support this chip.\n", cs_value);
            return cs_level;
    }

    printf("Current Security level: CS%d. Code Security value: 0x%04X.\n", cs_level, cs_value);
    return cs_level;
}

bool hid_get_feature(hid_device *dev, unsigned char *data, size_t data_size, uint32_t command) {
    clear_buffer(data, data_size);

    uint8_t attempt_no = 1;
    while (attempt_no <= MAX_ATTEMPTS) {
        // Allocate a safe local buffer with extra headroom to absorb the 65-byte read
        unsigned char safe_buf[REPORT_SIZE + 4];
        clear_buffer(safe_buf, sizeof(safe_buf));

        // Attempt to get the feature report using our safe stack space
        int res = hid_get_feature_report(dev, safe_buf, data_size + 1);

        if (res == (data_size + 1)) {
            // Shift the data buffer to remove the Report ID
            memmove(safe_buf, safe_buf + 1, res - 1);

            // Copy ONLY the safe amount of bytes back to the user's actual data pointer
            memcpy(data, safe_buf, data_size);

            if (debug) {
                printf("\n");
                printf("Received payload...\n");
                print_data(data, res - 1);
            }

            // Check the status directly in the data buffer
            unsigned int cmdreply = *((unsigned int *)(data));
            unsigned int status   = *((unsigned int *)(data + 4));
            if (cmdreply == CMD_VERIFY(command)) {
                if (status != CMD_ACK) {
                    fprintf(stderr, "ERROR: Invalid response status: 0x%08x, expected 0x%08x for command 0x%02x.\n", status, CMD_ACK, command & 0xFF);
                    ev_cause = "board";
                    return false;
                }

                // Success
                return true;
            } else {
                fprintf(stderr, "ERROR: Invalid response command: 0x%08x, expected command 0x%02x.\n", cmdreply, command & 0xFF);
                if ((cmdreply == CMD_VERIFY(CMD_ENABLE_PROGRAM)) && (status == CMD_ACK)) {
                    printf("Device progam pending. Please power cycle the device.\n");
                }
                // Another command's reply says nothing of this one's outcome.
                ev_cause = "unrelated";
                return false;
            }
        } else if (res < 0) {
            // Error condition, such as abort pipe
            fprintf(stderr, "ERROR: Device busy or failed to get feature report, retrying...\n");
            attempt_no++;
            usleep(RETRY_DELAY_MS * 1000); // Delay before retrying
        } else {
            // Incorrect response length
            fprintf(stderr, "ERROR: Invalid response length for command 0x%02x: got %d, expected %zu.\n", command & 0xFF, res, data_size + 1);
            ev_cause = "transport";
            return false;
        }
    }

    // After retries failed
    fprintf(stderr, "ERROR: Failed to get feature report for command 0x%02x after %d retries.\n", command & 0xFF, attempt_no);
    ev_cause = "transport";
    return false;
}

bool send_magic_command(hid_device *dev, const uint32_t *command) {
    unsigned char buf[REPORT_SIZE];

    clear_buffer(buf, sizeof(buf));
    write_buffer_32(buf, command[0]);
    write_buffer_32(buf + sizeof(uint32_t), command[1]);
    uint8_t attempt_no = 1;
    while (!hid_set_feature(dev, buf, REPORT_SIZE) && attempt_no <= MAX_ATTEMPTS) // Try {MAX ATTEMPTS} to init flash.
    {
        printf("Failed to greet device, re-trying in 1 second. Attempt %d of %d...\n", attempt_no, MAX_ATTEMPTS);
        sleep(1);
        attempt_no++;
    }
    if (attempt_no > MAX_ATTEMPTS) return false;
    clear_buffer(buf, sizeof(buf));
    return true;
}

bool reboot_to_bootloader(hid_device *dev, char *oem_option) {
    uint32_t sonix_reboot[2] = {0x5AA555AA, 0xCC3300FF};
    uint32_t hfd_reboot[2]   = {0x5A8942AA, 0xCC6271FF};

    if (oem_option == NULL) {
        printf("ERROR: reboot option cannot be null.\n");
        return false;
    }
    if (strcmp(oem_option, "sonix") == 0 || strcmp(oem_option, "evision") == 0) {
        return send_magic_command(dev, sonix_reboot);
    } else if (strcmp(oem_option, "hfd") == 0) {
        return send_magic_command(dev, hfd_reboot);
    }
    printf("ERROR: unsupported reboot option selected.\n");
    return false;
}

bool protocol_init(hid_device *dev, bool oem_reboot, char *oem_option) {
    unsigned char buf[REPORT_SIZE];
    uint32_t      resp = 0;
    chip               = 0;
    // 0) Request bootloader reboot
    if (oem_reboot) {
        printf("Requesting bootloader reboot...\n");
        if (reboot_to_bootloader(dev, oem_option))
            printf("Bootloader reboot request success.\n");
        else {
            printf("ERROR: Bootloader reboot request failed.\n");
            return false;
        }
    }

    // 01) Initialize
    printf("\n");
    printf("Fetching flash version...\n");

    clear_buffer(buf, REPORT_SIZE);
    buf[0] = CMD_GET_FW_VERSION;
    write_buffer_16(buf + 1, CMD_BASE);
    write_buffer_16(buf + 4, code_option);
    uint8_t attempt_no = 1;
    while (!hid_set_feature(dev, buf, REPORT_SIZE) && attempt_no <= MAX_ATTEMPTS) // Try {MAX ATTEMPTS} to init flash.
    {
        printf("Flash failed to fetch flash version, re-trying in 3 seconds. Attempt %d of %d...\n", attempt_no, MAX_ATTEMPTS);
        sleep(3);
        attempt_no++;
    }
    if (attempt_no > MAX_ATTEMPTS) return false;

    if (!hid_get_feature(dev, buf, REPORT_SIZE, CMD_GET_FW_VERSION)) return false;
    chip = sn32_decode_chip(buf);
    if (chip == 0) return false;
    cs_level = sn32_get_code_security(buf);
    if (cs_level < 0) return false;
    if (!sn32_check_isp_code_option(buf)) return false;

    bool reboot_fail = !read_response_32(buf, 0, 0, &resp);
    bool init_fail   = !read_response_32(buf, 0, CMD_VERIFY(CMD_GET_FW_VERSION), &resp);
    if (init_fail) {
        if (oem_reboot && reboot_fail) {
            fprintf(stderr, "ERROR: Failed to initialize: response cmd is 0x%08x, expected 0x%08x.\n", resp, 0);
        } else
            fprintf(stderr, "ERROR: Failed to initialize: response cmd is 0x%08x, expected 0x%08x.\n", resp, CMD_VERIFY(CMD_GET_FW_VERSION));
        return false;
    }
    return true;
}

bool protocol_code_option_check(hid_device *dev) {
    unsigned char buf[REPORT_SIZE];
    // 02) Prepare for Code Option Table check
    printf("\n");
    printf("Checking Code Option Table...\n");
    clear_buffer(buf, REPORT_SIZE);
    buf[0] = CMD_COMPARE_CODE_OPTION;
    write_buffer_16(buf + 1, CMD_BASE);
    write_buffer_16(buf + 4, code_option);
    if (!hid_set_feature(dev, buf, REPORT_SIZE)) return false;
    clear_buffer(buf, REPORT_SIZE);
    return true;
}

bool protocol_code_option_set(hid_device *dev, uint16_t code_option, uint16_t cs_value) {
    unsigned char buf[REPORT_SIZE];
    // 03) Set Code Option Table
    printf("\n");
    printf("Setting Code Option Table 0x%04x with Code Security value 0x%04X...\n", code_option, cs_value);
    clear_buffer(buf, REPORT_SIZE);
    buf[0] = CMD_SET_ENCRYPTION_ALGO;
    write_buffer_16(buf + 1, CMD_BASE);
    write_buffer_16(buf + 4, code_option);
    write_buffer_16(buf + 6, cs_value);
    // At the send itself, after the log's writes: the power's window, then
    // the board may change from here (codex, F2's eighth verify, 1).
    if (past_deadline()) {
        snprintf(ev_detail, sizeof(ev_detail), "the power reading's window passed before the code security's reset: nothing changed");
        return false;
    }
    ev_erase_started = true;
    ev_note("code-security", NULL);
    if (!hid_set_feature(dev, buf, REPORT_SIZE)) return false;
    if (!hid_get_feature(dev, buf, REPORT_SIZE, CMD_SET_ENCRYPTION_ALGO)) return false;
    clear_buffer(buf, REPORT_SIZE);
    return true;
}

bool erase_flash(hid_device *dev, uint16_t page_start, uint16_t page_end, uint16_t blank_checksum) {
    unsigned char buf[REPORT_SIZE];
    uint16_t      resp = 0;
    // 04) Erase flash
    printf("\n");
    printf("Erasing flash from page %u to page %u...\n", page_start, page_end);
    clear_buffer(buf, REPORT_SIZE);
    buf[0] = CMD_ENABLE_ERASE;
    write_buffer_16(buf + 1, CMD_BASE);
    write_buffer_16(buf + 4, page_start);
    write_buffer_16(buf + 8, page_end);
    // At the send itself, after the log's writes (as above).
    if (past_deadline()) {
        snprintf(ev_detail, sizeof(ev_detail), "the power reading's window passed before the erase");
        return false;
    }
    ev_erase_started = true;
    ev_note("erase", NULL);
    if (!hid_set_feature(dev, buf, REPORT_SIZE)) return false;
    if (!hid_get_feature(dev, buf, REPORT_SIZE, CMD_ENABLE_ERASE)) return false;
    if (read_response_16(buf, 8, blank_checksum, &resp)) {
        printf("Flash erase verified. \n");
        return true;
    } else {
        fprintf(stderr, "ERROR: Failed to verify flash erase: response is 0x%04x, expected 0x%04x.\n", resp, blank_checksum);
        ev_cause = "board";
        return false;
    }
    clear_buffer(buf, REPORT_SIZE);
    return false;
}

bool protocol_reboot_user(hid_device *dev) {
    unsigned char buf[REPORT_SIZE];
    // 08) Reboot to User Mode
    printf("\n");
    printf("Flashing done. Rebooting.\n");
    clear_buffer(buf, REPORT_SIZE);
    buf[0] = CMD_RETURN_USER_MODE;
    write_buffer_16(buf + 1, CMD_BASE);
    if (!hid_set_feature(dev, buf, REPORT_SIZE)) return false;
    clear_buffer(buf, REPORT_SIZE);
    return true;
}

bool flash(hid_device *dev, long offset, const char *file_name, long fw_size, bool skip_offset_check) {
    FILE *firmware = fopen(file_name, "rb");
    if (firmware == NULL) {
        fprintf(stderr, "ERROR: Could not open firmware file (Does the file exist?).\n");
        return false;
    }

    unsigned char buf[REPORT_SIZE];
    uint32_t      resp = 0;

    if (chip == SN260 && !flash_jumploader && offset == 0) // Failsafe when flashing a 268 w/o jumploader and offset
    {
        printf("Warning: 26X flashing without offset.\n");
        printf("Warning: POTENTIALLY DANGEROUS OPERATION.\n");
        sleep(3);
        if (skip_offset_check) {
            printf("Warning: Flashing 26X without offset. Operation will continue after 10s...\n");
            sleep(10);
        } else {
            printf("Fail safing to offset 0x%04x\n", QMK_OFFSET_DEFAULT);
            offset = QMK_OFFSET_DEFAULT;
        }
    }

    // 05) Enable program
    printf("\n");
    printf("Enabling Program mode...\n");

    clear_buffer(buf, REPORT_SIZE);
    buf[0] = CMD_ENABLE_PROGRAM;
    write_buffer_16(buf + 1, CMD_BASE);
    write_buffer_32(buf + 4, (uint32_t)offset);
    write_buffer_32(buf + 8, (uint32_t)(fw_size / REPORT_SIZE));
    if (!hid_set_feature(dev, buf, REPORT_SIZE)) return false;

    if (!hid_get_feature(dev, buf, REPORT_SIZE, CMD_ENABLE_PROGRAM)) return false;
    clear_buffer(buf, REPORT_SIZE);

    // 06) Flash
    printf("Flashing device, please wait...\n");

    size_t   bytes_read = 0;
    uint16_t checksum   = 0;
    uint32_t last_chunk = 0;
    clear_buffer(buf, REPORT_SIZE);
    while ((bytes_read = fread(buf, 1, REPORT_SIZE, firmware)) > 0) {
        if (bytes_read < REPORT_SIZE) {
            fprintf(stderr, "WARNING: Read %zu bytes, expected %d bytes.\n", bytes_read, REPORT_SIZE);
        }
        checksum += checksum16(buf, bytes_read);

        // Capture the last 4 bytes of this buffer for last_chunk
        if (bytes_read >= sizeof(uint32_t)) {
            memcpy(&last_chunk, buf + (bytes_read - sizeof(uint32_t)), sizeof(uint32_t));
        } else {
            memcpy(&last_chunk, buf, bytes_read);
        }

        if (!hid_set_feature(dev, buf, bytes_read)) return false;

        clear_buffer(buf, REPORT_SIZE);
    }
    printf("Flashed File Checksum: 0x%04x\n", checksum);
    clear_buffer(buf, REPORT_SIZE);
    fclose(firmware);

    // 07) Verify flash complete
    printf("\n");
    printf("Verifying flash completion...\n");
    if (!hid_get_feature(dev, buf, REPORT_SIZE, CMD_ENABLE_PROGRAM)) return false;
    if (read_response_32(buf, LAST_CHUNK_OFFSET, last_chunk, &resp)) {
        printf("Flash completion verified. \n");
        uint16_t resp_16 = (uint16_t)resp;
        if (read_response_16(buf, 8, checksum, &resp_16)) {
            printf("Flash Verification Checksum: OK!\n");
            return true;
        } else {
            if (offset != 0) {
                printf("Warning: offset 0x%04lx requested. Flash Verification Checksum disabled.\n", offset);
                return true;
            }
            fprintf(stderr, "ERROR:Flash Verification Checksum: FAILED! response is 0x%04x, expected 0x%04x.\n", resp_16, checksum);
            ev_cause = "board";
            return false;
        }
        return false;
    } else {
        fprintf(stderr, "ERROR: Failed to verify flash completion: response is 0x%08x, expected 0x%08x.\n", resp, last_chunk);
        ev_cause = "board";
        return false;
    }
    return false;
}

// flash() from an image already in memory and checked (--sha256): no file
// is read, padded or truncated here, and the board's checksum must match.
bool flash_buffer(hid_device *dev, const unsigned char *image, long fw_size) {
    unsigned char buf[REPORT_SIZE];
    uint32_t      resp = 0;

    // 05) Enable program (offset 0)
    printf("\n");
    printf("Enabling Program mode...\n");
    ev_note("program", NULL);
    clear_buffer(buf, REPORT_SIZE);
    buf[0] = CMD_ENABLE_PROGRAM;
    write_buffer_16(buf + 1, CMD_BASE);
    write_buffer_32(buf + 4, 0);
    write_buffer_32(buf + 8, (uint32_t)(fw_size / REPORT_SIZE));
    if (!hid_set_feature(dev, buf, REPORT_SIZE)) return false;
    if (!hid_get_feature(dev, buf, REPORT_SIZE, CMD_ENABLE_PROGRAM)) return false;

    // 06) Flash
    printf("Flashing device, please wait...\n");
    uint16_t checksum   = 0;
    uint32_t last_chunk = 0;
    for (long off = 0; off < fw_size; off += REPORT_SIZE) {
        memcpy(buf, image + off, REPORT_SIZE);
        // The expectation from the checked image's bytes.
        checksum += checksum16(buf, REPORT_SIZE);
        memcpy(&last_chunk, buf + REPORT_SIZE - sizeof(uint32_t), sizeof(uint32_t));
        // --test-flip-byte: only what's sent differs.
        if (ev_test_flip >= off && ev_test_flip < off + REPORT_SIZE) buf[ev_test_flip - off] ^= 0x01;
        // Progress with the wall clock's time, for the record (the F2 gate
        // shows a teardown landed with chunks still to send).
        if (evidence_dir && off % (REPORT_SIZE * 256) == 0) {
            struct timeval tv;
            gettimeofday(&tv, NULL);
            printf("programming %ld of %ld bytes at %ld.%03ld\n", off, fw_size, (long)tv.tv_sec, (long)(tv.tv_usec / 1000));
        }
        if (!hid_set_feature(dev, buf, REPORT_SIZE)) return false;
    }
    ev_programmed = true;
    printf("Flashed File Checksum: 0x%04x\n", checksum);

    // 07) Verify flash complete
    printf("\n");
    printf("Verifying flash completion...\n");
    ev_note("verify", NULL);
    clear_buffer(buf, REPORT_SIZE);
    if (!hid_get_feature(dev, buf, REPORT_SIZE, CMD_ENABLE_PROGRAM)) return false;
    if (!read_response_32(buf, LAST_CHUNK_OFFSET, last_chunk, &resp)) {
        fprintf(stderr, "ERROR: Failed to verify flash completion: response is 0x%08x, expected 0x%08x.\n", resp, last_chunk);
        ev_cause = "board";
        return false;
    }
    printf("Flash completion verified. \n");
    uint16_t resp_16 = (uint16_t)resp;
    if (read_response_16(buf, 8, checksum, &resp_16)) {
        printf("Flash Verification Checksum: OK!\n");
        ev_checksum = "ok";
        return true;
    }
    fprintf(stderr, "ERROR:Flash Verification Checksum: FAILED! response is 0x%04x, expected 0x%04x.\n", resp_16, checksum);
    ev_checksum = "failed";
    ev_cause    = "board";
    return false;
}

int str2buf(void *buffer, char *delim_str, char *string, int buflen, int bufelem_size) {
    char *s;
    int   pos = 0;
    if (string == NULL) return -1;
    memset(buffer, 0, buflen); // bzero() not defined on Win32?
    while ((s = strtok(string, delim_str)) != NULL && pos < buflen) {
        string = NULL;
        switch (bufelem_size) {
            case 1:
                ((uint8_t *)buffer)[pos++] = (uint8_t)strtol(s, NULL, 0);
                break;
            case 2:
                ((int *)buffer)[pos++] = (int)strtol(s, NULL, 0);
                break;
        }
    }
    return pos;
}

bool sanity_check_firmware(long fw_size, long offset) {
    if (fw_size + offset > MAX_FIRMWARE) {
        fprintf(stderr, "ERROR: Firmware is too large too flash: 0x%08lx max allowed is 0x%08lx.\n", fw_size, MAX_FIRMWARE - offset);
        return false;
    }
    if (fw_size < MIN_FIRMWARE) {
        fprintf(stderr, "ERROR: Firmware is too small.");
        return false;
    }

    return true;

    // TODO check pointer validity
}

bool sanity_check_jumploader_firmware(long fw_size) {
    if (fw_size > QMK_OFFSET_DEFAULT) {
        fprintf(stderr, "ERROR: Jumper loader is too large: 0x%08lx max allowed is 0x%08lx.\n", fw_size, MAX_FIRMWARE - QMK_OFFSET_DEFAULT);
        return false;
    }

    return true;
}

long get_file_size(FILE *fp) {
    if (fseek(fp, 0, SEEK_END) != 0) {
        fprintf(stderr, "ERROR: Could not read EOF.\n");
        return -1;
    }

    long file_size = ftell(fp);
    if (file_size == -1L) {
        fprintf(stderr, "ERROR: File size calculation failed.\n");
        return -1;
    }

    // Reset file position to the beginning
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fprintf(stderr, "ERROR: File size cleanup failed.\n");
        return -1;
    }

    return file_size;
}

bool truncate_and_reopen(const char *file_name, FILE **fp, long new_size) {
    fclose(*fp); // Close the file before truncating
    if (truncate(file_name, new_size) != 0) {
        fprintf(stderr, "ERROR: Could not truncate file to size %ld.\n", new_size);
        return false;
    }

    *fp = fopen(file_name, "rb"); // Reopen the file in read mode
    if (*fp == NULL) {
        fprintf(stderr, "ERROR: Could not reopen file after truncation.\n");
        return false;
    }

    return true;
}

long prepare_file_to_flash(const char *file_name, bool flash_jumploader) {
    FILE *fp = fopen(file_name, "rb");
    if (fp == NULL) {
        fprintf(stderr, "ERROR: Could not open file (Does the file exist?).\n");
        return -1;
    }

    long file_size = get_file_size(fp);
    if (file_size == -1L) {
        fclose(fp);
        return -1;
    }

    if (file_size == 0) {
        fprintf(stderr, "ERROR: File is empty.\n");
        fclose(fp);
        return -1;
    }
    printf("\n");
    printf("File size: %ld bytes\n", file_size);

    // If jumploader is not 0x200 in length, add padded zeroes to file
    if (flash_jumploader && file_size < QMK_OFFSET_DEFAULT) {
        printf("Warning: jumploader binary doesn't have a size of: 0x%04x bytes.\n", QMK_OFFSET_DEFAULT);
        printf("Truncating jumploader binary to: 0x%04x.\n", QMK_OFFSET_DEFAULT);

        if (!truncate_and_reopen(file_name, &fp, QMK_OFFSET_DEFAULT)) {
            return -1;
        }

        // Recalculate file size
        file_size = get_file_size(fp);
        if (file_size == -1L) {
            fprintf(stderr, "ERROR: Truncated file size calculation failed.\n");
            fclose(fp);
            return -1;
        }
    }

    // Adjust file size to fit in the HID report
    if (file_size % REPORT_SIZE != 0) {
        printf("File size must be adjusted to fit in the HID report.\n");
        long padded_file_size = file_size;
        printf("File size before padding: %ld bytes\n", padded_file_size);
        while (padded_file_size % REPORT_SIZE != 0) {
            padded_file_size++;
        }
        printf("File size after padding: %ld bytes\n", padded_file_size);

        if (!truncate_and_reopen(file_name, &fp, padded_file_size)) {
            return -1;
        }

        // Recalculate file size
        file_size = get_file_size(fp);
        if (file_size == -1L) {
            fprintf(stderr, "ERROR: Truncated file size calculation failed.\n");
            fclose(fp);
            return -1;
        }
    }

    fclose(fp);
    return file_size;
}

char *get_full_path(const char *file_name) {
    char *full_path = NULL;

#ifdef _WIN32
    char buffer[MAX_PATH];
    if (GetFullPathName(file_name, MAX_PATH, buffer, NULL) != 0) {
        full_path = strdup(buffer);
    } else {
        fprintf(stderr, "ERROR: Could not resolve full path for file: '%s'\n", file_name);
    }
#else
    char buffer[PATH_MAX];
    if (realpath(file_name, buffer) != NULL) {
        full_path = strdup(buffer);
    } else {
        fprintf(stderr, "ERROR: Could not resolve full path for file: '%s'\n", file_name);
    }
#endif

    return full_path;
}

// strtoull takes a sign (a '-' wraps to a huge number) and leading
// whitespace; a number given to this tool starts with a digit, or it's
// refused.
static bool starts_with_digit(const char *s) {
    return s && s[0] >= '0' && s[0] <= '9';
}

// Refused before the device was opened: nothing touched.
static void refuse(const char *why) {
    fprintf(stderr, "ERROR: %s\n", why);
    ev_note("refused", why);
    write_result(EXIT_REFUSED);
    exit(EXIT_REFUSED);
}

int main(int argc, char *argv[]) {
    int         opt, opt_index;
    hid_device *handle = NULL;

    uint16_t vid              = 0;
    uint16_t pid              = 0;
    long     offset           = 0;
    char    *file_name        = NULL;
    char    *endptr           = NULL;
    char    *reboot_opt       = NULL;
    bool     reboot_requested = false;
    debug                     = false;
    bool no_offset_check      = false;

    // ak820pro
    const char *location     = NULL;
    const char *expect_sha   = NULL;
    long        expect_len   = 0;
    bool        reboot_only  = false;
    bool        offset_given = false;
    unsigned long long expect_id = 0;
    long               test_secs = 0;

    if (argc < 2) {
        print_usage(PROJECT_NAME);
        exit(1);
    }
    // clang-format off
    struct option longoptions[] = {{"help", no_argument, 0, 'h'},
                                 {"version", no_argument, 0, 'V'},
                                 {"vidpid", required_argument, NULL, 'v'},
                                 {"offset", required_argument, NULL, 'o'},
                                 {"file", required_argument, NULL, 'f'},
                                 {"jumploader", no_argument, NULL, 'j'},
                                 {"reboot", required_argument, NULL, 'r'},
                                 {"debug", no_argument, NULL, 'd'},
                                 {"nooffset", no_argument, NULL, 'k'},
                                 {"list-vidpid", no_argument, NULL, 'l'},
                                 {"location", required_argument, NULL, 'L'},
                                 {"sha256", required_argument, NULL, 's'},
                                 {"length", required_argument, NULL, 'n'},
                                 {"reboot-only", no_argument, NULL, 'R'},
                                 {"evidence", required_argument, NULL, 'e'},
                                 {"registry-id", required_argument, NULL, 'I'},
                                 {"test-writer", required_argument, NULL, 'T'},
                                 {"test-flip-byte", required_argument, NULL, 'X'},
                                 {"not-after", required_argument, NULL, 'N'},
                                 {NULL, 0, 0, 0}};
    // clang-format on

    while ((opt = getopt_long(argc, argv, "hlVv:o:r:f:jdkL:s:n:Re:I:T:X:N:", longoptions, &opt_index)) != -1) {
        switch (opt) {
            case 'h': // Show help
                print_usage(PROJECT_NAME);
                break;
            case 'l': // list-vidpid
                print_vidpid_table();
                break;
            case 'V': // version
                display_version(PROJECT_NAME);
                break;
            case 'v':                                               // Set vid/pid
                if (sscanf(optarg, "%4hx/%4hx", &vid, &pid) != 2) { // match "23FE/AB12"
                    if (!sscanf(optarg, "%4hx:%4hx", &vid, &pid)) { // match "23FE:AB12"
                        // else try parsing standard dec/hex values
                        int wordbuf[4]; // a little extra space
                        str2buf(wordbuf, ":/, ", optarg, sizeof(wordbuf), 2);
                        vid = wordbuf[0];
                        pid = wordbuf[1];
                    }
                }
                // make sure we have the correct vidpid
                if (vid == 0 || pid == 0) {
                    fprintf(stderr, "ERROR: invalid vidpid -'%s'.\n", optarg);
                    print_vidpid_table();
                    exit(1);
                }
                break;
            case 'f': // file name
                file_name = get_full_path(optarg);
                ev_file   = optarg;
                break;
            case 'o': // offset
                errno  = 0;
                offset = strtol(optarg, &endptr, 0);
                if (errno == ERANGE || *endptr != '\0') {
                    fprintf(stderr, "ERROR: invalid offset value -'%s'.\n", optarg);
                    exit(1);
                }
                offset_given = true;
                break;
            case 'r': // reboot
                reboot_opt       = optarg;
                reboot_requested = true;
                break;
            case 'j': // Jumploader
                flash_jumploader = true;
                break;
            case 'd': // debug
                debug = true;
                break;
            case 'k': // skip offset check
                no_offset_check = true;
                break;
            case 'L':
                location    = optarg;
                ev_location = optarg;
                break;
            case 's':
                expect_sha = optarg;
                break;
            case 'n':
                errno      = 0;
                expect_len = strtol(optarg, &endptr, 0);
                if (errno == ERANGE || *endptr != '\0' || expect_len <= 0) {
                    fprintf(stderr, "ERROR: invalid length -'%s'.\n", optarg);
                    exit(EXIT_REFUSED);
                }
                break;
            case 'R':
                reboot_only = true;
                ev_mode     = "reboot-only";
                break;
            case 'e':
                evidence_dir = optarg;
                break;
            case 'T':
                errno     = 0;
                test_secs = strtol(optarg, &endptr, 0);
                if (errno == ERANGE || *endptr != '\0' || test_secs < 1 || test_secs > 600) {
                    fprintf(stderr, "ERROR: invalid --test-writer seconds -'%s'.\n", optarg);
                    exit(EXIT_REFUSED);
                }
                ev_mode = "test";
                break;
            case 'N':
                errno        = 0;
                not_after_ns = strtoull(optarg, &endptr, 0);
                if (!starts_with_digit(optarg) || errno == ERANGE || *endptr != '\0' || not_after_ns == 0) {
                    fprintf(stderr, "ERROR: invalid --not-after -'%s'.\n", optarg);
                    exit(EXIT_REFUSED);
                }
                break;
            case 'X':
                errno        = 0;
                ev_test_flip = strtol(optarg, &endptr, 0);
                if (errno == ERANGE || *endptr != '\0' || ev_test_flip < 0) {
                    fprintf(stderr, "ERROR: invalid --test-flip-byte offset -'%s'.\n", optarg);
                    exit(EXIT_REFUSED);
                }
                break;
            case 'I':
                errno     = 0;
                expect_id = strtoull(optarg, &endptr, 0);
                if (!starts_with_digit(optarg) || errno == ERANGE || *endptr != '\0' || expect_id == 0) {
                    fprintf(stderr, "ERROR: invalid registry ID -'%s'.\n", optarg);
                    exit(EXIT_REFUSED);
                }
                ev_registry_id = expect_id;
                break;
            case '?':
            default:
                switch (optopt) {
                    case 'f':
                    case 'v':
                    case 'o':
                    case 'r':
                        fprintf(stderr, "ERROR: option '-%c' requires a parameter.\n", optopt);
                        break;
                    case 0:
                        fprintf(stderr, "ERROR: invalid option.\n");
                        break;
                    default:
                        fprintf(stderr, "ERROR: invalid option '-%c'.\n", optopt);
                        break;
                }
                exit(1);
        }
        // exit clean after printing
        if (opt == 'h' || opt == 'V') exit(1);
    }

    // ak820pro: checked before anything is opened. The image is read once,
    // here, and every byte flashed comes from this buffer.
    bool           checked   = expect_sha != NULL;
    unsigned char *image     = NULL;
    uint8_t        loc_bus   = 0, loc_ports[8];
    int            loc_nport = 0;
#ifdef _WIN32
    (void)loc_bus; // the Mac's and libusb's location form only
    (void)loc_ports;
    (void)loc_nport;
#endif
    if (evidence_dir) {
        // Started by an agent, detached: nothing but SIGKILL stops a flash
        // once it's begun, and the log is written line by line.
        setvbuf(stdout, NULL, _IOLBF, 0);
#ifdef SIGHUP
        signal(SIGHUP, SIG_IGN);
#endif
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
#ifdef SIGPIPE
        signal(SIGPIPE, SIG_IGN);
#endif
#ifdef _WIN32
        // Windows' C runtime has no line buffering (_IOLBF is full
        // buffering there): unbuffered, so the log is written line by line.
        setvbuf(stdout, NULL, _IONBF, 0);
        SetConsoleCtrlHandler(ignore_console_event, TRUE);
#endif
        own_start_time(&ev_start_sec, &ev_start_usec);
        // Who started it: if it's still the parent when the result is
        // written, that process reaps the exit; if not (a parent that died,
        // and launchd's PID 1 in its place), nobody records it.
        ev_launcher = parent_pid();
    }
    // A harmless evidence writer for the agent's teardown test (S1): the same
    // evidence and signals as a flash, a line a second, and nothing opened,
    // initialized or sent. Never a flash: the agent judges only mode "flash".
    if (test_secs) {
        if (!evidence_dir) refuse("--test-writer needs --evidence");
        if (vid || pid || location || expect_sha || expect_len || reboot_only || file_name || expect_id || offset_given || ev_test_flip >= 0) {
            refuse("--test-writer takes only --evidence");
        }
        if (ev_start_sec == 0) refuse("this process's start time can't be read: no evidence without it");
        if (!write_writer()) refuse("can't write writer.json in the --evidence directory");
        for (long i = 1; i <= test_secs; i++) {
            sleep(1);
            printf("test writer %d: %ld of %ld\n", (int)getpid(), i, test_secs);
        }
        ev_note("done", "a test writer: nothing opened");
        exit(write_result(0) ? 0 : EXIT_UNRECORDED);
    }
    // Each option checked on its own, so none is silently dropped.
    if (evidence_dir && !checked && !reboot_only) refuse("--evidence needs --sha256 or --reboot-only");
    if (expect_len && !checked) refuse("--length needs --sha256");
    if (ev_test_flip >= 0 && !checked) refuse("--test-flip-byte needs --sha256");
    if (not_after_ns && !checked) refuse("--not-after needs --sha256");
    // --debug prints each payload between the window's check and its send:
    // never with a checked flash.
    if (debug && checked) refuse("--debug can't be combined with --sha256");
#if (defined(__APPLE__) && defined(USE_LIBUSB)) || defined(_WIN32)
    // The checked mode's erase waits on the admitted power's window.
    if (checked && !not_after_ns) refuse("--not-after is required with --sha256");
    if (past_deadline()) refuse("the power reading's window has passed: nothing opened");
#endif
    if (evidence_dir && ev_start_sec == 0) refuse("this process's start time can't be read: no evidence without it");
    if (location) {
#ifdef _WIN32
        // A location path, found through the device tree; only the checked
        // and reboot-only modes open by it.
        if (!(checked || reboot_only)) refuse("--location needs --sha256 or --reboot-only on Windows");
        if (strncmp(location, "PCIROOT(", 8) != 0 || strlen(location) > 1000) refuse("invalid --location: a Windows location path, PCIROOT(..)#..#USB(n)");
#else
        if (!parse_location(location, &loc_bus, loc_ports, &loc_nport)) refuse("invalid --location");
#ifndef USE_LIBUSB
        refuse("--location needs the libusb build (USE_LIBUSB=1)");
#endif
#endif
    }
    if (expect_id && !(checked || reboot_only)) refuse("--registry-id needs --sha256 or --reboot-only");
    if (checked || reboot_only) {
        if (checked && reboot_only) refuse("--sha256 and --reboot-only can't be combined");
        if (vid == 0 || pid == 0) refuse("--vidpid is required");
        if (!location) refuse("--location is required with --sha256 and --reboot-only");
#if defined(__APPLE__) && defined(USE_LIBUSB)
        // The device the agent authorized, by its registry entry: checked
        // just before and just after the open (codex, F2's first verify).
        if (!expect_id) refuse("--registry-id is required with --sha256 and --reboot-only");
        if (!loc_numeric) refuse("--registry-id needs --location as a macOS locationID");
#elif defined(_WIN32)
        // The device the agent authorized, by its arrival time: checked
        // just before and just after the open, as the Mac's registry entry.
        if (!expect_id) refuse("--registry-id (the device's arrival time) is required with --sha256 and --reboot-only");
#endif
    }
    if (reboot_only && (file_name || ev_file[0] || offset_given || flash_jumploader || reboot_requested)) {
        refuse("--reboot-only takes no file, offset, jumploader or OEM reboot");
    }
    if (checked) {
        if (!file_name) refuse("the firmware file can't be read (does it exist?)");
        if (expect_len <= 0) refuse("--length is required with --sha256");
        if (flash_jumploader || offset_given || reboot_requested || no_offset_check) {
            refuse("--sha256 flashes a whole image at offset 0: no jumploader, offset or OEM reboot");
        }
        if (strlen(expect_sha) != 64) refuse("--sha256 takes 64 hex digits");
        if (expect_len < MIN_FIRMWARE || expect_len > USER_ROM_SIZE_KB(USER_ROM_SIZE_SN32F290) || expect_len % REPORT_SIZE != 0) {
            refuse("--length isn't an image this tool can flash unpadded (0x100 to 256 KiB, a multiple of 64)");
        }
        FILE *fp = fopen(file_name, "rb");
        if (!fp) refuse("the firmware file can't be opened");
        image = malloc((size_t)expect_len + 1);
        if (!image) refuse("out of memory");
        size_t got = fread(image, 1, (size_t)expect_len + 1, fp);
        fclose(fp);
        if ((long)got != expect_len) {
            snprintf(ev_detail, sizeof(ev_detail), "the file is %s %ld bytes", (long)got > expect_len ? "over" : "only", (long)got);
            refuse((long)got > expect_len ? "the file is longer than --length" : "the file is shorter than --length");
        }
        sha256_hex(image, (size_t)expect_len, ev_sha);
        ev_length = expect_len;
        bool same = true;
        for (int i = 0; i < 64; i++) {
            char c = expect_sha[i];
            if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
            if (c != ev_sha[i]) same = false;
        }
        if (!same) refuse("the file's SHA-256 isn't --sha256: nothing opened, nothing erased");
        printf("Image checked: %ld bytes, SHA-256 %s.\n", expect_len, ev_sha);
        // A test of the agent's retry (the F2 gate): one byte flipped in what
        // is sent, never in the checked image the expected checksum comes
        // from, so the board's own checksum fails (flash_buffer). Named in
        // writer.json; never without --evidence.
        if (ev_test_flip >= 0) {
            if (!evidence_dir || ev_test_flip >= expect_len) refuse("--test-flip-byte needs --evidence and an offset inside the image");
            printf("TEST: byte 0x%lx flipped in transit; the board's checksum will fail.\n", ev_test_flip);
        }
    } else if (!reboot_only && file_name == NULL) {
        fprintf(stderr, "ERROR: filename cannot be null.\n");
        exit(1);
    }
    if (evidence_dir && !write_writer()) refuse("can't write writer.json in the --evidence directory");

    if (reboot_only) {
        printf("Returning the device 0x%04x/0x%04x at %s to user mode; nothing is erased.\n", vid, pid, location);
    } else {
        printf("Firmware to flash: %s with offset 0x%04lx, device: 0x%04x/0x%04x.\n", file_name, offset, vid, pid);
    }

    // Try to open the device
    ev_note("open", NULL);
    if (hid_init() < 0) {
        fprintf(stderr, "ERROR: Could not initialize HID.\n");
        finish(NULL, 1);
    }
    printf("\n");
    printf("\n");
    printf("Opening device...\n");
    int  elsewhere = 0;
    bool strict    = checked || reboot_only;
#if defined(__APPLE__) && defined(USE_LIBUSB)
    if (strict) {
        uint64_t now_id = 0;
        int      n      = registry_id_at(vid, pid, (uint32_t)loc_numeric, &now_id);
        if (n != 1 || now_id != expect_id) {
            cleanup(NULL);
            ev_note("open", n == 1 ? "the device at the location isn't the one the agent authorized" : "no single device in update mode at the location");
            fprintf(stderr, "ERROR: %s\n", ev_detail);
            write_result(EXIT_REFUSED);
            exit(EXIT_REFUSED);
        }
    }
#endif
#ifdef _WIN32
    // The device the agent authorized, through the device tree: alone with
    // its VID and PID on USB, at the location, with the arrival time it was
    // given, and its one HID interface's path. Only that path is opened:
    // hid_open(vid, pid) would open every HID device on the machine.
    char win_path[1024] = "";
    if (strict) {
        unsigned long long now_id = 0;
        char               why[256];
        int                n = win_bootloader_at(vid, pid, location, &now_id, win_path, sizeof(win_path), why, sizeof(why));
        if (n != 1 || now_id != expect_id || !win_path[0]) {
            cleanup(NULL);
            if (n == 1 && now_id && now_id != expect_id) {
                ev_note("open", "the device at the location isn't the one the agent authorized");
            } else if (n > 1) {
                ev_note("open", "another device in update mode is on USB: which one is meant can't be known");
            } else if (n == 0) {
                ev_note("open", "no device in update mode at the location");
            } else {
                ev_note("open", why[0] ? why : "the device tree couldn't be read");
            }
            fprintf(stderr, "ERROR: %s\n", ev_detail);
            write_result(EXIT_REFUSED);
            exit(EXIT_REFUSED);
        }
    }
#endif
#ifdef USE_LIBUSB
#define OPEN_DEVICE() (location ? hid_open_location(vid, pid, loc_bus, loc_ports, loc_nport, &elsewhere, strict) : hid_open(vid, pid, NULL))
#elif defined(_WIN32)
#define OPEN_DEVICE() (strict ? hid_open_path(win_path) : hid_open(vid, pid, NULL))
#else
#define OPEN_DEVICE() hid_open(vid, pid, NULL)
#endif
    handle = OPEN_DEVICE();
    // The checked and reboot-only modes open once: the agent saw this device
    // at this location just before it started this, and a device that comes
    // or goes meanwhile isn't the one it authorized. Another with the same
    // VID and PID anywhere refuses too. Nothing was opened either way.
    if (strict && handle == NULL) {
        cleanup(NULL);
        ev_note("open", elsewhere ? "another device in update mode is on USB: which one is meant can't be known" : "no device in update mode at the location");
        fprintf(stderr, "ERROR: %s\n", ev_detail);
        write_result(EXIT_REFUSED);
        exit(EXIT_REFUSED);
    }
#if defined(__APPLE__) && defined(USE_LIBUSB)
    if (strict) {
        // Opened: still the same registry entry, so the handle is that device.
        uint64_t now_id = 0;
        if (registry_id_at(vid, pid, (uint32_t)loc_numeric, &now_id) != 1 || now_id != expect_id) {
            cleanup(handle);
            ev_note("open", "the device changed while it was opened");
            fprintf(stderr, "ERROR: %s\n", ev_detail);
            write_result(EXIT_REFUSED);
            exit(EXIT_REFUSED);
        }
    }
#endif
#ifdef _WIN32
    if (strict) {
        // Opened: still the same device (alone, at the location, the same
        // arrival, the same interface), so the handle is that device.
        unsigned long long now_id = 0;
        char               again[1024], why[256];
        if (win_bootloader_at(vid, pid, location, &now_id, again, sizeof(again), why, sizeof(why)) != 1 || now_id != expect_id || strcmp(again, win_path) != 0) {
            cleanup(handle);
            ev_note("open", "the device changed while it was opened");
            fprintf(stderr, "ERROR: %s\n", ev_detail);
            write_result(EXIT_REFUSED);
            exit(EXIT_REFUSED);
        }
    }
#endif

    uint8_t attempt_no = 1;
    while (handle == NULL && attempt_no <= MAX_ATTEMPTS) // Try {MAX ATTEMPTS} to connect to device.
    {
        printf("Device failed to open, re-trying in 3 seconds. Attempt %d of %d...\n", attempt_no, MAX_ATTEMPTS);
        sleep(3);
        handle = OPEN_DEVICE();
        attempt_no++;
    }
    if (location && elsewhere) printf("Note: %d other 0x%04x/0x%04x device(s) at other locations, not opened.\n", elsewhere, vid, pid);

    if (handle) {
        printf("\n");
        printf("Device opened successfully...\n");

        // Check VID/PID
        if (vid != SONIX_VID || !is_known_isp_pid(pid)) {
            if (vid == EVISION_VID && !reboot_requested) printf("Warning: eVision VID detected! You probably need to use the reboot option.\n");
            if (vid == APPLE_VID && !reboot_requested) printf("Warning: Apple VID detected! You probably need to use the reboot option.\n");
            printf("Warning: Flashing a non-sonix bootloader device, you are now on your own.\n");
            sleep(3);
        }
        ev_note("init", NULL);
        attempt_no = 1;
        bool ok    = protocol_init(handle, reboot_requested, reboot_opt);
        while (!ok && attempt_no <= MAX_ATTEMPTS) {
            printf("Device failed to init, re-trying in 3 seconds. Attempt %d of %d...\n", attempt_no, MAX_ATTEMPTS);
            sleep(3);
            ok = protocol_init(handle, reboot_requested, reboot_opt);
            attempt_no++;
        }
        if (!ok) error(handle);
        if (reboot_only) {
            ev_note("reboot", NULL);
            if (!protocol_reboot_user(handle)) error(handle);
            ev_rebooted = true;
            ev_note("done", NULL);
            printf("Device returned to user mode.\n");
            finish(handle, 0);
        }
        sleep(1);
        if (chip != SN240B && chip != SN260) ok = protocol_code_option_check(handle);
        if (!ok) error(handle);
        sleep(1);
        if (checked && !sanity_check_firmware(expect_len, 0)) {
            snprintf(ev_detail, sizeof(ev_detail), "the image doesn't fit this chip's %ld bytes", MAX_FIRMWARE);
            error(handle);
        }
        // The last moment before anything changes: the power reading the
        // agent admitted must still be inside its window (a Mac that slept
        // since can't vouch for the battery). Opened and asked, nothing
        // changed: a failure at init.
        if (past_deadline()) {
            snprintf(ev_detail, sizeof(ev_detail), "the power reading's window passed before the erase: nothing changed");
            error(handle);
        }
        if (cs_level != 0) {
            printf("Resetting Code Security from CS%d to CS%d...\n", cs_level, 0);
            ok = protocol_code_option_set(handle, code_option, CS0);
        }
        if (!ok) error(handle);
        sleep(1);
        if (chip != SN240B && chip != SN260) {
            ok = erase_flash(handle, 0, USER_ROM_PAGES, BLANK_CHECKSUM);
        }
        if (!ok) error(handle);
        sleep(1);

        if (checked) {
            if (flash_buffer(handle, image, expect_len)) {
                printf("Device succesfully flashed!\n");
                sleep(2);
                ev_note("reboot", NULL);
                ev_rebooted = protocol_reboot_user(handle);
                ev_note("done", NULL);
                free(image);
                finish(handle, 0);
            }
            fprintf(stderr, "ERROR: Could not flash the device. Try again.\n");
            free(image);
            error(handle);
        }

        long prepared_file_size = prepare_file_to_flash(file_name, flash_jumploader);
        if (prepared_file_size < 0) {
            fprintf(stderr, "ERROR: File preparation failed.\n");
            free(file_name);
            error(handle);
        }
        if (((flash_jumploader && sanity_check_jumploader_firmware(prepared_file_size)) || (!flash_jumploader && sanity_check_firmware(prepared_file_size, offset))) && (flash(handle, offset, file_name, prepared_file_size, no_offset_check))) {
            printf("Device succesfully flashed!\n");
            sleep(2);
            protocol_reboot_user(handle);
        } else {
            fprintf(stderr, "ERROR: Could not flash the device. Try again.\n");
            free(file_name);
            error(handle);
        }
    } else {
        fprintf(stderr, "ERROR: Could not open the device (Is the device connected?).\n");
        free(file_name);
        ev_note("open", "no device at the location");
        error(handle);
    }
    free(file_name);
    cleanup(handle);
    exit(0);
}
