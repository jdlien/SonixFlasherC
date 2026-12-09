# Sonix Flasher C

A CLI-based Flasher for Sonix SN32F2xx MCUs.

## Description

This flasher is aimed for advanced users that don't need a GUI. If you require a GUI please use: [Sonix-Flasher](https://github.com/SonixQMK/sonix-flasher).

Features:

- [x] Minimal dependencies
- [x] Cross-platform
- [x] Faster

## Getting Started

### Dependencies

Clone this repository:
```
git clone https://github.com/SonixQMK/SonixFlasherC
```

[hidapi](https://github.com/libusb/hidapi) is a prequisite.
If using windows, please install MinGW

### Compiling

Compile using:

```
make sonixflasher
```


### Running the flasher

```
./sonixflasher
```

#### Command List:

- `--vidpid -v`      Set VID and PID for the device to flash.
- `--offset -o`      Set flashing offset (default: 0).
- `--file -f`        Binary of the firmware to flash (*.bin extension).
- `--jumploader -j`  Define if flashing a jumploader.
- `--reboot -r`      Request bootloader reboot in OEM firmware (options: sonix, evision, hfd).
- `--debug -d`       Enable debug mode.
- `--list-vidpid -l` Display supported VID/PID pairs.
- `--nooffset -k`    Disable offset checks.
- `--version -V`     Print version information.
- `--help -h`        Show this help message.

#### ISP Bootloader Mode Defaults:

|      Device     |   VID  |   PID  |
|-----------------|--------|--------|
| SONIX SN32F22x  | 0x0C45 | 0x7900 |
| SONIX SN32F23x  | 0x0C45 | 0x7900 |
| SONIX SN32F24x  | 0x0C45 | 0x7900 |
| SONIX SN32F24xB | 0x0C45 | 0x7040 |
| SONIX SN32F24xC | 0x0C45 | 0x7160 |
| SONIX SN32F26x  | 0x0C45 | 0x7010 |
| SONIX SN32F28x  | 0x0C45 | 0x7120 |
| SONIX SN32F29x  | 0x0C45 | 0x7140 |

Notice that some devices support flashing while booted. In that case, use
```
--reboot
```
to expose the ISP mode

## Usage Examples

- **Flash jumploader to device with VID/PID 0x0c45/0x7040:**

  ```
  sonixflasher --vidpid 0c45/7040 --file fw.bin -j
  ```
- **Flash firmware to device with VID/PID 0x0c45/0x7040 and offset 0x200:**

  ```
  sonixflasher --vidpid 0c45/7040 --file fw.bin -o 0x200
  ```

## License

This project is licensed under the GNU License - see the LICENSE.md file for details

## The ak820pro branch (jdlien/SonixFlasherC)

This branch is the flasher [AK820 Agent](https://github.com/jdlien/ak820-pro)
bundles to update the AJAZZ AK820 Pro's firmware from the app. It adds five
options; without them the tool behaves as upstream's.

- `--location LOC` opens only the device with the given VID and PID at that USB
  location: a macOS `locationID` (`0x03133200`) or `BUS-PORT.PORT` (`3-1.3.3.2`).
  Other devices with the same VID and PID aren't opened. Needs the libusb build.
- `--sha256 HEX --length N` reads the file once into memory and checks its
  length (0x100 to 256 KiB, a multiple of 64, never padded) and SHA-256 before
  the device is opened. Every byte flashed comes from that buffer, so a file
  replaced or truncated later can't be flashed. Offset 0 only.
- `--reboot-only` returns the device at `--location` to user mode. Nothing is
  erased.
- `--evidence DIR` writes `writer.json` (its PID, start time, the image's
  digest) before it opens the device, and `writer-result.json` (its exit
  status, the last stage reached, whether the erase started, the checksum
  result) after it closes the device, each by write-then-rename. With
  `--evidence`, SIGHUP, SIGINT and SIGTERM are ignored: once started, a flash
  runs to its end.
- `--registry-id ID` (macOS, required with `--sha256` and `--reboot-only`):
  the registry entry of the device the agent authorized, checked just before
  and just after the open.
- `--not-after NS` (macOS, required with `--sha256`): on `CLOCK_MONOTONIC`,
  which counts sleep, the last moment the code security's reset or the erase
  may be sent, checked at each of those sends; once the erase has begun, the
  programming goes on to its end. `--debug` is refused with `--sha256`.
- The result names why a failed step failed (`cause`: `board`, `unrelated`,
  `transport`), and the evidence its launcher and parent, for the record.
- Tests only: `--test-writer SECONDS` (evidence, nothing opened) and
  `--test-flip-byte OFFSET` (one byte flipped in transit, so the board's
  checksum fails).
- Exit status: 0 done, 1 failed after the device was opened, 2 refused before.

```
sonixflasher --vidpid 0c45/7140 --location 0x03133200 --registry-id <ID> \
  --file fw.bin --length 262144 --sha256 <64 hex digits> \
  --not-after <CLOCK_MONOTONIC ns> --evidence DIR
```
