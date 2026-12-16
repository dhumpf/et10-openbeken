# EIGHTREE ET10 - OpenBeken over the air

Installing [OpenBeken](https://github.com/openshwprojects/OpenBK7231T_App) on an
EIGHTREE ET10 WiFi smart plug **without opening the case**, once you hold the
plug's `localKey` and `secKey`.

No case opened, no UART, no soldering, no exploit, no factory secret. The plug
ends up running third-party firmware on Tuya's own bootloader with the Tuya
stack gone and `mqtthost` empty.

## Read this first

The flash needs two per-device secrets. This repo can get you one of them.

| Secret | Where it comes from |
|---|---|
| `localKey` | Bind the plug in Smart Life. Link that account to a Tuya IoT developer project. Run the tinytuya wizard. It writes the value into `devices.json` under the field `key` |
| `secKey` | Neither account shows it. The consumer app API returns it, and signing that request takes a key recovered by reverse engineering the Smart Life APK |

Hint: [tuya-sign-hacking](https://github.com/nalajcie/tuya-sign-hacking) already extracts that signing key from the app image. It targets an older Tuya Smart build.

If you do not already have `secKey`, stop. `plan` and `flash` will not send the image, and the bootloader would reject it without that value. The rest of this file is the procedure for someone who already has both.

Background and the story of getting there:
[running my own firmware on a cloud plug](https://foothillsbuilds.com/blog/running-my-own-firmware-on-a-cloud-plug/).

The module is a Tuya **T1-2S** carrying a **BK7238**.

The sibling EIGHTREE **ET15** (with power metering) is a different chip, a
Realtek **RTL8711DAF**, so this image does not fit it. The OTA route and the
`localKey`/`secKey` model carry over, only the firmware image and a Realtek
boot fix differ.

## Why not tuya-cloudcutter

[tuya-cloudcutter](https://github.com/tuya-cloudcutter/tuya-cloudcutter) is the
usual community route, and it does not apply here for two separate reasons:

- **No BK7238 profiles.** Support for the chip was raised as
  [issue #883](https://github.com/tuya-cloudcutter/tuya-cloudcutter/issues/883)
  and closed as unsupported, even with a full flash dump offered.
- **The exploit it relies on was patched in the Tuya SDK in February 2022.**
  Firmware built after that is not affected regardless of profile coverage.

Being clear about what this method is and is not, relative to it:

| | |
|---|---|
| **Not an improvement** | The pin map is per-model, not per-device. Opening one ET10 yields the profile for every ET10 - which is exactly how cloudcutter's profile database is built. That is parity |
| **The actual difference** | This route is the vendor's own authenticated OTA, driven with the owner's credentials. It is generic across TuyaOS rather than an exploit tied to one firmware version |
| **In one line** | Chip coverage, not profile extraction |

If you dump your own unit and want to contribute it upstream, share only the
bootloader and app partitions. The `tuya` and `userdata` partitions carry that
device's identity - uuid, auth_key and more - and must never be published.

## Safety

**Mains.** The plug carries mains voltage. Everything here happens over the
network, but if you end up needing the serial rescue, unplug it first and keep
it unplugged while the case is open.

**A failed apply destroys the app partition, and it will not stop on its own.**
If the bootloader cannot apply the patch it erases the app partition and
retries, forever, until power is removed. The tell is a repeating
`Read patch fail!`. **Treat that as an emergency and cut power immediately.**

**A wrong input file gets written happily.** The installer will take an image
that is not the prepared payload, write it, and leave you with a dead plug. One
has been lost here that way. Check the compressed size before sending: if the
XZ output is *larger* than the input, the input was wrong.

**These cases are ultrasonically welded.** Opening one is close to a one-way
trip, and the only recovery from a bad image is opening it and flashing over
serial.

No warranty of any kind. See [LICENSE](LICENSE).

## What you need

- The plug bound to your own Tuya account, from the Smart Life app
- A Tuya IoT developer project linked to that account
- `devices.json` from the tinytuya wizard (`id`, and `key` holding the `localKey`)
- `secKey` in `app-secrets.json`, next to that same `localKey`. Reverse engineered, see above
- An OpenBeken BK7238 QIO build
- The payload prepared as below

## The chain

| # | Step | Needs |
|---|---|---|
| 1 | Bind the plug in Smart Life | the Smart Life app |
| 2 | Fill `devices.json` | tinytuya wizard and the IoT project |
| 3 | Put `secKey` in `app-secrets.json` | reverse engineered, see above |
| 4 | `plan`, then `flash` | both files, plus the payload |
| 5 | manage record `state 1` | written by the device itself |
| 6 | Bootloader applies the XZ payload | - |
| 7 | Restore the factory MAC, then `adopt` | the OpenBeken AP |
| 8 | Third-party firmware running | - |

Bind the plug in Smart Life, then link that account to a Tuya IoT developer
project. The wizard asks for the project credentials. The bind alone does not
list the plug.

Run the [tinytuya](https://github.com/jasonacox/tinytuya) wizard. That fills
`devices.json` with the id and `localKey` (the wizard's field name is `key`),
and with `name` and `mac` when the cloud returns them. Copy `key` into
`app-secrets.json` as `localKey`. Shapes are `tools/devices.json.example` and
`tools/app-secrets.json.example`.

Put `secKey` in `app-secrets.json`. Reverse engineered, see above. Nothing in
the Smart Life app or the IoT project produces the value.

`plan` and `flash` are the commands that read both files. They refuse to send
if `localKey` does not equal `key`, and the OTA HMAC is computed from `secKey`.
`adopt` opens `devices.json` only when you pass a device name, and only to
compare MACs. The MAC restore takes an IP and opens neither file.

The payload carries a `src_crc32` computed over the stock app, so a plug on a
different build rejects the header. That rejection is safe, but it burns the
manage record. `plugflash` will not guess the crc: pass `--assume-stock` when
you have confirmed this is the stock build, or `--src-crc 0x...` when you
measured it. Known values per build are collected in
[FIRMWARE-CRC.md](FIRMWARE-CRC.md).

## Payload preparation

OpenBeken ships a full-flash QIO carrying its own loader. Only the **app
partition** is replaced; Tuya's bootloader stays. The OBK app is linked for the
same base and its ARM vector prologue at `0x11000` is byte-identical to Tuya's.

1. Slice `0x11000..0x12C000`, the app partition. **Not** `d[0x11000:]`: a QIO
   carries OBK data past `0x12C000`, and slicing to EOF yields 1,114,112 bytes,
   which overruns the partition
2. De-interleave the slice
3. Trim trailing `0xff`. On 1.18.302 this gives **748,896 bytes**
4. Build the PCZL container

Container parameters:

| Field | Value |
|---|---|
| `bin_type` | `PCZL` |
| `bin_offset` | `0x40` |
| `buf_size` | `0x10000`, sector-aligned **after** the interleave |
| `src_crc32` | crc32 of the stock app |
| `dst_crc32` | crc32 of the new app |
| `patch_crc32` | fixed point |
| XZ dictionary | exactly 4096 |
| BCJ filter | none |

**Staging overlaps the RF partition.** The container stages across
`0x170000..0x1E1000`, and its tail lands in the region OpenBeken reads its RF
calibration and MAC from. That is why step 7 exists.

## After it boots

It broadcasts `OpenBK7238_<mac>` and answers at `192.168.4.1`. Restore the
factory MAC while it is still on that AP, then set the pins, then the wifi.
Saving wifi reboots immediately and a pending pin write is lost. Roles and the
reasoning are in [config/pins.md](config/pins.md).

### Step 7 - restore the factory MAC, then adopt

Every ET10 comes up on the same built-in template MAC, so a second plug on the
same LAN collides with the first and breaks ARP, DHCP and MQTT. From the AP,
read the stock RF block and write it into the OBK slot, then reboot:

    GET  /api/flash/1E3000-1000
    POST /api/flash/1E0000

The station MAC only becomes observable once the plug joins a network. The AP
MAC reports garbage on this build, so `adopt` with a device name compares that
garbage to `devices.json` and refuses to write wifi. Run `adopt` with the SSID
and passphrase and no device name. One OpenBK AP in range is the identity
check. More than one and `adopt` stops and asks you to pick `--ap`.

    /cfg_pins?8=1&r8=1&9=3&r9=1&10=9&r10=0
    /cfg_wifi_set?ssid=<ssid>&pass=<passphrase>

### Control

A Tasmota-compatible API, so anything that already speaks Tasmota works with no
shim, no `tinytuya`, no local key and no cloud. The first returns
`{"POWER":"ON"}`:

    curl "http://<ip>/cm?cmnd=POWER"
    curl "http://<ip>/cm?cmnd=POWER%20ON"
    curl "http://<ip>/cm?cmnd=POWER%20OFF"

## Two traps

**1. The stored wifi credentials are base64.** `gw_wsm` keeps the SSID and
passphrase base64-encoded, and says so with a `wfb64: 1` flag in the same JSON.
Hand the encoded strings to OpenBeken and the plug hunts for a network whose
name is the base64 of your actual SSID. Decode before writing.

**2. OpenBeken does not fall back to AP mode on a failed join.** Deliberate,
from `src/user_main.c`:

    if ((*wifi_ssid == 0)) { g_openAP = 5; }
    else { if (bSafeMode) { g_openAP = 5; } else { Main_ConnectToWiFiNow; } }

An *empty* SSID opens the AP. A *wrong* one retries forever.

## Rescue without opening the case

OpenBeken sets `bSafeMode` after `RESTARTS_REQUIRED_FOR_SAFE_MODE` (4) boots
that never reached `DEFAULT_BOOT_SUCCESS_TIME` (5 seconds). Each cycle has to be
**shorter than five seconds** or it counts as a success and resets the counter.

Four qualifying failures is the threshold. **Six cycles of 2-3 seconds is what
worked here** - do not stop at four, since an early cycle can register as a
success. Safe mode opens the AP regardless of bad wifi credentials.

This covers bad wifi credentials. It does not cover a bad image.

## Last resort: serial

The module has UART pads. Dump before you write, always pass `-f bk7238 -s 0`
because auto-detect misreads a QIO image as a "Realtek AmebaZ2 Bootloader", and
use your own stock backup:

    ltchiptool flash read  -f bk7238 -d <serial-port> stock-backup.bin
    ltchiptool flash write <image>.bin -f bk7238 -s 0 -d <serial-port>

No stock firmware image is distributed here. Take your own before you start.

OpenBeken does not log on TX1, so silence on the console means nothing either
way - judge success by the AP appearing after a power cycle.

## The tooling

    make setup

Dependencies: python packages from `requirements.txt`, plus **`xz`** on PATH,
which `pczlbuild` shells out to.

| Tool | Does |
|---|---|
| `tools/plugflash.py` | The installer: `list`, `payload`, `plan`, `flash`, `adopt`, `recon`, `rf` |
| `tools/pczlbuild.py` | Builds the PCZL container |
| `tools/otaflash.py` | One LAN OTA push |
| `tools/logpatch.py` | Beken CRC interleave helpers |
| `tools/kvread.py` | Reads the Tuya KV store out of a flash dump |

### A run

    python3 tools/plugflash.py list
    python3 tools/plugflash.py payload OpenBK7238_QIO_<ver>.bin payload.bin
    python3 tools/plugflash.py plan  <device> <ip> payload.bin
    python3 tools/plugflash.py flash <device> <ip> payload.bin --push --uart-ready
    python3 tools/plugflash.py rf    192.168.4.1 --restore --push
    python3 tools/plugflash.py adopt --ssid <ssid> --pass <passphrase>

`plan` is a dry run and prints exactly what `flash` would do. Run it first.

**`flash` makes you declare your recovery**, because a failed apply overwrites
the running firmware and retries forever:

- `--uart-ready` - pads wired and a stock image at `stock-backup.bin`, or
  wherever `STOCK_BACKUP` points
- `--no-uart` - sealed and unrecoverable. Needs a typed confirmation

**`--src-crc` and `--assume-stock`.** The bootloader gates on a crc over the
running app. `plugflash` refuses to proceed without one rather than guessing.
Pass `--assume-stock` if you have confirmed the plug runs the same stock build,
or `--src-crc 0x...` if you read the value yourself. A mismatch is rejected at
the header, before any write, but it burns the manage record.

`rf 192.168.4.1` runs while your machine is joined to the OpenBeken AP, before
`adopt` saves wifi. Reboot after the readback matches, then adopt.

`adopt` needs `LAN_PREFIX` set to your subnet, trailing dot included. It is
checked before anything is written, not after. Do not pass a device name: the
AP MAC on this build does not match `devices.json`, and that check refuses
the write.

`pczlbuild` needs `SRC_CRC32` set; it will not guess.

## Licence

MIT, see [LICENSE](LICENSE). No warranty. If you brick a plug, that one is
yours.
