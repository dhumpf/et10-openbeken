# Stock firmware crc registry

The OTA header gates on `src_crc32`, a crc32 over the running stock app. It is
per build, so it changes with every stock firmware revision. You need the value
that matches the plug in front of you, not someone else's.

**The crc input range is fixed, and it is not the app slice length.** For ET10
1.0.2 the accepted value is crc32 over the first **506816** de-interleaved
bytes, not the full de-interleaved app. The same app trimmed to 748896 bytes
gives `0x41123052`, which the bootloader rejects at the header. When you dump a
new build, establish its correct length the same way (the value is in
`tools/plugflash.py` as `STOCK_SRC_LEN`) before adding a row.

This file collects the known values, plus the plug-specific details you need to
bring a flashed unit up in OpenBeken. If you dump a build that is not listed,
please add a row and a notes block.

| Device | Module / chip | Stock `firmVer` | `src_crc32` | crc length (de-interleaved) | Metering | OBK pins |
|---|---|---|---|---|---|---|
| EIGHTREE ET10 | Tuya T1-2S / BK7238 | 1.0.2 | `0x4E574BF5` | 506816 bytes | none | P8 Rel, P9 Btn, P10 WifiLED_n |

## EIGHTREE ET10 (BK7238)

- **Build:** `firmName` `oem_t1_plug`, `firmVer` 1.0.2, compiled Apr 11 2025.
  Read the version from the dump in the KV store, the `gw_di` blob field `swv`.
  On a plug you have not opened you cannot read it over the air, so a dump of
  one matching unit stands in for the whole build.
- **crc:** `0x4E574BF5`. The bootloader prints the running value itself during a
  flash attempt, as `Verify the old bin crc32 result: 0x...`. A mismatch is
  rejected at the header before any write, which is safe, but it burns the
  manage record. Do not confuse this value with `1.18.302`, which is the
  OpenBK7238 build you flash to, not a stock version.
- **Pins (OBK roles):** P8 relay, active high, role `Rel` (1), channel 1. P9
  button, active low, role `Btn` (3), channel 1. P10 net LED, active low, role
  `WifiLED_n` (9).
- **No power metering.** Plain relay plug, no BL0937, so no energy config needed.
- **Relay on reboot:** the OTA runs on stock, then reboots into OBK, and that
  reboot cuts the relay. Do not power the host that drives the flash from the
  plug you are flashing.

## EIGHTREE ET15

The sibling ET15 (the one with power metering) is a different chip, a Realtek
RTL8711DAF, not a Beken part, so the ET10 image does not fit it. The OTA route
is the same idea: Tuya's own local OTA, gated by the per-device `localKey` and
`secKey`, one Smart Life pairing to mint them, no cloud after. It also has a
per-build crc. Only the firmware image and a Realtek boot fix differ.

Metering plug, so it carries a BL0937 and needs the energy driver and
calibration in OBK. No ET15 crc row here yet.
