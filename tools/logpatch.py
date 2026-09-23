"""Beken CRC interleave helpers for the BK7238 app partition.

encrc and decrc convert between the on-flash interleaved layout and a plain
image. Not a command line tool; import it.

Interleave: 32 data bytes + 2 CRC bytes, crc16 poly 0x8005 init 0xFFFF, stored
big-endian. The app partition starts at raw flash 0x11000 and is based at
0x10000.

The round-trip control is not optional: re-encoding an UNPATCHED app must
reproduce the dump's app region byte for byte. If it does not, the CRC is wrong
and flashing the output bricks the block, because a bad CRC freezes the chip.
"""

APP_RAW = 0x11000     # app partition offset in the raw dump
BASE = 0x10000        # address the de-CRC'd app is based at
def crc16(data, crc=0xFFFF):
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x8005) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def decrc(raw, start, plain_len=None):
 # Stop at the app partition's end. Running past it walks into the next
 # partition, which is not CRC-interleaved, and the control then "fails"
 # on data that was never app in the first place.
    out = bytearray()
    o = start
    while o + 34 <= len(raw):
        out += raw[o:o + 32]
        o += 34
        if plain_len and len(out) >= plain_len:
            break
    return bytes(out[:plain_len]) if plain_len else bytes(out)


def encrc(plain):
    out = bytearray()
    for i in range(0, len(plain), 32):
        blk = plain[i:i + 32]
        if len(blk) < 32:
            blk = blk + b"\xff" * (32 - len(blk))
        out += blk
        out += crc16(blk).to_bytes(2, "big")
    return bytes(out)
