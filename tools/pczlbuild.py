"""Build a PCZL container: an XZ-compressed FULL image the bootloader installs
without bspatch.

the bootloader dispatches on bin_type at 0x5490 -
`bin_type + 0xb3a5bcb0 <= 2` selects fcn.00005258 (XZ decompress + write, ending
in "ota successd!") instead of bspatch. That set is {PCZL, QCZL, RCZL}, and PCZL
is the only member that is ALSO non-magic to the app, so the completion callback
writes a manage record with state 1.

the decoder is xz-embedded with xz_dec_init(XZ_DYNALLOC, dict_max=0x1000).
`xz_dec_lzma2_reset` computes dict = (2+(props&1)) << ((props>>1)+11) and rejects
anything over dict_max, so the stream must declare EXACTLY a 4096-byte
dictionary, the smallest LZMA2 can express. No BCJ filter, check=crc32.

    python3 tools/pczlbuild.py <raw-image> <out.bin>

Prints every field the bootloader will print back, so a failed attempt can be
diffed against the pad.
"""
import binascii, os, struct, subprocess, sys, tempfile

RAW, OUT = sys.argv[1], sys.argv[2]
# No default. plugflash refuses to guess this, so the builder does not either.
# For the ET10 stock 1.0.2 app the value is 0x4e574bf5, but confirm your own.
# (1.18.302 is the OpenBK7238 build flashed to, not a stock version.)
if not os.environ.get("SRC_CRC32"):
    sys.exit("set SRC_CRC32 to the crc32 over the RUNNING app, de-interleaved.\n"
             "A wrong value is rejected at the header gate, before any write,\n"
             "but it burns the device's manage record.")
SRC_CRC = int(os.environ["SRC_CRC32"], 0)
# buf_size is the flush chunk, and BOTH the erase address and length are
# converted through the 32+2 interleave (34/32). Flash erases whole 4096-byte
# sectors, so a chunk whose physical span is not a sector multiple makes each
# flush erase into the next sector and destroy the tail of the previous chunk.
# 0x1000 -> 4352 physical = 1.06 sectors: corrupts the image while reporting a
# full write_total. Smallest aligned value is 0x10000 (69632 phys = 17 sectors).
BUF_SIZE = int(os.environ.get("BUF_SIZE", "0x10000"), 0)
STEP = int(os.environ.get("STEP", "0"), 0)
MODE = int(os.environ.get("MODE", "0"), 0)
# the decompressor is fed from mag[0x4c] + bin_offset + bin_start_addr +
# extend_len. The staged container keeps its 64-byte header at the staging base,
# so the XZ stream starts 0x40 in and bin_offset must say so, or the decoder is
# handed "MMM\0PCZL.." and produces 0 bytes ("Read patch fail!").
BIN_OFFSET = int(os.environ.get("BIN_OFFSET", "0x40"), 0)

MANAGE, DL_FLOOR = 0x1E1000, 0x12C000

raw = open(RAW, "rb").read()
dst_len = len(raw)
dst_crc = binascii.crc32(raw) & 0xffffffff

with tempfile.NamedTemporaryFile(suffix=".xz", delete=False) as t:
    xz_path = t.name
subprocess.run(["xz", "--format=xz", "--check=crc32",
                "--lzma2=preset=6,dict=4096", "-c", RAW],
               stdout=open(xz_path, "wb"), check=True)
comp = open(xz_path, "rb").read()
os.unlink(xz_path)

# verify the stream declares props=0 (dict 4096): stream header is 12 bytes,
# then block header; LZMA2 props byte is the filter property.
if comp[:6] != b"\xfd7zXZ\x00":
    sys.exit("not an xz stream")


def _varint(b, i):
    v = s_ = 0
    while True:
        x = b[i]; i += 1; v |= (x & 0x7f) << s_; s_ += 7
        if not (x & 0x80):
            return v, i


# Self-check against the device's own limits. A stream that declares a
# bigger dictionary is refused with XZ_MEMLIMIT_ERROR and the pad says nothing
# useful, so verify it here rather than on hardware.
check_type = comp[7] & 0x0f
i = 12
flags = comp[i + 1]; i += 2
if flags & 0x40:
    _, i = _varint(comp, i)
if flags & 0x80:
    _, i = _varint(comp, i)
fid, i = _varint(comp, i)
_, i = _varint(comp, i)
props = comp[i]
declared_dict = (2 + (props & 1)) << ((props >> 1) + 11)
if check_type != 1:
    sys.exit("check type %d; device needs CRC32 (1)" % check_type)
if fid != 0x21:
    sys.exit("filter %#x; device path expects LZMA2 (0x21) with no BCJ" % fid)
if declared_dict > 0x1000:
    sys.exit("declared dict %d > dict_max 4096 -> XZ_MEMLIMIT_ERROR" % declared_dict)

head_len = 64
total = ((len(comp) + head_len + 1023) // 1024) * 1024
plen = total - head_len
pay = comp + b"\xff" * (plen - len(comp))


def round4k(v):
    return v if v % 0x1000 == 0 else (v // 0x1000) * 0x1000 + 0x1000


def build(F):
    h = bytearray(64)
    h[0:4] = b"MMM\x00"
    h[4:8] = b"PCZL"
    struct.pack_into("<I", h, 0x08, SRC_CRC)
    struct.pack_into("<I", h, 0x0c, dst_crc)
    struct.pack_into("<I", h, 0x10, dst_len)      # src_length
    struct.pack_into("<I", h, 0x14, dst_len)      # dst_length - the copy length
    struct.pack_into("<I", h, 0x18, BIN_OFFSET)   # bin_offset -> skips this header
    struct.pack_into("<I", h, 0x1c, 0)            # bin_start_addr - MUST be 0
    struct.pack_into("<I", h, 0x20, plen)         # patch_length = compressed len
    struct.pack_into("<I", h, 0x24, F)            # patch_crc32
    struct.pack_into("<I", h, 0x28, STEP)
    struct.pack_into("<I", h, 0x2c, BUF_SIZE)
    struct.pack_into("<I", h, 0x30, MODE)
    struct.pack_into("<I", h, 0x3c, 0)            # extend_len
    return bytes(h) + pay


img_len = plen + head_len
phys_chunk = 34 * (BUF_SIZE // 32)
if BUF_SIZE % 32 or phys_chunk % 4096:
    sys.exit("buf_size %#x -> %d physical bytes = %.3f sectors. Flash erases whole "
             "4096-byte sectors, so each flush would erase into the next sector and "
             "destroy the previous chunk's tail. Use a multiple of 0x10000."
             % (BUF_SIZE, phys_chunk, phys_chunk / 4096.0))

base = MANAGE - round4k(img_len)
ratio = 100.0 * len(comp) / dst_len
print("raw        %s  %d bytes  crc32 %#010x" % (RAW, dst_len, dst_crc))
print("xz         %d bytes (%.1f%%), dict %d, check crc32, filter %#x  [verified]"
      % (len(comp), ratio, declared_dict, fid))
print("container  %d bytes -> lands %#x .. %#x" % (img_len, base, base + img_len))
print("bin_offset %#x -> decoder reads from %#x (XZ magic at container+%#x)"
      % (BIN_OFFSET, base + BIN_OFFSET, BIN_OFFSET))
print("buf_size   %#x logical -> %d physical = %d sectors  [aligned]"
      % (BUF_SIZE, phys_chunk, phys_chunk // 4096))
if base < DL_FLOOR:
    sys.exit("REFUSING: overruns the app partition floor %#x" % DL_FLOOR)
print("           fits, %d B clear of the app partition" % (base - DL_FLOOR))


def C32(F):
    d = build(F)
    return binascii.crc32(d[:len(d) - 64]) & 0xffffffff


C0 = C32(0)
cols = [C32(1 << i) ^ C0 for i in range(32)]
M = [cols[i] ^ (1 << i) for i in range(32)]
rows = [[(M[c] >> b) & 1 for c in range(32)] + [(C0 >> b) & 1] for b in range(32)]
row, where = 0, [-1] * 32
for col in range(32):
    sel = next((r for r in range(row, 32) if rows[r][col]), None)
    if sel is None:
        continue
    rows[row], rows[sel] = rows[sel], rows[row]
    for r in range(32):
        if r != row and rows[r][col]:
            rows[r] = [x ^ y for x, y in zip(rows[r], rows[row])]
    where[col] = row
    row += 1
F = sum(1 << c for c in range(32) if where[c] != -1 and rows[where[c]][32])
assert C32(F) == F, "no fixed point"
open(OUT, "wb").write(build(F))
print("patch_crc32 fixed point %#010x" % F)
print()
print("the bootloader will print these back - diff them against the pad:")
print("  diff2ya_header.bin_type      = 0x4c5a4350")
print("  diff2ya_header.src_crc32     = %#x" % SRC_CRC)
print("  diff2ya_header.dst_crc32     = %#x" % dst_crc)
print("  diff2ya_header.src_length    = %d" % dst_len)
print("  diff2ya_header.dst_length    = %d" % dst_len)
print("  diff2ya_header.patch_length  = %d" % plen)
print("  diff2ya_header.bin_offset    = %d" % BIN_OFFSET)
print("  diff2ya_header.buf_size      = %#x" % BUF_SIZE)
print("wrote      %s  %d bytes" % (OUT, img_len))
