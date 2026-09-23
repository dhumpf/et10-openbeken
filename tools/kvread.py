"""Read the Tuya simple-flash KV store (kv_storge.c) straight out of a dump.

bk7231tools' datastruct reader trips on this image, so this reimplements the
format: 4096-byte AES-ECB blocks. Block 0 is the key block under KEY_MASTER and
carries a 16-byte inner key at offset 8; every later block uses
data_key[i] = (KEY_PART_1[i & 3] + KEY_PART_2[i] + inner_key[i]) % 256.

Inside a data block: magic, checksum, block_id, unknown, a page bitmap, then 31
pages of 128 bytes. Pages flagged in the bitmap are index pages naming a value
and listing the (block, page range) parts that hold it.

 python3 tools/kvread.py [image] [storage_offset]
"""
import os, struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY_MASTER = b'qwertyuiopasdfgh'
KEY_PART_1 = b'8710_2M'
KEY_PART_2 = b'HHRRQbyemofrtytf'
MAGIC_KEY = 0x13579753
MAGIC_DATA = (0x98761234, 0x135726AB)
BLOCK, PAGE = 4096, 128


def ecb(key, data, enc=False):
    c = Cipher(algorithms.AES(key), modes.ECB())
    o = c.encryptor() if enc else c.decryptor()
    return o.update(data)


def data_key(inner):
    return bytes((KEY_PART_1[i & 3] + KEY_PART_2[i] + inner[i]) & 0xFF
                 for i in range(16))


def load(path, off, span=None):
 # Scan the WHOLE image for data blocks, not a fixed window after the key
 # block. The store is log-structured: a block keeps its id but moves, and
 # the old span=0x8000 silently dropped any block that had wandered past
 # off+0x8000. value() then returned None for keys living there, which read
 # as "empty", which produces confidently wrong conclusions.
 # span is accepted for compatibility and ignored.
    raw = open(path, 'rb').read()
    kb = ecb(KEY_MASTER, raw[off:off + BLOCK])
    magic, _cks = struct.unpack('<II', kb[:8])
    if magic != MAGIC_KEY:
        raise SystemExit(f'no key block at {off:#x} (magic {magic:#x})')
    dk = data_key(kb[8:24])
    found = {}
    for pos in range(0, len(raw) - BLOCK + 1, BLOCK):
        if pos == off:
            continue
        b = ecb(dk, raw[pos:pos + BLOCK])
        if struct.unpack('<I', b[:4])[0] in MAGIC_DATA:
            found.setdefault(struct.unpack('<H', b[8:10])[0], []).append((pos, b))
 # An id can appear twice mid-compaction and BOTH copies can checksum-validate,
 # so take the highest offset among the valid ones - the store appends.
    blocks = {}
    for bid, cands in found.items():
        good = [c for c in cands
                if (sum(c[1][8:BLOCK]) & 0xFFFFFFFF) == struct.unpack('<I', c[1][4:8])[0]]
        blocks[bid] = (good or cands)[-1][1]
    return blocks


def index_pages(b):
    """yield (name, length, parts) for every page the bitmap flags as an index"""
    map_size = b[14]
    bitmap = b[15:15 + map_size]
    for i in range(1, BLOCK // PAGE):
        if not (bitmap[i // 8] >> (i % 8)) & 1:
            continue
        p = b[i * PAGE:(i + 1) * PAGE]
        crc, length, block_id, page_id, parts_size, element = \
            struct.unpack('<IIHBHI', p[:17])
        nlen = p[17]
        name = p[18:18 + nlen].split(b'\x00')[0].decode('latin1', 'replace')
        q = 18 + nlen
        parts = [struct.unpack('<HBB', p[q + 4 * k:q + 4 * k + 4])
                 for k in range(parts_size)]
        yield name, length, parts


def value(blocks, parts, length):
    out = b''
    for bid, s, e in parts:
        b = blocks.get(bid)
        if b is None:
            return None
        for pg in range(s, e + 1):
            out += b[pg * PAGE:(pg + 1) * PAGE]
    return out[:length]


# gw_wsm holds the base64 wifi SSID and passphrase, gw_ai the secKey and
# local_key. Never print those by default - a capture of this output is a
# credential leak. RAW=1 overrides when the values are actually needed.
SECRET = {'gw_wsm', 'gw_ai', 'ap_info_v2', 'gw_bi'}


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit("usage: kvread.py <dump.bin> [offset]")
    path = sys.argv[1]
    off = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x1f5000
    blocks = load(path, off)
    print(f'{path} @ {off:#x}: {len(blocks)} data blocks {sorted(blocks)}\n')
    for bid in sorted(blocks):
        for name, length, parts in index_pages(blocks[bid]):
            v = value(blocks, parts, length)
            if name in SECRET and not os.environ.get('RAW'):
                show = b'<redacted, RAW=1 to show>'
            else:
                show = v[:70] if v else b''
            print(f'  [{bid}] {name:<22} len={length:<6} {show!r}')
