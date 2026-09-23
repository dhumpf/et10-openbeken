#!/usr/bin/env python3
"""LAN OTA with a real fileHmac, using the account-derived secKey.

Finalize enforces:

    fileHmac = HMAC-SHA256(secKey, hexUPPER(sha256(image)))

Sending a plain sha256 as the fileHmac, which is the obvious mistake, means
finalize is never reached.

SAFETY: the start phase writes nothing. Data is only sent with --push, and the
oracle is the debug pad, not the reply:

    tuya_svc_upgrade.c  target file hmac: / sdk calc file hmac:
                        file hmac check success / file hmac check fail

    python3 tools/otaflash.py <ip> <image>            # start only
    python3 tools/otaflash.py <ip> <image> --push     # writes flash
"""
import hashlib
import hmac
import json
import os
import sys
import time

import tinytuya

IP = sys.argv[1]
FW = sys.argv[2]
PUSH = "--push" in sys.argv

devs = json.load(open("devices.json"))
# devs[0] was a silent wrong-plug footgun once a second device existed.
if "--device" in sys.argv:
    want = sys.argv[sys.argv.index("--device") + 1]
    hits = [d for d in devs if d["id"] == want or d.get("name") == want]
    if len(hits) != 1:
        sys.exit("--device %r matched %d devices" % (want, len(hits)))
    dev = hits[0]
elif len(devs) == 1:
    dev = devs[0]
else:
    sys.exit("%d devices in devices.json - pass --device <id|name>:\n  %s"
             % (len(devs), "\n  ".join("%s  %s" % (d["id"], d.get("name")) for d in devs)))
app = json.load(open("app-secrets.json"))[dev["id"]]
if app["localKey"] != dev["key"]:
    sys.exit("CONTROL FAILED: app localKey != cloud key. Stale extraction.")
local_key, sec_key = app["localKey"], app["secKey"]


def tag(v):
    return hashlib.sha256(v.encode()).hexdigest()[:12]


data = open(FW, "rb").read()
if data[:8] != b"MMM\x00PCZL" and os.environ.get("ALLOW_ANY_IMAGE") != "1":
    sys.exit("%s is not a PCZL container (magic %r).\n"
             "Build it with tools/pczlbuild.py. Writing a wrong image bricks the\n"
             "plug. Set ALLOW_ANY_IMAGE=1 only if you know exactly why."
             % (FW, data[:8]))
sha_upper = hashlib.sha256(data).hexdigest().upper()
file_hmac = hmac.new(sec_key.encode(), sha_upper.encode(), hashlib.sha256).hexdigest()

print("device   %s  localKey %s (== cloud)  secKey %s"
      % (dev.get("name"), tag(local_key), tag(sec_key)))
print("image    %s  %d bytes" % (FW, len(data)))
print("sha256   %s" % sha_upper.lower())
print("fileHmac HMAC-SHA256(secKey, hexUPPER(sha256)) = %s" % file_hmac)
print("mode     %s" % ("PUSH - THIS WRITES FLASH" if PUSH else "start only, no data sent"))

d = tinytuya.Device(dev["id"], IP, local_key, version=3.5)
d.set_socketTimeout(8)
d.set_socketPersistent(True)
st = d.status()
if isinstance(st, dict) and "Error" in st:
    sys.exit("session error: %s" % st)
# tinytuya keeps a version header that corrupts the 0x1a envelope; every key
# lookup then returns NULL and the device answers "lan ota json content error".
d.version_header = b""
print("session   established, version_header cleared")


def send(cmd, payload, wait=1.2):
    m = tinytuya.TuyaMessage(d.seqno, cmd, None, payload, 0, True,
                             getattr(tinytuya, "PREFIX_6699_VALUE", 0x6699), True)
    d.seqno += 1
    d.socket.sendall(d._encode_message(m))
    time.sleep(wait)
    d.socket.settimeout(6)
    try:
        raw = d.socket.recv(16384)
        mm = tinytuya.unpack_message(raw, hmac_key=d.local_key, no_retcode=False)
        return mm.cmd, mm.payload
    except Exception as e:
        return None, ("<%s>" % type(e).__name__).encode()


start = json.dumps({"otaChannel": 0, "otaVersion": "9.9.9", "fileHmac": file_hmac,
                    "isDiffOta": 0, "otaFileLen": len(data)},
                   separators=(",", ":")).encode()
cmd, pl = send(0x1a, start)
print("START -> cmd=%s payload=%r" % (cmd, pl[:200]))
if cmd is None:
    sys.exit("START got no reply from the device. Nothing was written.")
if b"error" in pl.lower() or b"fail" in pl.lower():
    sys.exit("START rejected by the device: %r\nNothing was written." % pl[:200])

if not PUSH:
    print("\nstart phase only. Nothing was written.")
    print("Read the pad for 'pre dev ug' to confirm the device accepted the start.")
    sys.exit(0)

offset = 0
n = 0
while offset < len(data):
    chunk = data[offset:offset + 1024]
    cmd, pl = send(0x1b, chunk, wait=0.05)
    n += 1
    if n % 100 == 0 or offset + 1024 >= len(data):
        print("  pushed %d/%d bytes (%d chunks) last reply cmd=%s %r"
              % (offset + len(chunk), len(data), n, cmd, pl[:80]))
    offset += len(chunk)
print("\nall %d bytes pushed. Read the pad for the hmac verdict." % len(data))
