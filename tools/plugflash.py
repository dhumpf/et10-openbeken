"""ET10 fleet installer: stock Tuya plug -> OpenBeken, over the network.

    python3 tools/plugflash.py list
    python3 tools/plugflash.py payload <OpenBK7238_QIO_x.bin> <out.bin>
    python3 tools/plugflash.py plan   <device> <ip> <payload.bin>
    python3 tools/plugflash.py flash  <device> <ip> <payload.bin> --push
                                      [--uart-ready | --no-uart]
                                      [--assume-stock]
                                      [--src-crc 0x...]
    python3 tools/plugflash.py adopt  --ssid S --pass P
    python3 tools/plugflash.py recon  <ip> [outdir]
    python3 tools/plugflash.py rf     <ip> [--restore --push]

<device> matches a devices.json entry by id, by exact name, or by unique name
substring. An ambiguous match is an error, never a silent pick.

WHAT MUST BE TRUE BEFORE `flash`
 1. The plug is paired to your Tuya account. Fill the two config files so
 devices.json and app-secrets.json carry its id, localKey and secKey.
 `list` shows which devices are missing which half.
 2. The payload is a DE-INTERLEAVED app-partition image. prepare_obk() makes one
 from an OpenBeken QIO release.
 3. You know the target's src_crc32. The bootloader compares it against the crc
 over the RUNNING app, 506816 bytes de-interleaved. For the stock build that
 is 0x4E574BF5 and it is the same on every plug running that build, so
 no pad is needed - but confirm the target's firmware version first. A
 mismatch is rejected at the header gate, before any write.
 4. You declare the recovery you actually have: --uart-ready (pads wired, image
 staged) or --no-uart (sealed, unrecoverable, needs a typed confirmation).
 A failed apply overwrites the running firmware and retries forever without
 self-recovering. A recovery FILE on disk proves nothing about pad
 access, which is why this is declared and not inferred.

WHAT `flash` DOES NOT DO
 It does not configure the plug. The new firmware has no credentials and comes
 up as its own AP; run `adopt` next. Split because the flash is the irreversible
 half and the adopt is retryable.

THE MAC CHANGES. OpenBK7238 reads RF at 0x1E0000, stock Tuya wrote it at
0x1E3000, so after the install the plug runs on OpenBeken's built-in RF template
on the built-in template MAC, which is the same on every ET10. The AP name
follows that MAC, so `adopt`
SCANS for it and never computes it. The factory TLV survives at 0x1E3000 and
`rf` reads it back.
"""
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

RECOVERY = os.environ.get("STOCK_BACKUP", "stock-backup.bin")
APP_PART_START = 0x11000
APP_PART_END = 0x12C000     # next partition is 12C000_download
PAYLOAD_SANE = (700000, 800000)
RF_STOCK = 0x1E3000          # where Tuya wrote the RF TLV
RF_OBK = 0x1E0000            # where OpenBK7238 looks for it
RF_LEN = 0x1000
KV_START, KV_LEN = 0x1F5000, 0xB000
# 0x4E574BF5 == crc32(de-interleaved stock app[:506816]), brute-forced from
# the factory dump. It is a property of the FIRMWARE IMAGE, not of a device, so it
# holds for any plug running the same stock build. 506816 is fixed, not our header's
# src_length - crc over 748896 bytes is 0x41123052 and would have failed in.
STOCK_SRC_CRC = 0x4E574BF5
STOCK_SRC_LEN = 506816
# src_crc is a property of the IMAGE, not the device, so the stock value
# holds for any plug on the same build. Add ids here only to override.
KNOWN_SRC_CRC = {}
FLASH_LEN = 0x200000


# ---------------------------------------------------------------- account


def load_account():
    devs = json.load(open(os.path.join(ROOT, "devices.json")))
    app = json.load(open(os.path.join(ROOT, "app-secrets.json")))
    return devs, app


def match_device(devs, want):
    """Match one device by id, exact name, or unique name substring.
    Ambiguity is fatal - picking [0] is how you talk to the wrong plug."""
    hits = [d for d in devs if d["id"] == want or d.get("name") == want]
    if not hits:
        low = want.lower()
        hits = [d for d in devs if low in (d.get("name") or "").lower()]
    if not hits:
        sys.exit("no device matches %r. Run `list`." % want)
    if len(hits) > 1:
        sys.exit("%r matches %d devices: %s"
                 % (want, len(hits), ", ".join(repr(d.get("name")) for d in hits)))
    return hits[0]


def resolve(devs, app, want):
    """Match one device and return it with its keys."""
    dev = match_device(devs, want)
    if dev["id"] not in app:
        sys.exit("%s has no app-secrets entry. Add its localKey and secKey."
                 % dev.get("name"))
    a = app[dev["id"]]
    if a["localKey"] != dev["key"]:
        sys.exit("CONTROL FAILED: app localKey != cloud key for %s. The two files disagree."
                 % dev.get("name"))
    return dev, a["localKey"], a["secKey"]


def cmd_list():
    devs, app = load_account()
    print("%-16s %-24s %-18s %s" % ("name", "id", "factory mac", "secrets"))
    for d in devs:
        a = app.get(d["id"])
        if not a:
            state = "MISSING - no app-secrets entry"
        elif a["localKey"] != d["key"]:
            state = "STALE - localKey != cloud key"
        else:
            state = "ok (localKey + secKey)"
        print("%-16s %-24s %-18s %s"
              % (d.get("name"), d["id"], d.get("mac"), state))
    print("\n%d device(s). A virgin plug appears here only after it is paired." % len(devs))


# ---------------------------------------------------------------- payload


def prepare_obk(qio_path, out_path):
    """OpenBeken QIO release -> the de-interleaved app image the OTA path takes.

 Slice at the APP PARTITION end, not EOF. A QIO carries OBK's own data past
 0x12C000; trimming trailing 0xff from EOF then keeps it and yields 1114112
 bytes instead of ~749k, overflowing the partition the bootloader writes."""
    from logpatch import decrc
    d = open(qio_path, "rb").read()
    plain = decrc(d[APP_PART_START:APP_PART_END], 0)
    end = len(plain)
    while end > 0 and plain[end - 1] == 0xFF:
        end -= 1
    payload = plain[:((end + 31) // 32) * 32]
    if not PAYLOAD_SANE[0] <= len(payload) <= PAYLOAD_SANE[1]:
        sys.exit("payload is %d bytes, outside the proven %d-%d band (a correct\n"
                 "slice is 748896). Wrong slice or wrong QIO - do not push this."
                 % (len(payload), PAYLOAD_SANE[0], PAYLOAD_SANE[1]))
    open(out_path, "wb").write(payload)
    return payload


def build_container(payload_path, src_crc):
    out = payload_path.replace(".bin", "") + ".pczl.bin"
    env = dict(os.environ, SRC_CRC32=hex(src_crc))
    r = subprocess.run([sys.executable, os.path.join(HERE, "pczlbuild.py"),
                        payload_path, out], capture_output=True, text=True,
                       cwd=ROOT, env=env)
    sys.stdout.write(r.stdout)
    if r.returncode:
        sys.exit(r.stderr or "container build failed")
    return out


# ---------------------------------------------------------------- net


def http(url, timeout=10, limit=400, binary=False):
    try:
        b = urllib.request.urlopen(url, timeout=timeout).read(limit if not binary else None)
        return b if binary else b.decode("latin1", "replace")
    except Exception as e:
        return None if binary else "<%s>" % type(e).__name__


def obk_info(ip):
    # 400 is the http() default and truncates /api/info into invalid JSON,
    # which silently disarms every caller that gates on a field.
    t = http("http://%s/api/info" % ip, timeout=5, limit=8000)
    try:
        return json.loads(t)
    except Exception:
        return None


def flash_read(ip, start, length, timeout=180):
    """GET /api/flash/<start>-<LENGTH>, hex, both. Not start-end."""
    if start < 0 or start + length > FLASH_LEN:
        sys.exit("read 0x%X+0x%X is outside the 2 MiB device" % (start, length))
    b = http("http://%s/api/flash/%X-%X" % (ip, start, length),
             timeout=timeout, binary=True)
    if b is None or len(b) != length:
        sys.exit("flash read returned %s bytes, wanted %d"
                 % ("no" if b is None else len(b), length))
    return b


def tuya_session(dev, local_key, ip):
    """Positive control on identity: this key only talks to this plug."""
    import tinytuya
    d = tinytuya.Device(dev["id"], ip, local_key, version=3.5)
    d.set_socketTimeout(8)
    d.set_socketPersistent(True)
    st = d.status()
    if isinstance(st, dict) and "Error" in st:
        sys.exit("IDENTITY FAILED: %s did not answer as %s at %s (%s).\n"
                 "Wrong IP, wrong device, or a stale localKey. Nothing was sent."
                 % (ip, dev.get("name"), ip, st.get("Error")))
    return d, st


# ---------------------------------------------------------------- flash


def cmd_plan(args, push=False, src_crc=None, assume_stock=False):
    if len(args) < 3:
        sys.exit("plan <device> <ip> <payload.bin>")
    want, ip, payload_path = args[0], args[1], args[2]

 # refuse an already-built container. Feeding *.pczl.bin back in wraps a
 # second PCZL header round the first; the header validates, the bootloader
 # writes, and the app partition ends up holding a container instead of ARM
 # code. That is how a sealed plug gets bricked.
    with open(payload_path, "rb") as _fh:
        _head = _fh.read(16)
    if b"PCZL" in _head:
        sys.exit("REFUSING: %s is already a PCZL container (magic %s at +4).\n"
                 "Pass the RAW OpenBeken app instead, e.g. obk-app-<ver>.bin.\n"
                 "Wrapping a container in a container writes non-code to the app\n"
                 "partition and the plug will not boot."
                 % (os.path.basename(payload_path), _head[4:8].decode("ascii", "replace")))

    devs, app = load_account()
    dev, local_key, sec_key = resolve(devs, app, want)

    origin = "supplied with --src-crc"
    if src_crc is None and dev["id"] in KNOWN_SRC_CRC:
        src_crc, origin = KNOWN_SRC_CRC[dev["id"]], "recorded for this device"
    if src_crc is None and assume_stock:
        src_crc, origin = STOCK_SRC_CRC, "stock-image value, assumed (--assume-stock)"
    if src_crc is None:
        sys.exit("NO src_crc32 FOR %s.\n"
                 "The bootloader gates on the crc it computes over the RUNNING app,\n"
                 "%d bytes de-interleaved. For the stock build that is 0x%08X and it\n"
                 "is the same on every plug carrying that build - but this unit's\n"
                 "firmware version has not been confirmed to match.\n"
                 "  --assume-stock   proceed on the stock value\n"
                 "  --src-crc 0x..   use a value you read off the pad"
                 % (dev.get("name"), STOCK_SRC_LEN, STOCK_SRC_CRC))
    print("src_crc32 0x%08X  (%s)" % (src_crc, origin))
    if src_crc == STOCK_SRC_CRC and dev["id"] not in KNOWN_SRC_CRC:
        print("          holds only if this plug runs the same stock build as the")
        print("          reference unit. A different Eightree build = different crc =")
        print("          the bootloader rejects the header (it does not write).")

    print("device    %s  %s" % (dev.get("name"), dev["id"]))
    print("factory   mac %s  sn %s" % (dev.get("mac"), dev.get("sn")))
    print("target    %s" % ip)
    print("payload   %s (%d bytes)" % (payload_path, os.path.getsize(payload_path)))

    already = obk_info(ip)
    if already:
        sys.exit("REFUSING: %s already runs OpenBeken (%s). Nothing to install."
                 % (ip, already.get("build")))

    print("\nidentity check")
    d, st = tuya_session(dev, local_key, ip)
    print("  ok, plug answered as %s: %r" % (dev.get("name"), st))
    try:
        d.close()
    except Exception:
        pass

    out = build_container(payload_path, src_crc)

    if not push:
        print("\ndry run. Container built, nothing sent. Add --push to install.")
        return None
    return dev, out


def cmd_flash(args):
    push = "--push" in args
    no_uart = "--no-uart" in args
    src_crc = None
    if "--src-crc" in args:
        src_crc = int(args[args.index("--src-crc") + 1], 0)
    args = [a for a in args if not a.startswith("--")]
    if src_crc is not None and args and args[-1] == hex(src_crc):
        args = args[:-1]

 # the old guard tested os.path.exists(RECOVERY), so on a sealed unit it
 # passed vacuously - the image is on disk from bench work, the pads are not.
    uart_ready = "--uart-ready" in sys.argv
    if push and not (uart_ready or no_uart):
        sys.exit("REFUSING: say which recovery you have.\n"
                 "  --uart-ready   pads wired, %s staged, adapter free\n"
                 "  --no-uart      sealed unit, accept an unrecoverable push\n"
                 "A failed apply overwrites the running firmware and retries forever.\n"
                 "The presence of a recovery FILE proves nothing about pad\n"
                 "access, which is why this is no longer inferred." % RECOVERY)
    if push and uart_ready and not os.path.exists(os.path.join(ROOT, RECOVERY)):
        sys.exit("REFUSING: --uart-ready but %s is not on disk." % RECOVERY)
    if push and no_uart:
        print("!! NO UART RECOVERY. A failed apply bricks this plug permanently.")
        print("!! There is no rescue path on a sealed unit: the bootloader retries")
        print("!! the broken image forever and never opens a download window.")
        if input("   type the device name to continue: ").strip() != args[0]:
            sys.exit("aborted.")

    got = cmd_plan(args, push=push, src_crc=src_crc,
                   assume_stock="--assume-stock" in sys.argv)
    if not got:
        return
    dev, container = got

    if uart_ready:
        print("\npushing (the pad is the oracle - watch for compression_run: 0)")
    else:
 # A sealed unit has no pads. The only oracle is the network: the plug
 # goes dark while the bootloader decompresses, then returns as an AP.
        print("\npushing (no pad on a sealed unit: the plug goes dark while the")
        print("bootloader decompresses, then raises its own AP. Do NOT power-cycle")
        print("it while it is dark. Watch the DHCP leases, not a serial console.)")
    r = subprocess.run([sys.executable, os.path.join(HERE, "otaflash.py"),
                        args[1], container, "--push", "--device", dev["id"]],
                       capture_output=True, text=True, cwd=ROOT)
    print(r.stdout.strip().splitlines()[-1] if r.stdout else r.stderr)
    if r.returncode != 0:
        sys.exit("\nPUSH FAILED (otaflash exit %d). Do NOT power-cycle the plug.\n"
                 "Full output:\n%s\n%s" % (r.returncode, r.stdout, r.stderr))
    print("\nnext: restore the factory MAC from the AP, then")
    print("      `adopt --ssid ... --pass ...` once the AP appears (~90 s).")


# ---------------------------------------------------------------- adopt


def current_ssid(iface="en0"):
    """networksetup -getairportnetwork answers "not associated" on this macOS even
 while the link is up and carrying DHCP. ipconfig still reports it."""
    out = subprocess.run(["ipconfig", "getsummary", iface],
                         capture_output=True, text=True).stdout
    m = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M)
    if m:
        return m.group(1).strip()
    m = re.search(r"Current Wi-?Fi Network:\s*(.+)$", net("-getairportnetwork", iface), re.M)
    return m.group(1).strip() if m else None


def on_ap():
    """Already sitting on a freshly-flashed plug's AP?

 SSID-based detection is unreliable: newer macOS refuses it to networksetup,
 and some environments redact it from command output entirely. The AP's own
 192.168.4.1 answering /api/info cannot be redacted or withheld."""
    return obk_info("192.168.4.1")


def scan_aps(pattern="OpenBK"):
    """macOS wifi scan, PLUS the current association.

 system_profiler lists "Other Local Wi-Fi Networks" - it excludes the
 network this Mac is joined to. Scanning alone returned a confident null for
 eight minutes while the Mac was sitting on the very AP being looked for."""
    out = subprocess.run(["system_profiler", "SPAirPortDataType"],
                         capture_output=True, text=True).stdout
    names = set(n.strip() for n in re.findall(r"^\s{12}([^\s:][^:]*):\s*$", out, re.M))
    joined = current_ssid()
    if joined:
        names.add(joined)
    return sorted(n for n in names if pattern in n)


def wifi_from_dump(dump, off=KV_START):
    """The plug's own stored credentials, decoded in-process and never printed.

 gw_wsm stores ssid and passwd BASE64 when wfb64 is set - the trap. This
 returns the decoded pair; callers must not log it."""
    import kvread
    blocks = kvread.load(dump, off)
    for bid in sorted(blocks):
        for name, length, parts in kvread.index_pages(blocks[bid]):
            if name != "gw_wsm":
                continue
            cfg = json.loads(kvread.value(blocks, parts, length)
                             .decode("latin1").rstrip("\x00"))
            ssid, pw = cfg["ssid"], cfg["passwd"]
            if cfg.get("wfb64"):
                ssid = base64.b64decode(ssid).decode()
                pw = base64.b64decode(pw).decode()
            return ssid, pw
    sys.exit("no gw_wsm in %s" % dump)


def net(*args):
    r = subprocess.run(["networksetup"] + list(args), capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()


WANT_PINS = {8: (1, 1), 9: (3, 1), 10: (9, 0)}     # pin -> (role, channel)


def verify_pins(ip):
    """Ask the device what its pins ARE. The cfg_pins reply is a full HTML page
 and http() truncates it, so matching on the reply text is a false negative
 waiting to happen."""
    try:
        d = json.loads(http("http://%s/api/pins" % ip, limit=8000))
        roles, chans = d["roles"], d["channels"]
    except Exception as e:
        return False, "unreadable: %s" % type(e).__name__
    try:
        got = {p: (roles[p], chans[p]) for p in WANT_PINS}
    except (IndexError, KeyError, TypeError) as e:
        return False, "pin array shorter than expected: %s" % type(e).__name__
    names = d.get("rolenames", [])
    desc = " ".join("P%d=%s/ch%d" % (p, names[got[p][0]] if got[p][0] < len(names)
                                     else got[p][0], got[p][1]) for p in sorted(got))
    return got == WANT_PINS, desc


def warn_shared_ap():
    print("NOTE      every freshly flashed ET10 raises the SAME AP name until its\n"
          "          MAC is restored, so the name cannot tell two plugs apart.\n"
          "          Adopt one at a time, with only one plug in AP mode.")


def require_lan_prefix():
    if not os.environ.get("LAN_PREFIX"):
        sys.exit("set LAN_PREFIX to your subnet prefix, trailing dot included")


def cmd_adopt(args):
    require_lan_prefix()
    ssid = pw = ap = from_dump = None
    iface = "en0"
    rest = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--ssid":
            ssid = args[i + 1]; i += 2
        elif a == "--pass":
            pw = args[i + 1]; i += 2
        elif a == "--ap":
            ap = args[i + 1]; i += 2
        elif a == "--iface":
            iface = args[i + 1]; i += 2
        elif a == "--from-dump":
            from_dump = args[i + 1]; i += 2
        else:
            rest.append(a); i += 1
    dev = None
    if rest:
        devs = json.load(open(os.path.join(ROOT, "devices.json")))
        dev = match_device(devs, rest[0])
        print("device    %s  factory mac %s" % (dev.get("name"), dev.get("mac") or "unknown"))
    else:
        print("device    none given. The plug's identity will NOT be checked before\n"
              "          your wifi credentials are written. Pass <device> to check.")
    ssid = ssid or os.environ.get("WIFI_SSID")
    pw = pw or os.environ.get("WIFI_PASS")
    if (not ssid or not pw) and from_dump:
        ssid, pw = wifi_from_dump(from_dump)
        print("wifi      from %s gw_wsm, decoded in-process (never printed)" % from_dump)
    if not ssid or not pw:
        sys.exit("adopt <device> --ssid S --pass P   (or WIFI_SSID / WIFI_PASS,\n"
                 "or --from-dump <flash.bin> to decode gw_wsm in-process)\n"
                 "These are YOUR network's credentials. --from-dump handles the\n"
                 "wfb64 base64 flag, and prints\n"
                 "nothing - the values never reach stdout or a transcript.")

    here = on_ap()
    if here and not ap:
        print("AP        already joined, 192.168.4.1 answers (%s)" % here.get("shortName"))
        ap = None                       # nothing to join, skip networksetup
    elif not ap:
        found = scan_aps()
        if not found:
            sys.exit("no OpenBK* AP in range. If the plug has bad credentials stored\n"
                     "it retries forever: power cycle 6x for 2-3 s each to trip safe\n"
                     "mode, then rerun. Or pass --ap explicitly.")
        if len(found) > 1:
            sys.exit("%d OpenBK APs in range: %s\nPick one with --ap." % (len(found), found))
        ap = found[0]
        warn_shared_ap()
    if ap:
        print("AP        %s" % ap)
        warn_shared_ap()
        out = net("-setairportnetwork", iface, ap)
        if "could not find" in out.lower():
            sys.exit("could not join %s: %s" % (ap, out))
        time.sleep(14)
        if not on_ap():
            sys.exit("joined %s but 192.168.4.1 does not answer." % ap)

 # Pins BEFORE wifi: saving wifi reboots immediately and loses the pin write.
 # P8 relay ch1, P9 button ch1, P10 wifi LED active-low, from user_param_key.
    http("http://192.168.4.1/cfg_pins?8=1&r8=1&9=3&r9=1&10=9&r10=0")
    time.sleep(2)
    ok, got = verify_pins("192.168.4.1")
    print("pins      %s  %s" % ("ok" if ok else "WRONG", got))
    if not ok:
        sys.exit("pins did not take. Not saving wifi - the plug would reboot unconfigured.")

    q = urllib.parse.urlencode({"ssid": ssid, "pass": pw})
    here = obk_info("192.168.4.1")
    if dev and dev.get("mac"):
        if not here or not here.get("mac"):
            sys.exit("cannot read /api/info from the AP, so the plug's identity\n"
                     "cannot be confirmed. Refusing to write your wifi credentials.")
        if here["mac"].replace(":", "").lower() != dev["mac"].replace(":", "").lower():
            sys.exit("WRONG PLUG: the AP reports mac %s, %s is %s.\n"
                     "Refusing to write your wifi credentials to it."
                     % (here["mac"], dev.get("name"), dev["mac"]))
    r = http("http://192.168.4.1/cfg_wifi_set?%s" % q)
    print("wifi      %s" % ("saving" if r and "Saving" in r else "NO RESPONSE: %s" % r))
    time.sleep(6)
    print("rejoin    run this yourself, the passphrase is kept out of argv:")
    print("          networksetup -setairportnetwork %s %s <passphrase>" % (iface, ssid))

    print("\nlooking for it on the LAN")
    ip, info = find_on_lan()
    print("found at %s\n%s" % (ip, info) if ip else
          "not seen yet. arp -an and try `recon <ip>` once it appears.")


def find_on_lan(prefix=None, tries=12):
    prefix = prefix or os.environ.get("LAN_PREFIX")
    if not prefix:
        sys.exit("set LAN_PREFIX to your subnet prefix, trailing dot included")
    for _ in range(tries):
        arp = subprocess.run(["arp", "-an"], capture_output=True, text=True).stdout
        for ip in sorted(set(re.findall(re.escape(prefix) + r"\d+", arp))):
            info = http("http://%s/api/info" % ip, timeout=3)
            if info and ("BK72" in info or "obk" in info.lower()):
                return ip, info
        time.sleep(10)
    return None, None


# ---------------------------------------------------------------- recon


def cmd_recon(args):
    if not args:
        sys.exit("recon <ip> [outdir]")
    ip = args[0]
    outdir = args[1] if len(args) > 1 else ROOT
    info = obk_info(ip)
    if not info:
        sys.exit("%s is not answering /api/info. This needs OpenBeken already on it." % ip)
    print("build     %s" % info.get("build"))
    print("mac       %s (OpenBeken's, not the factory one - see rf)" % info.get("mac"))

    stamp = time.strftime("%Y-%m-%d")
    full = os.path.join(outdir, "et10-%s-full-%s.bin" % (ip.split(".")[-1], stamp))
    t0 = time.time()
    open(full, "wb").write(flash_read(ip, 0, FLASH_LEN, timeout=300))
    print("dump      %s (2 MiB in %.1f s)" % (full, time.time() - t0))

    r = subprocess.run([sys.executable, os.path.join(HERE, "kvread.py"), full, hex(KV_START)],
                       capture_output=True, text=True, cwd=ROOT)
    sys.stdout.write(r.stdout or r.stderr)
    print("\n(kvread redacts gw_bi/gw_wsm/gw_ai/ap_info_v2. RAW=1 shows them and is a "
          "credential leak into your scrollback.)")


# ---------------------------------------------------------------- rf


def cmd_rf(args):
    if not args:
        sys.exit("rf <ip> [--restore --push]")
    ip = args[0]
    restore = "--restore" in args
    push = "--push" in args

    info = obk_info(ip)
    if not info:
        sys.exit("%s is not answering /api/info." % ip)

    stock = flash_read(ip, RF_STOCK, RF_LEN, timeout=60)
    obk = flash_read(ip, RF_OBK, RF_LEN, timeout=60)

    def describe(b, where):
        if b[:4] != b"TLV\x00":
            return "%s  no TLV magic (%s)" % (where, b[:4].hex())
 # tag(4) + len(4) + value. Tag 0x11111100 is a header: its length covers
 # the entries that follow, so it carries no value of its own.
        mac, i = None, 8
        while i + 8 <= len(b):
            tag, ln = b[i:i + 4], int.from_bytes(b[i + 4:i + 8], "little")
            if tag[1:] != b"\x11\x11\x11" or ln > len(b):
                break
            if tag == b"\x00\x11\x11\x11":
                i += 8
                continue
            if tag == b"\x02\x11\x11\x11" and ln == 6:
                mac = ":".join("%02x" % c for c in b[i + 8:i + 14])
                break
            i += 8 + ln
        return "%s  TLV len 0x%x  mac %s" % (where, int.from_bytes(b[4:8], "little"), mac)

    print("0x%06X  %s" % (RF_STOCK, describe(stock, "stock  ")))
    print("0x%06X  %s" % (RF_OBK, describe(obk, "obk    ")))
    print("running   %s" % info.get("mac"))

    out = os.path.join(ROOT, "rf-%s-factory.bin" % ip.split(".")[-1])
    open(out, "wb").write(stock)
    print("saved     %s" % out)

    if not restore:
        return
    if stock[:4] != b"TLV\x00":
        sys.exit("no factory TLV at 0x%X - nothing safe to restore." % RF_STOCK)
    print("\nrestore writes the factory TLV to 0x%06X so OpenBeken finds it." % RF_OBK)
    print("Readback is compared after the write; a mismatch is reported.")
    print("POST /api/flash/<addr> is guarded only by")
    print("startaddr >= START_ADR_OF_BK_PARTITION_OTA and then writes to end of")
    print("flash. A wrong offset here is unrecoverable without UART.")
    if not push:
        print("\ndry run. Add --push to write.")
        return
    if input("type RESTORE to write: ").strip() != "RESTORE":
        sys.exit("aborted.")
    req = urllib.request.Request("http://%s/api/flash/%X" % (ip, RF_OBK),
                                 data=stock, method="POST")
    print("reply     %r" % urllib.request.urlopen(req, timeout=60).read(200))
    time.sleep(3)
    back = flash_read(ip, RF_OBK, RF_LEN, timeout=60)
    print("readback  %s" % ("MATCHES" if back == stock else "DIFFERS - do not reboot, investigate"))


# ---------------------------------------------------------------- main


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "list":
        cmd_list()
    elif cmd == "payload":
        if len(args) < 2:
            sys.exit("payload <qio.bin> <out.bin>")
        p = prepare_obk(args[0], args[1])
        print("%s  %d bytes, de-interleaved app partition" % (args[1], len(p)))
    elif cmd == "plan":
        crc = int(args[args.index("--src-crc") + 1], 0) if "--src-crc" in args else None
        pos = [a for a in args if not a.startswith("--")]
        if crc is not None and pos and pos[-1] == hex(crc):
            pos = pos[:-1]
        cmd_plan(pos, push=False, src_crc=crc,
                 assume_stock="--assume-stock" in args)
    elif cmd == "flash":
        cmd_flash(args)
    elif cmd == "adopt":
        cmd_adopt(args)
    elif cmd == "recon":
        cmd_recon(args)
    elif cmd == "rf":
        cmd_rf(args)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
