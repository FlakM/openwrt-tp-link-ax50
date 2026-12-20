#!/usr/bin/env python3
"""Read and update the AX50 redundant U-Boot environment over SSH.

  ubootenv.py show [VAR...]
  ubootenv.py set KEY=VALUE [KEY=VALUE...]   (empty VALUE deletes; @VAR@ expands to the current value of VAR)

ROUTER_SSH overrides the ssh command (default: ssh -o BatchMode=yes root@192.168.0.1).
Both copies (mtd ubootconfigA/B) are rewritten and read back; U-Boot picks the higher flags byte.
"""
import os
import shlex
import struct
import subprocess
import sys
import zlib

ENV_SIZE = 0x4000
PART_SIZE = 0x40000
FALLBACK = "run boot_slotb"
ONESHOT = f"setenv bootcmd {FALLBACK}; saveenv"
ALLOWED_BOOTCMD = (FALLBACK, "run oneshot; run boot_slotc", "run oneshot; run boot_test")
SSH = shlex.split(os.environ.get("ROUTER_SSH", "ssh -o BatchMode=yes root@192.168.0.1"))


def ssh(cmd, data=None):
    for _ in range(3):
        r = subprocess.run(SSH + [cmd], input=data, capture_output=True)
        if r.returncode != 255:
            return r
    sys.exit(f"ssh failed: {r.stderr.decode(errors='replace')}")


def read_copy(name):
    return ssh(f"dd if=/dev/$(grep '\"{name}\"' /proc/mtd | cut -d: -f1) bs=65536 count=4 2>/dev/null").stdout


def parse(raw):
    if len(raw) < ENV_SIZE:
        return None
    crc, flags = struct.unpack(">IB", raw[:5])
    body = raw[5:ENV_SIZE]
    if crc != zlib.crc32(body) & 0xFFFFFFFF:
        return None
    env = {}
    for entry in body.split(b"\x00"):
        if not entry:
            break
        k, _, v = entry.decode("latin1").partition("=")
        env[k] = v
    return flags, env


def build(env, flags):
    payload = b"\x00".join(f"{k}={v}".encode("latin1") for k, v in env.items()) + b"\x00\x00"
    if len(payload) > ENV_SIZE - 5:
        sys.exit("environment too large")
    body = payload.ljust(ENV_SIZE - 5, b"\x00")
    block = struct.pack(">IB", zlib.crc32(body) & 0xFFFFFFFF, flags & 0xFF) + body
    return block.ljust(PART_SIZE, b"\xff")


def newest():
    best = None
    for name in ("ubootconfigA", "ubootconfigB"):
        p = parse(read_copy(name))
        if p and (best is None or 0 < ((p[0] - best[0]) & 0xFF) < 128):
            best = p
    if best is None:
        sys.exit("no valid environment copy")
    return best


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("show", "set"):
        sys.exit(__doc__)
    flags, env = newest()
    if sys.argv[1] == "show":
        for k in sys.argv[2:] or sorted(env):
            print(f"{k}={env.get(k, '')}")
        return
    new = dict(env)
    for arg in sys.argv[2:]:
        k, sep, v = arg.partition("=")
        if not sep:
            sys.exit(f"bad assignment: {arg}")
        for ref in env:
            v = v.replace(f"@{ref}@", env[ref])
        if v:
            new[k] = v
        else:
            new.pop(k, None)
    if new["bootcmd"] not in ALLOWED_BOOTCMD:
        sys.exit(f"refusing bootcmd: {new['bootcmd']}")
    if "oneshot" in new["bootcmd"] and new.get("oneshot") != ONESHOT:
        sys.exit("oneshot must be: " + ONESHOT)
    if "boot_slotb" not in new or "slotb_args" not in new:
        sys.exit("fallback slot B definition missing")
    for name, f in (("ubootconfigB", flags + 1), ("ubootconfigA", flags + 2)):
        blob = build(new, f)
        ssh(f"cat > /tmp/e.bin && mtd write /tmp/e.bin {name} >/dev/null 2>&1; rm -f /tmp/e.bin", blob)
        if read_copy(name) != blob:
            sys.exit(f"read-back of {name} failed; the other copy is still valid")
    print(f"env written (flags {flags:#x} -> {(flags + 2) & 0xFF:#x}), bootcmd={new['bootcmd']}")


if __name__ == "__main__":
    main()
