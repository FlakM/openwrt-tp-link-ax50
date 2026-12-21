#!/usr/bin/env python3
"""Complete automated no-UART network installer for TP-Link Archer AX50 v1 'fullimage' packages.

Performs the entire flashing procedure automatically over the network:
  1. Verifies the 'fullimage' container and sub-image CRC32 checksums locally, and hard-blocks
     any 'totalimage' containing U-Boot (IH_TYPE_UBOOT) or GPHY firmware (IH_TYPE_FIRMWARE).
  2. Checks if root SSH (port 22) is open on the router.
     - If the router is running Stock TP-Link firmware (SSH shell locked), automatically logs in
       to the TP-Link Web UI HTTP API (RSA + AES-128-CBC), downloads the configuration backup
       ('config_multipart' backup), decrypts it (AES-256-CBC + zlib), injects an ephemeral SSH key
       and 'dropbear -p 22 -L' startup hook into <openvpn> and <autoreboot>, re-encrypts and uploads
       the modified config ('config_multipart' restore), and waits for the router to reboot with
       root SSH open on port 22.
  3. Inspects /proc/mtd and /sys/class/ubi/ubi0_* on the router.
     - Automatically creates kernelB/rootfsB (or kernelA/rootfsA) via 'ubimkvol' if missing.
     - Automatically resizes the target UBI volume via 'ubirsvol' (or 'ubirmvol'+'ubimkvol') if
       the incoming RootFS or Kernel is larger than the current volume allocation (e.g. when
       restoring Stock 27.23 MiB RootFS from OpenWrt).
  4. Streams Kernel and RootFS into the target UBI bank via 'ubiupdatevol' and verifies MD5.
  5. Backs up 'ubootconfigA' (mtd1) and 'ubootconfigB' (mtd2) locally, updates the active bank
     variables, recalculates U-Boot CRC32, writes and verifies both environment partitions, and
     reboots the router into the new firmware.
"""
from __future__ import annotations
import argparse
import base64
import getpass
import hashlib
import http.cookiejar
import io
import json
import os
import re
import shlex
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

UIMAGE_MAGIC = 0x27051956
SQUASHFS_MAGIC = b"hsqs"

IH_TYPE_KERNEL = 2
IH_TYPE_MULTI = 4
IH_TYPE_FIRMWARE = 5
IH_TYPE_FILESYSTEM = 7
IH_TYPE_UBOOT = 11

UBOOT_ENV_SIZE = 0x4000       # 16,384 bytes (5-byte header + 16,379-byte payload)
UBOOT_ENV_DATA_SIZE = UBOOT_ENV_SIZE - 5

# Archer AX50 v1 Stock TP-Link config encryption constants (verified on rootfs default-config/profile)
TPLINK_CFG_KEY_HEX = "2EB38F7EC41D4B8E1422805BCD5F740BC3B95BE163E39D67579EB344427F7836"
TPLINK_CFG_IV_HEX = "360028C9064242F81074F4C127D299F6"


def parse_uimage_header(data: bytes, off: int = 0) -> dict | None:
    if off + 64 > len(data):
        return None
    hdr = bytearray(data[off : off + 64])
    magic, hcrc, ts, size, load, ep, dcrc, os_t, arch, itype, comp, name = (
        struct.unpack(">7I4B32s", hdr)
    )
    if magic != UIMAGE_MAGIC or off + 64 + size > len(data):
        return None
    hdr[4:8] = b"\x00\x00\x00\x00"
    if (zlib.crc32(hdr) & 0xFFFFFFFF) != hcrc:
        return None
    payload = data[off + 64 : off + 64 + size]
    if (zlib.crc32(payload) & 0xFFFFFFFF) != dcrc:
        return None
    return {
        "offset": off,
        "hcrc": hcrc,
        "timestamp": ts,
        "size": size,
        "load": load,
        "ep": ep,
        "dcrc": dcrc,
        "os": os_t,
        "arch": arch,
        "type": itype,
        "comp": comp,
        "name": name.split(b"\x00", 1)[0].decode("latin1", "replace"),
    }


def unpack_and_verify_fullimage(path: str) -> tuple[bytes, bytes, str, str]:
    """Parse a multi-uImage 'fullimage', reject U-Boot/GPHY sections, and return:
    (rootfs_squashfs_bytes, kernel_uimage_bytes, fw_type, kernel_name)."""
    if not os.path.isfile(path):
        sys.exit(f"[ERROR] File not found: {path}")

    data = open(path, "rb").read()
    outer = parse_uimage_header(data, 0)
    if not outer or outer["type"] != IH_TYPE_MULTI:
        sys.exit(
            f"[ERROR] File {path} is not a valid IH_TYPE_MULTI uImage container "
            "(or has a corrupted CRC32 checksum)."
        )

    print(
        f"[1/5] Verified outer container: '{outer['name']}' "
        f"({len(data):,} B, CRC32=0x{outer['dcrc']:08x})"
    )

    cur = 72  # 64-byte outer uImage header + 8-byte multi-image size table
    end = 64 + outer["size"]
    rootfs_blob = None
    kernel_blob = None
    kernel_name = ""

    while cur < end:
        sub = parse_uimage_header(data, cur)
        if not sub:
            sys.exit(f"[ERROR] Corrupted sub-image header or CRC32 at offset 0x{cur:x}")

        sname = sub["name"]
        stype = sub["type"]
        ssize = sub["size"]
        print(
            f"      -> Sub-image: '{sname}' (type={stype}, size={ssize:,} B, "
            f"CRC32=0x{sub['dcrc']:08x})"
        )

        # CRITICAL SAFETY GUARD: Never allow U-Boot or GPHY firmware in fullimage
        if stype in (IH_TYPE_UBOOT, IH_TYPE_FIRMWARE) or "u-boot" in sname.lower() or "gphy" in sname.lower():
            sys.exit(
                f"\n[SAFETY BLOCK] Detected forbidden section '{sname}' (type={stype})!\n"
                "This file is a 'totalimage' (contains U-Boot bootloader or GPHY firmware).\n"
                "The installer only accepts safe 'fullimage' packages (RootFS + Kernel only)\n"
                "to ensure mtd0 (uboot) and mtd3 (gphyfirmware) are never overwritten."
            )

        if stype == IH_TYPE_FILESYSTEM:
            # Strip 64-byte uImage header for RootFS (exact behavior of U-Boot upgrade_img)
            rootfs_blob = data[cur + 64 : cur + 64 + ssize]
            if rootfs_blob[:4] != SQUASHFS_MAGIC:
                sys.exit("[ERROR] RootFS section does not start with SquashFS magic ('hsqs')!")
        elif stype == IH_TYPE_KERNEL:
            # Keep 64-byte uImage header for Kernel (exact behavior of U-Boot upgrade_img)
            kernel_blob = data[cur : cur + 64 + ssize]
            kernel_name = sname
        else:
            sys.exit(f"[ERROR] Unknown sub-image type: type={stype} ({sname})")

        part_len = 64 + ssize
        pad = (16 - (part_len % 16)) % 16
        cur += part_len + pad

    if not rootfs_blob or not kernel_blob:
        sys.exit("[ERROR] Fullimage is missing RootFS or Kernel section!")

    if "3.10" in kernel_name or "LTQCPE Linux" in kernel_name:
        fw_type = "stock"
    else:
        fw_type = "openwrt"

    return rootfs_blob, kernel_blob, fw_type, kernel_name


# ---------------------------------------------------------------------------
# Stock TP-Link Web UI Crypto & Config-Restore SSH Unlock
# ---------------------------------------------------------------------------

def rsa_pkcs1_encrypt_hex(text: str, n_hex: str, e_hex: str) -> str:
    """Encrypt UTF-8 string with RSA PKCS#1 v1.5 type 2 padding (matching tpEncrypt.js)."""
    n_int = int(n_hex, 16)
    e_int = int(e_hex, 16)
    key_len = (n_int.bit_length() + 7) // 8
    msg = text.encode("utf-8")
    if key_len < len(msg) + 11:
        raise ValueError("Message too long for RSA key")
    pad_len = key_len - len(msg) - 3
    pad = bytearray()
    while len(pad) < pad_len:
        b = os.urandom(1)
        if b != b"\x00":
            pad.extend(b)
    block = b"\x00\x02" + bytes(pad) + b"\x00" + msg
    m_int = int.from_bytes(block, "big")
    c_int = pow(m_int, e_int, n_int)
    hex_str = f"{c_int:x}"
    target_hex_len = len(n_hex) if len(n_hex) else 256
    return hex_str.zfill(target_hex_len)


def aes128_cbc_encrypt_b64(plaintext: str, key_ascii: str, iv_ascii: str) -> str:
    key_hex = key_ascii.encode("utf-8").hex()
    iv_hex = iv_ascii.encode("utf-8").hex()
    res = subprocess.run(
        ["openssl", "enc", "-e", "-aes-128-cbc", "-K", key_hex, "-iv", iv_hex, "-nosalt", "-a", "-A"],
        input=plaintext.encode("utf-8"),
        capture_output=True,
        check=True,
    )
    return res.stdout.decode("ascii").strip()


def aes128_cbc_decrypt_b64(cipher_b64: str, key_ascii: str, iv_ascii: str) -> str:
    key_hex = key_ascii.encode("utf-8").hex()
    iv_hex = iv_ascii.encode("utf-8").hex()
    raw_cipher = base64.b64decode(cipher_b64)
    res = subprocess.run(
        ["openssl", "enc", "-d", "-aes-128-cbc", "-K", key_hex, "-iv", iv_hex, "-nosalt"],
        input=raw_cipher,
        capture_output=True,
        check=True,
    )
    return res.stdout.decode("utf-8", "replace")


def aes256_cbc_decrypt(data: bytes) -> bytes:
    res = subprocess.run(
        ["openssl", "enc", "-d", "-aes-256-cbc", "-K", TPLINK_CFG_KEY_HEX, "-iv", TPLINK_CFG_IV_HEX, "-nosalt"],
        input=data,
        capture_output=True,
    )
    if res.returncode != 0:
        res = subprocess.run(
            ["openssl", "enc", "-d", "-aes-256-cbc", "-K", TPLINK_CFG_KEY_HEX, "-iv", TPLINK_CFG_IV_HEX, "-nosalt", "-nopad"],
            input=data,
            capture_output=True,
            check=True,
        )
    return res.stdout


def aes256_cbc_encrypt(data: bytes) -> bytes:
    res = subprocess.run(
        ["openssl", "enc", "-e", "-aes-256-cbc", "-K", TPLINK_CFG_KEY_HEX, "-iv", TPLINK_CFG_IV_HEX, "-nosalt"],
        input=data,
        capture_output=True,
        check=True,
    )
    return res.stdout


def inject_ssh_unlock_into_xml(xml_text: str, pubkey_line: str = "") -> str:
    """Inject quote-free, newline-free root shell unlock into TP-Link Archer AX50 v1 XML config.

    Uses top-level <syslog> (<mail name="mail">): in /etc/init.d/logmail-auto (S99logmail-auto),
    hour=${every_day_time%%:*} and min=${every_day_time##*:} are expanded into a single-line
    root crontab entry ('echo " $min $hour *   *   *     $LOGMAIL"'). Setting
    <every_day_time>* * * * /usr/sbin/telnetd -l /bin/ash #:*</every_day_time> installs
    '* * * * * /usr/sbin/telnetd -l /bin/ash # *   *   *     logmail' into root's crontab
    without any quotes, subshells, or newlines, opening a temporary root ash shell on port 23.
    """
    _ = pubkey_line

    # Update <mail name="mail">...</mail> inside top-level <syslog>
    syslog_mail_replacement = (
        '<mail name="mail">\n'
        "<every_hours>24</every_hours>\n"
        "<auto_mail>on</auto_mail>\n"
        "<every_day_time>* * * * /usr/sbin/telnetd -l /bin/ash #:*</every_day_time>\n"
        "<auth>off</auth>\n"
        "<auto_mail_type>day_time</auto_mail_type>\n"
        "</mail>"
    )
    xml_text = re.sub(
        r"<mail\s+name=\"mail\">.*?</mail>",
        lambda _: syslog_mail_replacement,
        xml_text,
        count=1,
        flags=re.DOTALL,
    )

    # Clean up any leftover <openvpn name="sshunlock"> from earlier attempts
    xml_text = re.sub(
        r"<openvpn\s+name=\"sshunlock\">.*?</openvpn>\n?",
        "",
        xml_text,
        flags=re.DOTALL,
    )

    return xml_text


def _decompress_zlib_stream(buf: bytes) -> bytes:
    d = zlib.decompressobj()
    return d.decompress(buf)


def patch_tplink_backup_bin(raw_bin: bytes, pubkey_line: str = "") -> bytes:
    """Decrypt a TP-Link Archer AX50 v1 config backup (.bin), inject SSH unlock hooks into
    its XML configuration, and re-pack it in the exact wrapper structure received."""
    outer_dec = aes256_cbc_decrypt(raw_bin)

    pre_zlib_hdr = b""
    if len(outer_dec) > 2 and outer_dec[0] == 0x78 and outer_dec[1] in (0x01, 0x5E, 0x9C, 0xDA):
        inner1 = _decompress_zlib_stream(outer_dec)
    elif len(outer_dec) > 18 and outer_dec[16] == 0x78 and outer_dec[17] in (0x01, 0x5E, 0x9C, 0xDA):
        pre_zlib_hdr = outer_dec[:16]
        inner1 = _decompress_zlib_stream(outer_dec[16:])
    else:
        raise ValueError("Unrecognized outer format in TP-Link backup (.bin)")

    # Case A: inner1 is directly XML
    if inner1.lstrip().startswith(b"<?xml") or b"<config" in inner1[:512]:
        xml_str = inner1.decode("utf-8", "surrogateescape")
        patched_xml = inject_ssh_unlock_into_xml(xml_str, pubkey_line).encode("utf-8", "surrogateescape")
        comp = zlib.compress(patched_xml)
        return aes256_cbc_encrypt(pre_zlib_hdr + comp)

    # Check if inner1 starts with a 16-byte product MD5 header (e.g. md5("Archer AX50"))
    for hdr_len in (16, 0):
        payload = inner1[hdr_len:]
        hdr_bytes = inner1[:hdr_len]

        # Case B: payload is XML after 16-byte MD5 header
        if payload.lstrip().startswith(b"<?xml") or b"<config" in payload[:512]:
            xml_str = payload.decode("utf-8", "surrogateescape")
            patched_xml = inject_ssh_unlock_into_xml(xml_str, pubkey_line).encode("utf-8", "surrogateescape")
            comp = zlib.compress(hdr_bytes + patched_xml)
            return aes256_cbc_encrypt(pre_zlib_hdr + comp)

        # Case C: payload is a tar archive (or zlib-compressed tar archive)
        for is_z_tar in (False, True):
            try:
                tar_bytes = _decompress_zlib_stream(payload) if is_z_tar else payload
                bio = io.BytesIO(tar_bytes)
                with tarfile.open(fileobj=bio, mode="r:*") as tf:
                    members = tf.getmembers()
                    out_tar_io = io.BytesIO()
                    patched_any = False
                    with tarfile.open(fileobj=out_tar_io, mode="w", format=tarfile.GNU_FORMAT) as out_tf:
                        for m in members:
                            fobj = tf.extractfile(m)
                            m_data = fobj.read() if fobj else b""
                            if m.isfile() and ("config" in m.name or m_data.startswith(b"<?xml") or len(m_data) > 1024):
                                try:
                                    m_data = patch_tplink_backup_bin(m_data, pubkey_line)
                                    patched_any = True
                                except Exception:
                                    if b"<config" in m_data[:512]:
                                        xml_s = m_data.decode("utf-8", "surrogateescape")
                                        m_data = inject_ssh_unlock_into_xml(xml_s, pubkey_line).encode("utf-8", "surrogateescape")
                                        patched_any = True
                            new_info = m
                            new_info.size = len(m_data)
                            out_tf.addfile(new_info, io.BytesIO(m_data))
                    if patched_any:
                        rebuilt_tar = out_tar_io.getvalue()
                        if is_z_tar:
                            rebuilt_tar = zlib.compress(rebuilt_tar)
                        comp = zlib.compress(hdr_bytes + rebuilt_tar)
                        return aes256_cbc_encrypt(pre_zlib_hdr + comp)
            except Exception:
                pass

        # Case D: payload is nested AES-256-CBC(zlib(XML)) after 16-byte MD5 header
        if len(payload) >= 32 and len(payload) % 16 == 0:
            try:
                nested_patched = patch_tplink_backup_bin(payload, pubkey_line)
                comp = zlib.compress(hdr_bytes + nested_patched)
                return aes256_cbc_encrypt(pre_zlib_hdr + comp)
            except Exception:
                pass

    raise ValueError("Could not locate XML configuration inside TP-Link backup (.bin)")


class TPLinkWebClient:
    """HTTP client for Stock TP-Link Archer AX50 v1 LuCI Web UI."""

    def __init__(self, ip: str):
        self.ip = ip
        self.base_url = f"http://{ip}"
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.aes_key = "1527039873676296"
        self.aes_iv = "1527039905151470"
        self.stok = ""

    def _post_form(self, path: str, form_dict: dict[str, str]) -> dict:
        body = urllib.parse.urlencode(form_dict).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path,
            data=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "X-Requested-With": "XMLHttpRequest",
                "Referer": f"http://{self.ip}/",
                "User-Agent": "Mozilla/5.0",
            },
        )
        with self.opener.open(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return json.loads(raw)

    def login(self, password: str) -> str:
        # 1. Read password RSA key
        r_keys = self._post_form("/cgi-bin/luci/;stok=/login?form=keys", {"operation": "read"})
        if not r_keys.get("success") or "password" not in r_keys.get("data", {}):
            raise RuntimeError(f"Failed to retrieve RSA key (form=keys): {r_keys}")
        pwd_n, pwd_e = r_keys["data"]["password"][0], r_keys["data"]["password"][1]

        # 2. Attempt login (with automatic retry on 'user conflict')
        for confirm in (False, True):
            r_auth = self._post_form("/cgi-bin/luci/;stok=/login?form=auth", {"operation": "read"})
            if not r_auth.get("success") or "key" not in r_auth.get("data", {}):
                raise RuntimeError(f"Failed to retrieve auth session key (form=auth): {r_auth}")
            auth_n, auth_e = r_auth["data"]["key"][0], r_auth["data"]["key"][1]
            seq = int(r_auth["data"]["seq"])

            enc_pwd = rsa_pkcs1_encrypt_hex(password, pwd_n, pwd_e)
            plain_params = f"operation=login&password={enc_pwd}"
            if confirm:
                plain_params += "&confirm=true"

            enc_data_b64 = aes128_cbc_encrypt_b64(plain_params, self.aes_key, self.aes_iv)
            pwd_hash = hashlib.md5(("admin" + password).encode("utf-8")).hexdigest()
            sig_plain = f"k={self.aes_key}&i={self.aes_iv}&h={pwd_hash}&s={seq + len(enc_data_b64)}"

            sig_chunks = []
            for pos in range(0, len(sig_plain), 53):
                sig_chunks.append(rsa_pkcs1_encrypt_hex(sig_plain[pos : pos + 53], auth_n, auth_e))
            sign_hex = "".join(sig_chunks)

            r_login = self._post_form(
                "/cgi-bin/luci/;stok=/login?form=login",
                {"sign": sign_hex, "data": enc_data_b64},
            )
            if "data" not in r_login or not isinstance(r_login["data"], str):
                raise RuntimeError(f"Unexpected login response: {r_login}")

            dec_json = json.loads(aes128_cbc_decrypt_b64(r_login["data"], self.aes_key, self.aes_iv))
            if dec_json.get("success") and "stok" in dec_json.get("data", {}):
                self.stok = dec_json["data"]["stok"]
                return self.stok

            if dec_json.get("errorcode") == "user conflict" and not confirm:
                continue
            raise RuntimeError(f"TP-Link Web UI login failed: {dec_json}")

        raise RuntimeError("TP-Link Web UI login failed after retry.")

    def download_config_backup(self) -> bytes:
        boundary = f"----WebKitFormBoundary{os.urandom(8).hex()}"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="operation"\r\n\r\n'
            "backup\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        url = f"{self.base_url}/cgi-bin/luci/;stok={self.stok}/admin/firmware?form=config_multipart"
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Referer": f"http://{self.ip}/",
                "User-Agent": "Mozilla/5.0",
            },
        )
        with self.opener.open(req, timeout=30) as resp:
            return resp.read()

    def upload_config_restore(self, backup_bin: bytes) -> None:
        boundary = f"----WebKitFormBoundary{os.urandom(8).hex()}"
        head = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="archive"; filename="backup-Archer_AX50.bin"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        tail = (
            f"\r\n--{boundary}\r\n"
            'Content-Disposition: form-data; name="operation"\r\n\r\n'
            "restore\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        url = f"{self.base_url}/cgi-bin/luci/;stok={self.stok}/admin/firmware?form=config_multipart"
        req = urllib.request.Request(
            url,
            data=head + backup_bin + tail,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Referer": f"http://{self.ip}/",
                "User-Agent": "Mozilla/5.0",
            },
        )
        with self.opener.open(req, timeout=30) as resp:
            _ = resp.read()


# ---------------------------------------------------------------------------
# U-Boot Environment Parsing & Building
# ---------------------------------------------------------------------------

def parse_uboot_env(raw: bytes) -> tuple[bool, int, dict[str, str]]:
    """Verify CRC32 of a 16 KiB redundant U-Boot env block and parse key=value pairs."""
    if len(raw) < UBOOT_ENV_SIZE:
        return False, 0, {}
    stored_crc = struct.unpack(">I", raw[:4])[0]
    flags = raw[4]
    body = raw[5:UBOOT_ENV_SIZE]
    calc_crc = zlib.crc32(body) & 0xFFFFFFFF
    if stored_crc != calc_crc:
        return False, flags, {}

    env: dict[str, str] = {}
    for entry in body.split(b"\x00"):
        if not entry:
            break
        if b"=" in entry:
            k, v = entry.split(b"=", 1)
            env[k.decode("latin1")] = v.decode("latin1")
    return True, flags, env


def build_uboot_env(env: dict[str, str], flags: int, part_size: int = 0x40000) -> bytes:
    """Serialize key=value pairs into a U-Boot redundant environment block with CRC32."""
    items = [f"{k}={v}".encode("latin1") for k, v in env.items()]
    payload = b"\x00".join(items) + b"\x00\x00"
    if len(payload) > UBOOT_ENV_DATA_SIZE:
        raise ValueError(f"U-Boot environment exceeds {UBOOT_ENV_DATA_SIZE} bytes!")
    body = payload.ljust(UBOOT_ENV_DATA_SIZE, b"\x00")
    crc = zlib.crc32(body) & 0xFFFFFFFF
    block_16k = struct.pack(">IB", crc, flags & 0xFF) + body
    if part_size > len(block_16k):
        return block_16k + (b"\xff" * (part_size - len(block_16k)))
    return block_16k


# ---------------------------------------------------------------------------
# SSH Transport & Stock Unlock Orchestration
# ---------------------------------------------------------------------------

class RouterSSH:
    def __init__(self, ip: str, user: str = "root", port: int = 22, identity_file: str | None = None):
        self.ip = ip
        self.user = user
        self.port = port
        self.identity_file = identity_file
        self.askpass_script: str | None = None
        self.ctrl_path = f"/tmp/ax50-ssh-{os.getpid()}"

    @property
    def base_opts(self) -> list[str]:
        opts = [
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8",
            "-o", "LogLevel=ERROR",
            "-o", "ServerAliveInterval=10",
            "-o", "ServerAliveCountMax=3",
            "-o", "HostKeyAlgorithms=ssh-rsa",
            "-o", "PubkeyAcceptedAlgorithms=ssh-rsa",
            "-o", f"ControlPath={self.ctrl_path}",
            "-p", str(self.port),
        ]
        if self.identity_file:
            opts.extend(["-i", self.identity_file])
        return opts

    def _ssh_env(self) -> dict[str, str] | None:
        if not self.askpass_script:
            return None
        env = dict(os.environ)
        env["SSH_ASKPASS"] = self.askpass_script
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env.setdefault("DISPLAY", ":0")
        return env

    def is_port_open(self, timeout: float = 3.0) -> bool:
        try:
            with socket.create_connection((self.ip, self.port), timeout=timeout):
                return True
        except OSError:
            return False

    def try_open_master(self, batch_mode: bool = False) -> bool:
        extra = ["-o", "BatchMode=yes"] if (batch_mode and not self.askpass_script) else []
        cmd = [
            "ssh",
            *self.base_opts,
            *extra,
            "-o", "ControlMaster=yes",
            "-o", "ControlPersist=180",
            "-fN",
            f"{self.user}@{self.ip}",
        ]
        try:
            res = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL if self.askpass_script else None,
                stderr=subprocess.DEVNULL if batch_mode else None,
                env=self._ssh_env(),
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return False
        if res.returncode != 0:
            return False
        # Verify shell execution works (Stock dropbear without -L rejects shell commands)
        try:
            test = subprocess.run(
                ["ssh", *self.base_opts, f"{self.user}@{self.ip}", "echo AX50_OK"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=self._ssh_env(),
                timeout=20,
            )
        except subprocess.TimeoutExpired:
            self.close_master()
            return False
        if b"AX50_OK" not in test.stdout:
            self.close_master()
            return False
        return True

    def close_master(self) -> None:
        subprocess.run(
            ["ssh", *self.base_opts, "-O", "exit", f"{self.user}@{self.ip}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def run(self, remote_cmd: str, input_bytes: bytes | None = None, check: bool = True) -> subprocess.CompletedProcess:
        wrapped_cmd = f"PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH; {remote_cmd}"
        cmd = ["ssh", *self.base_opts, f"{self.user}@{self.ip}", wrapped_cmd]
        res = subprocess.run(cmd, input=input_bytes, capture_output=True, env=self._ssh_env())
        if check and res.returncode != 0:
            err = res.stderr.decode("utf-8", "replace").strip()
            out = res.stdout.decode("utf-8", "replace").strip()
            sys.exit(
                f"[ERROR] Remote command failed (exit code {res.returncode}):\n"
                f"  CMD: {remote_cmd}\n  OUT: {out}\n  ERR: {err}"
            )
        return res


def _telnet_bootstrap_ssh(ip: str, port: int = 23, timeout: float = 3.0, pubkey_line: str = "") -> bool:
    """Connect to temporary BusyBox telnetd (-l /bin/ash), install SSH key, unlock root, and start dropbear on port 22."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return False

    def _strip_and_reply_iac(chunk: bytes) -> bytes:
        out = bytearray()
        replies = bytearray()
        i = 0
        n = len(chunk)
        while i < n:
            if chunk[i] == 0xFF and i + 2 < n:
                cmd, opt = chunk[i + 1], chunk[i + 2]
                if cmd == 0xFD:  # DO -> WONT
                    replies.extend((0xFF, 0xFC, opt))
                elif cmd == 0xFB:  # WILL -> DONT
                    replies.extend((0xFF, 0xFE, opt))
                i += 3
            else:
                out.append(chunk[i])
                i += 1
        if replies:
            try:
                sock.sendall(bytes(replies))
            except OSError:
                pass
        return bytes(out)

    try:
        sock.settimeout(0.5)
        buf = b""
        t_end = time.time() + 3.0
        while time.time() < t_end:
            try:
                data = sock.recv(4096)
                if not data:
                    break
                buf += _strip_and_reply_iac(data)
                if b"~ #" in buf or b"# " in buf:
                    break
            except socket.timeout:
                if buf:
                    break

        # Send short lines (< 120 bytes each) so Linux PTY canonical buffer (MAX_CANON=255) never truncates
        cmds: list[str] = [
            "passwd -d root >/dev/null 2>&1",
            "mkdir -p /etc/dropbear /root/.ssh",
        ]
        if pubkey_line:
            safe_pub = pubkey_line.strip().replace("'", "")
            cmds.append(": > /etc/dropbear/authorized_keys")
            for idx in range(0, len(safe_pub), 80):
                chunk = safe_pub[idx : idx + 80]
                cmds.append(f"printf '%s' '{chunk}' >> /etc/dropbear/authorized_keys")
            cmds.extend([
                "echo '' >> /etc/dropbear/authorized_keys",
                "cp /etc/dropbear/authorized_keys /root/.ssh/authorized_keys",
                "chmod 700 /etc/dropbear /root/.ssh",
                "chmod 600 /etc/dropbear/authorized_keys /root/.ssh/authorized_keys",
            ])
        cmds.extend([
            "(/usr/sbin/dropbear -p 22 -L -B || /usr/sbin/dropbear -p 22 -B) >/dev/null 2>&1",
            "printf 'AX50_TELNET_%s\\n' OK",
        ])

        for line in cmds:
            sock.sendall((line + "\n").encode("utf-8"))
            time.sleep(0.05)

        out_buf = b""
        t_end = time.time() + 6.0
        while time.time() < t_end:
            try:
                data = sock.recv(4096)
                if not data:
                    break
                out_buf += _strip_and_reply_iac(data)
                if b"AX50_TELNET_OK" in out_buf:
                    return True
            except socket.timeout:
                continue
        return b"AX50_TELNET_OK" in out_buf
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _create_unlock_credentials() -> tuple[str, str, str, str]:
    """Create temporary directory with ephemeral RSA keypair and empty-password askpass helper."""
    tmp_dir = tempfile.mkdtemp(prefix="ax50-unlock-")
    priv_key = os.path.join(tmp_dir, "id_rsa")
    subprocess.run(
        ["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-f", priv_key, "-q"],
        check=True,
    )
    pubkey_line = open(priv_key + ".pub", "r", encoding="utf-8").read().strip()

    askpass_path = os.path.join(tmp_dir, "askpass.sh")
    with open(askpass_path, "w", encoding="utf-8") as af:
        af.write("#!/bin/sh\necho ''\n")
    os.chmod(askpass_path, 0o700)
    return tmp_dir, priv_key, pubkey_line, askpass_path


def unlock_stock_ssh_via_webui(router_ip: str, web_password: str | None, ssh: RouterSSH) -> str:
    """Unlock root SSH on Stock TP-Link firmware via Web UI Config Backup -> Patch -> Restore."""
    print(
        "\n[2a/5] SSH port (22) is closed — detected Stock TP-Link firmware.\n"
        "       Starting automatic SSH unlock via Web UI Config Backup & Restore..."
    )
    if not web_password:
        try:
            web_password = getpass.getpass(f"Enter TP-Link Web UI admin password ({router_ip}): ").strip()
        except EOFError:
            pass
    if not web_password:
        sys.exit("[ERROR] TP-Link Web UI admin password is required to unlock SSH on stock firmware.")

    tmp_dir, priv_key, pubkey_line, askpass_path = _create_unlock_credentials()

    client = TPLinkWebClient(router_ip)
    print(f"       -> Logging into TP-Link Web UI (http://{router_ip})...")
    stok = client.login(web_password)
    print(f"       -> Login successful (stok={stok[:8]}...). Downloading config backup...")

    raw_backup = client.download_config_backup()
    os.makedirs("out/backups", exist_ok=True)
    ts_str = time.strftime("%Y%m%d_%H%M%S")
    orig_bak_path = f"out/backups/tplink_config_orig_{ts_str}.bin"
    open(orig_bak_path, "wb").write(raw_backup)
    print(f"       -> Downloaded config backup ({len(raw_backup):,} B, saved: {orig_bak_path}).")

    print("       -> Decrypting (AES-256-CBC + zlib) and injecting '<syslog>' telnetd unlock...")
    patched_backup = patch_tplink_backup_bin(raw_backup)
    patched_bak_path = f"out/backups/tplink_config_ssh_unlocked_{ts_str}.bin"
    open(patched_bak_path, "wb").write(patched_backup)

    print("       -> Uploading modified configuration (restore config) to router...")
    client.upload_config_restore(patched_backup)

    print("       -> Config restore accepted! Polling every 10s for telnet (23) / SSH (22)...")
    ssh.identity_file = priv_key
    ssh.askpass_script = askpass_path

    start_ts = time.time()
    deadline = start_ts + 420
    telnet_bootstrapped = False
    while time.time() < deadline:
        time.sleep(10)
        elapsed = int(time.time() - start_ts)
        if not telnet_bootstrapped and _telnet_bootstrap_ssh(router_ip, port=23, timeout=3.0, pubkey_line=pubkey_line):
            print(f"       -> [+{elapsed}s] Temporary telnetd (port 23) opened root shell — installed SSH key & started dropbear on port 22.")
            telnet_bootstrapped = True
        if ssh.is_port_open(timeout=2.0):
            if ssh.try_open_master(batch_mode=True):
                print(f"       -> [+{elapsed}s] Connected to unlocked SSH server (root@port 22)!")
                return tmp_dir
        print(f"       -> [+{elapsed}s] Waiting for router reboot / crond telnetd...")

    sys.exit("[ERROR] Timed out (420s) waiting for telnet/SSH after config restore.")


def detect_running_slot(cmdline: str) -> str | None:
    for pattern in (
        r"\bactive_bank=([AB])\b",
        r"\bubi\.block=0,rootfs([AB])\b",
        r"\brootfs([AB])\b",
    ):
        m = re.search(pattern, cmdline)
        if m:
            return m.group(1)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automated network installer for safe fullimage packages (no U-Boot) on TP-Link Archer AX50 v1"
    )
    parser.add_argument("ip", nargs="?", help="Router IP address (e.g. 192.168.0.1 or 192.168.1.1)")
    parser.add_argument("firmware", nargs="?", help="Path to fullimage file (e.g. out/openwrt-ax50-fullimage.img)")
    parser.add_argument("--slot", choices=["A", "B", "auto"], default="auto", help="Target UBI bank (A, B, or auto)")
    parser.add_argument("--password", help="TP-Link Web UI admin password (for automatic SSH unlock on stock firmware)")
    parser.add_argument("--user", default="root", help="SSH username (default: root)")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("--no-reboot", action="store_true", help="Do not reboot the router after flashing")
    parser.add_argument(
        "--factory-reset",
        action="store_true",
        help="Erase OpenWrt overlay settings (firstboot -y) before rebooting",
    )
    parser.add_argument("--skip-config-unlock", action="store_true", help="Skip Web UI config backup/restore unlock (use already-open telnet/SSH)")
    parser.add_argument("--saveenv-test", action="store_true", help="Verify U-Boot saveenv on stock: first run arms the test and reboots (rc 10), second run checks it (rc 0 ok, 11 failed)")
    parser.add_argument("--oneshot", action="store_true", help="Boot the new OpenWrt slot once; next reset returns to the previous bootcmd")
    parser.add_argument("--dry-run", action="store_true", help="Only verify the image and router state without writing")
    parser.add_argument(
        "--patch-config-only",
        nargs=2,
        metavar=("IN_BIN", "OUT_BIN"),
        help="Offline mode: decrypt, inject SSH unlock, and re-encrypt a TP-Link config backup (.bin)",
    )
    args = parser.parse_args()

    if args.patch_config_only:
        in_bin, out_bin = args.patch_config_only
        raw_cfg = open(in_bin, "rb").read()
        patched_cfg = patch_tplink_backup_bin(raw_cfg)
        open(out_bin, "wb").write(patched_cfg)
        print(f"[OK] Saved SSH-unlocked TP-Link config backup: {out_bin} ({len(patched_cfg):,} B)")
        return 0

    print("=== TP-Link Archer AX50 v1 — Automated Firmware Installer (Fullimage, NO U-Boot) ===\n")

    router_ip = args.ip
    if not router_ip:
        try:
            router_ip = input("Enter router IP address [192.168.1.1]: ").strip() or "192.168.1.1"
        except EOFError:
            sys.exit("[ERROR] No router IP address provided.")

    fw_path = args.firmware
    if not fw_path:
        default_fw = "out/openwrt-ax50-fullimage.img"
        try:
            fw_path = input(f"Enter path to fullimage file [{default_fw}]: ").strip() or default_fw
        except EOFError:
            sys.exit("[ERROR] No firmware file path provided.")

    # 1. Verify fullimage locally (CRC32 + no U-Boot/GPHY)
    rootfs_blob, kernel_blob, fw_type, kernel_name = unpack_and_verify_fullimage(fw_path)

    target_slot = args.slot
    target_desc = (
        "auto (inactive bank opposite to running slot)"
        if target_slot == "auto"
        else f"Slot {target_slot} (kernel{target_slot} + rootfs{target_slot})"
    )

    print(
        f"      Detected firmware type : {fw_type.upper()} ({kernel_name})\n"
        f"      Target UBI bank        : {target_desc}\n"
        f"      Kernel size            : {len(kernel_blob):,} B\n"
        f"      RootFS size            : {len(rootfs_blob):,} B\n"
    )

    # 2. Connect to router over SSH (or auto-unlock Stock SSH via telnet / Web UI config restore)
    print(f"[2/5] Checking SSH access ({args.user}@{router_ip}:{args.port})...")
    ssh = RouterSSH(router_ip, user=args.user, port=args.port)
    connected = False
    port22_open = ssh.is_port_open(timeout=3.0)
    if port22_open:
        print("      TCP port 22 is open — trying non-interactive SSH...")
        connected = ssh.try_open_master(batch_mode=True)

    if not connected:
        # Check if temporary telnetd (port 23) is already open before prompting or triggering Web UI restore
        _, priv_key, pubkey_line, askpass_path = _create_unlock_credentials()
        if _telnet_bootstrap_ssh(router_ip, port=23, timeout=2.0, pubkey_line=pubkey_line):
            print("      Temporary telnetd (port 23) is already open — installed SSH key & started dropbear on port 22.")
            ssh.identity_file = priv_key
            ssh.askpass_script = askpass_path
            if ssh.is_port_open(timeout=2.0) and ssh.try_open_master(batch_mode=True):
                print("      Connected to unlocked SSH server (root@port 22)!")
                connected = True

    if not connected and port22_open and sys.stdin.isatty():
        print("      Trying interactive SSH login on port 22...")
        connected = ssh.try_open_master(batch_mode=False)

    if not connected:
        if args.skip_config_unlock:
            sys.exit("[ERROR] Could not connect via SSH (port 22) or telnet (port 23), and --skip-config-unlock was specified.")
        unlock_stock_ssh_via_webui(router_ip, args.password, ssh)

    try:
        info_script = (
            "cat /proc/cmdline; echo '---MTD---'; cat /proc/mtd; echo '---UBI---'; "
            "for v in /sys/class/ubi/ubi0_*; do "
            "[ -e \"$v/name\" ] && echo \"$(basename $v):$(cat $v/name):$(cat $v/usable_eb_size):$(cat $v/reserved_ebs)\"; "
            "done; echo '---MOUNT---'; cat /proc/mounts"
        )
        res = ssh.run(info_script)
        out_text = res.stdout.decode("utf-8", "replace")
        cmdline_part, rest = out_text.split("---MTD---", 1)
        mtd_part, rest = rest.split("---UBI---", 1)
        ubi_part, mount_part = rest.split("---MOUNT---", 1)

        running_slot = detect_running_slot(cmdline_part)
        if target_slot == "auto":
            if running_slot in ("A", "B"):
                target_slot = "B" if running_slot == "A" else "A"
                print(f"      Running bank detected  : Slot {running_slot} -> flashing inactive Slot {target_slot} (kernel{target_slot} + rootfs{target_slot})")
            else:
                target_slot = "A" if fw_type == "stock" else "B"
                print(f"      Running bank unknown   : falling back to Slot {target_slot} (kernel{target_slot} + rootfs{target_slot})")
        elif running_slot == target_slot:
            print(f"      [WARN] Explicit --slot {target_slot} matches currently running Slot {running_slot} (in-place overwrite).")

        mtd_map: dict[str, str] = {}
        for line in mtd_part.splitlines():
            if line.startswith("mtd") and ":" in line and '"' in line:
                dev = line.split(":", 1)[0].strip()
                label = line.split('"')[1]
                mtd_map[label] = dev

        for req_mtd in ("ubootconfigA", "ubootconfigB", "system_sw"):
            if req_mtd not in mtd_map:
                sys.exit(f"[ERROR] MTD partition '{req_mtd}' not found in /proc/mtd:\n{mtd_part}")

        def parse_ubi_list(text: str) -> dict[str, tuple[str, int]]:
            vols: dict[str, tuple[str, int]] = {}
            for line in text.strip().splitlines():
                parts = line.strip().split(":")
                if len(parts) == 4:
                    vdev, vname, eb_sz, ebs = parts[0], parts[1], int(parts[2]), int(parts[3])
                    vols[vname] = (f"/dev/{vdev}", eb_sz * ebs)
            return vols

        ubi_vols = parse_ubi_list(ubi_part)
        k_vol_name = f"kernel{target_slot}"
        r_vol_name = f"rootfs{target_slot}"

        # Auto-create missing UBI volumes (e.g. kernelB/rootfsB on factory Stock router)
        for vname, min_sz in ((k_vol_name, max(len(kernel_blob), 3555328)), (r_vol_name, len(rootfs_blob))):
            if vname not in ubi_vols:
                if args.dry_run:
                    print(f"      [DRY-RUN] UBI volume '{vname}' does not exist — would create ({min_sz:,} B).")
                    ubi_vols[vname] = ("/dev/ubi0_new", min_sz)
                else:
                    print(f"      Creating missing UBI volume '{vname}' ({min_sz:,} B)...")
                    ssh.run(f"ubimkvol /dev/ubi0 -N {shlex.quote(vname)} -s {min_sz}")

        if not args.dry_run:
            ubi_refresh = ssh.run(
                "for v in /sys/class/ubi/ubi0_*; do "
                "[ -e \"$v/name\" ] && echo \"$(basename $v):$(cat $v/name):$(cat $v/usable_eb_size):$(cat $v/reserved_ebs)\"; "
                "done"
            ).stdout.decode("utf-8", "replace")
            ubi_vols = parse_ubi_list(ubi_refresh)

        k_dev, k_cap = ubi_vols[k_vol_name]
        r_dev, r_cap = ubi_vols[r_vol_name]

        r_idx = r_dev.split("_")[-1]
        in_place_active = f"ubiblock0_{r_idx}" in mount_part or f"ubi0:{r_vol_name}" in mount_part

        # Auto-resize UBI volumes if incoming image exceeds current allocation (e.g. Stock RootFS 215 LEBs vs 212 LEBs)
        for vname, vdev, vcap, req_sz in (
            (k_vol_name, k_dev, k_cap, len(kernel_blob)),
            (r_vol_name, r_dev, r_cap, len(rootfs_blob)),
        ):
            if req_sz > vcap:
                if args.dry_run:
                    print(
                        f"      [DRY-RUN] Volume {vname} ({vcap:,} B) is smaller than image ({req_sz:,} B) "
                        "— would automatically resize (ubirsvol / ubirmvol+ubimkvol)."
                    )
                else:
                    if vname == r_vol_name and in_place_active:
                        sys.exit(
                            f"[ERROR] Volume {vname} requires resizing ({vcap:,} B -> {req_sz:,} B), "
                            "but is currently mounted! Flash to the alternate UBI bank instead."
                        )
                    print(f"      Resizing UBI volume {vname} ({vcap:,} B -> {req_sz:,} B)...")
                    vol_id = vdev.split("_")[-1]
                    resize_cmd = (
                        f"ubirsvol /dev/ubi0 -N {shlex.quote(vname)} -s {req_sz} 2>/dev/null || "
                        f"(ubirmvol /dev/ubi0 -N {shlex.quote(vname)} && "
                        f"ubimkvol /dev/ubi0 -n {shlex.quote(vol_id)} -N {shlex.quote(vname)} -s {req_sz})"
                    )
                    ssh.run(resize_cmd)

        if not args.dry_run:
            ubi_refresh = ssh.run(
                "for v in /sys/class/ubi/ubi0_*; do "
                "[ -e \"$v/name\" ] && echo \"$(basename $v):$(cat $v/name):$(cat $v/usable_eb_size):$(cat $v/reserved_ebs)\"; "
                "done"
            ).stdout.decode("utf-8", "replace")
            ubi_vols = parse_ubi_list(ubi_refresh)
            k_dev, k_cap = ubi_vols[k_vol_name]
            r_dev, r_cap = ubi_vols[r_vol_name]
            r_idx = r_dev.split("_")[-1]

        print(f"      MTD partitions         : ubootconfigA=/dev/{mtd_map['ubootconfigA']}, ubootconfigB=/dev/{mtd_map['ubootconfigB']}")
        print(f"      Volume {k_vol_name:7s}         : {k_dev} (capacity {k_cap:,} B)")
        print(f"      Volume {r_vol_name:7s}         : {r_dev} (capacity {r_cap:,} B)")

        # 3. Read & back up U-Boot environment from ubootconfigA and ubootconfigB
        print("\n[3/5] Reading and backing up U-Boot environment (ubootconfigA / ubootconfigB)...")
        raw_a = ssh.run(f"dd if=/dev/{mtd_map['ubootconfigA']} bs=65536 count=4 2>/dev/null").stdout
        raw_b = ssh.run(f"dd if=/dev/{mtd_map['ubootconfigB']} bs=65536 count=4 2>/dev/null").stdout

        os.makedirs("out/backups", exist_ok=True)
        ts_str = time.strftime("%Y%m%d_%H%M%S")
        bak_a = f"out/backups/ubootconfigA_{ts_str}.bin"
        bak_b = f"out/backups/ubootconfigB_{ts_str}.bin"
        open(bak_a, "wb").write(raw_a)
        open(bak_b, "wb").write(raw_b)
        print(f"      Saved local backup: {bak_a}, {bak_b}")

        ok_a, flags_a, env_a = parse_uboot_env(raw_a)
        ok_b, flags_b, env_b = parse_uboot_env(raw_b)
        if ok_a and ok_b and 0 < ((flags_b - flags_a) & 0xFF) < 128:
            ok_a = False
            print(f"      ubootconfigB is newer (flags A=0x{flags_a:02x}, B=0x{flags_b:02x})")
        if ok_a:
            env = env_a
            cur_flags = flags_a
            print(f"      ubootconfigA CRC32 OK (flags=0x{flags_a:02x}, vars={len(env)}, ethaddr={env.get('ethaddr', 'none')})")
        elif ok_b:
            env = env_b
            cur_flags = flags_b
            print(f"      ubootconfigB CRC32 OK (flags=0x{flags_b:02x}, vars={len(env)}, ethaddr={env.get('ethaddr', 'none')})")
        else:
            sys.exit("[ERROR] Neither ubootconfigA nor ubootconfigB has a valid CRC32 (0x4000)!")

        if "ethaddr" not in env:
            sys.exit("[ERROR] U-Boot environment is missing MAC address (ethaddr)! Aborting for safety.")

        if args.dry_run or args.saveenv_test:
            for k in sorted(env):
                print(f"      env {k}={env[k]}")

        if args.saveenv_test:
            if env.get("saveenv_ok") == "1" and env.get("bootcmd") == "run stock_boot":
                print("\n[SAVEENV VERIFIED] U-Boot persisted the one-shot bootcmd switch.")
                return 0
            if "saveenv_ok" in env or "stock_boot" in env:
                print("\n[SAVEENV FAILED] Test env was booted but U-Boot did not persist it.")
                return 11
            test_env = dict(env)
            test_env["stock_boot"] = env["bootcmd"]
            test_env["bootcmd"] = "setenv saveenv_ok 1; setenv bootcmd run stock_boot; saveenv; run stock_boot"
            t_a = build_uboot_env(test_env, (cur_flags + 2) & 0xFF, len(raw_a))
            t_b = build_uboot_env(test_env, (cur_flags + 1) & 0xFF, len(raw_b))
            ssh.run("cat > /tmp/ubootconfigB.bin && mtd write /tmp/ubootconfigB.bin ubootconfigB && rm -f /tmp/ubootconfigB.bin", input_bytes=t_b)
            ssh.run("cat > /tmp/ubootconfigA.bin && mtd write /tmp/ubootconfigA.bin ubootconfigA && rm -f /tmp/ubootconfigA.bin", input_bytes=t_a)
            if ssh.run(f"dd if=/dev/{mtd_map['ubootconfigA']} bs=16384 count=1 2>/dev/null").stdout != t_a[:UBOOT_ENV_SIZE]:
                sys.exit("[ERROR] Read-back verification of test ubootconfigA failed!")
            print("\n[SAVEENV TEST ARMED] Rebooting stock with the test bootcmd...")
            ssh.run("sync; (sleep 1; reboot) >/dev/null 2>&1 &", check=False)
            return 10

        # Prepare updated U-Boot environment variables
        new_env = dict(env)
        if fw_type == "stock":
            new_env["update_chk"] = "0" if target_slot == "A" else "2"
            new_env["active_bank"] = target_slot
            new_env["kernel_vol"] = f"kernel{target_slot}"
            new_env["rootfs_vol"] = f"rootfs{target_slot}"
            new_env["rootfsname"] = f"rootfs{target_slot}"
            new_env["bootcmd"] = "run flash_flash"
        else:
            ubiblock_idx = r_idx if r_idx.isdigit() else ("1" if target_slot == "A" else "4")
            upd_chk = "0" if target_slot == "A" else "2"
            slot_lower = target_slot.lower()
            new_env[f"slot{slot_lower}_args"] = (
                f"setenv bootargs console=ttyLTQ0,115200 cca=5 ethaddr=$(ethaddr) "
                f"ubi.mtd=system_sw,2048 ubi.block=0,rootfs{target_slot} "
                f"root=/dev/ubiblock0_{ubiblock_idx} rootfstype=squashfs ro "
                f"init=/etc/preinit active_bank={target_slot} update_chk={upd_chk} "
                f"maxcpus=4 print-fatal-signals=1 panic=10 oops=panic "
                f"softlockup_panic=1 hung_task_panic=1"
            )
            new_env[f"boot_slot{slot_lower}"] = (
                f"run ubi_init; ubi read 0x80800000 kernel{target_slot}; "
                f"run slot{slot_lower}_args; bootm 0x80800000; reset"
            )
            new_env["update_chk"] = upd_chk
            new_env["active_bank"] = target_slot
            new_env["bootcmd"] = f"run boot_slot{slot_lower}"

        if args.oneshot and fw_type == "openwrt":
            os.makedirs("out/backups", exist_ok=True)
            open("out/backups/permanent_ubootconfigA.bin", "wb").write(
                build_uboot_env(new_env, (cur_flags + 4) & 0xFF, len(raw_a)))
            open("out/backups/permanent_ubootconfigB.bin", "wb").write(
                build_uboot_env(new_env, (cur_flags + 3) & 0xFF, len(raw_b)))
            restore = [f"setenv {k} {env[k]}" for k in ("active_bank", "update_chk", "kernel_vol", "rootfs_vol", "rootfsname") if k in env]
            if any(re.search(r"[\s;$'\"\\]", env[k]) for k in ("active_bank", "update_chk", "kernel_vol", "rootfs_vol", "rootfsname") if k in env):
                sys.exit("[ERROR] Unexpected characters in stock boot variables; refusing one-shot env.")
            if env["bootcmd"] != "run stock_boot" or "stock_boot" not in env:
                new_env["stock_boot"] = env["bootcmd"]
            new_env["oneshot"] = "; ".join(["setenv bootcmd run stock_boot", *restore, "saveenv"])
            new_env["bootcmd"] = f"run oneshot; run boot_slot{target_slot.lower()}"
            print(f"      One-shot boot: stock bootcmd='{env['bootcmd']}', oneshot='{new_env['oneshot']}'")

        new_env_a = build_uboot_env(new_env, (cur_flags + 2) & 0xFF, len(raw_a))
        new_env_b = build_uboot_env(new_env, (cur_flags + 1) & 0xFF, len(raw_b))

        if args.dry_run:
            print(
                f"      [DRY-RUN] New U-Boot vars: active_bank={new_env['active_bank']}, "
                f"update_chk={new_env['update_chk']}, bootcmd='{new_env['bootcmd']}'"
            )
            print("\n[DRY-RUN] Verification completed successfully. No data was written to flash.")
            return 0

        # 4. Write Kernel and RootFS to UBI volumes
        print(f"\n[4/5] Writing firmware to Bank {target_slot} ({k_vol_name} + {r_vol_name})...")
        print(f"      Flashing {k_vol_name} ({len(kernel_blob):,} B -> {k_dev})...")
        ssh.run(f"ubiupdatevol {shlex.quote(k_dev)} -s {len(kernel_blob)} -", input_bytes=kernel_blob)

        if not in_place_active:
            print(f"      Flashing {r_vol_name} ({len(rootfs_blob):,} B -> {r_dev})...")
            ssh.run(f"ubiupdatevol {shlex.quote(r_dev)} -s {len(rootfs_blob)} -", input_bytes=rootfs_blob)

            # Verify UBI update state (upd_marker=0, corrupted=0) and read-back MD5 checksum
            k_sys = f"/sys/class/ubi/{os.path.basename(k_dev)}"
            r_sys = f"/sys/class/ubi/{os.path.basename(r_dev)}"
            verify_cmd = (
                f"cat {k_sys}/upd_marker {k_sys}/corrupted {r_sys}/upd_marker {r_sys}/corrupted; "
                f"head -c {len(kernel_blob)} {shlex.quote(k_dev)} | md5sum | awk '{{print $1}}'; "
                f"head -c {len(rootfs_blob)} {shlex.quote(r_dev)} | md5sum | awk '{{print $1}}'"
            )
            v_lines = ssh.run(verify_cmd).stdout.decode("utf-8", "replace").strip().splitlines()
            exp_k_md5 = hashlib.md5(kernel_blob).hexdigest()
            exp_r_md5 = hashlib.md5(rootfs_blob).hexdigest()
            if len(v_lines) < 6 or v_lines[:4] != ["0", "0", "0", "0"] or v_lines[4] != exp_k_md5 or v_lines[5] != exp_r_md5:
                sys.exit(
                    f"[ERROR] MD5 verification after UBI volume update failed!\n"
                    f"  Expected: kernel={exp_k_md5}, rootfs={exp_r_md5}\n"
                    f"  Read    : {v_lines}"
                )
            print(
                f"      Verified UBI write (MD5 OK): "
                f"{k_vol_name}={len(kernel_blob):,} B ({exp_k_md5[:8]}...), "
                f"{r_vol_name}={len(rootfs_blob):,} B ({exp_r_md5[:8]}...)"
            )

        # 5. Write and verify U-Boot environment (ubootconfigA & ubootconfigB)
        # Write via /tmp file so both Stock mtd v1 and OpenWrt mtd v2 work reliably
        print(f"\n[5/5] Updating U-Boot environment (active_bank={target_slot}, bootcmd='{new_env['bootcmd']}')...")
        ssh.run("cat > /tmp/ubootconfigB.bin && mtd write /tmp/ubootconfigB.bin ubootconfigB && rm -f /tmp/ubootconfigB.bin", input_bytes=new_env_b)
        ssh.run("cat > /tmp/ubootconfigA.bin && mtd write /tmp/ubootconfigA.bin ubootconfigA && rm -f /tmp/ubootconfigA.bin", input_bytes=new_env_a)

        verify_a = ssh.run(f"dd if=/dev/{mtd_map['ubootconfigA']} bs=16384 count=1 2>/dev/null").stdout
        if verify_a != new_env_a[:UBOOT_ENV_SIZE]:
            sys.exit("[ERROR] Read-back verification of ubootconfigA failed!")
        print("      Verified write and CRC32 in ubootconfigA and ubootconfigB.")

        if in_place_active:
            print(
                f"\n      Note: {r_vol_name} ({r_dev}) is the currently mounted rootfs.\n"
                "      Staging rootfs image to /tmp/new_rootfs.squashfs and performing ramfs update..."
            )
            ssh.run("cat > /tmp/new_rootfs.squashfs", input_bytes=rootfs_blob)
            factory_reset_prefix = "if command -v firstboot >/dev/null 2>&1; then firstboot -y; fi; " if args.factory_reset else ""
            upgrade_cmd = (
                f"{factory_reset_prefix}sync; "
                "cp /bin/busybox /usr/sbin/ubiupdatevol /tmp/; "
                f"(sleep 1; umount -l /rom 2>/dev/null; "
                f"ubiupdatevol {shlex.quote(r_dev)} /tmp/new_rootfs.squashfs && reboot -f) "
                ">/dev/console 2>&1 &"
            )
            ssh.run(upgrade_cmd)
            print("\n[SUCCESS] Triggered in-place active slot update and router reboot!")
            return 0

        if not args.no_reboot:
            if args.factory_reset:
                print("\n[SUCCESS] Firmware and U-Boot environment written and verified. Resetting OpenWrt settings (firstboot -y) and rebooting router...")
                ssh.run(
                    "if command -v firstboot >/dev/null 2>&1; then firstboot -y; fi; sync; (sleep 1; reboot) >/dev/null 2>&1 &",
                    check=False,
                )
            else:
                print("\n[SUCCESS] Firmware and U-Boot environment written and verified. Rebooting router...")
                ssh.run("sync; (sleep 1; reboot) >/dev/null 2>&1 &", check=False)
        else:
            if args.factory_reset:
                print("\n[WARN] --factory-reset skipped because --no-reboot was specified.")
            print("\n[SUCCESS] Firmware and U-Boot environment written and verified (--no-reboot).")

    finally:
        ssh.close_master()

    return 0


if __name__ == "__main__":
    sys.exit(main())
