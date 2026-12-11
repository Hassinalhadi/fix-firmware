#!/usr/bin/env python3
"""
Ubiquiti airOS XW (AR934x) Firmware Unpacker, Network Optimizer & Repacker.
Designed for XW.v6.3.24-cs (SquashFS 4.0 LZMA, 128KB block size).
"""

import argparse
import os
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

UBNT_HEADER_SIZE = 268
PART_HEADER_SIZE = 56
PART_FOOTER_SIZE = 8  # 4-byte CRC32 + 4-byte padding


def parse_ubnt_firmware(data: bytes):
    if data[:4] != b"UBNT":
        raise ValueError("Invalid UBNT firmware magic")

    version = data[4:260].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    header_crc = struct.unpack(">I", data[260:264])[0]
    calc_hcrc = zlib.crc32(data[:260]) & 0xFFFFFFFF
    if header_crc != calc_hcrc:
        raise ValueError(f"Header CRC mismatch: {header_crc:#x} != {calc_hcrc:#x}")

    parts = []
    pos = UBNT_HEADER_SIZE
    while pos < len(data):
        tag = data[pos : pos + 4]
        if tag == b"PART":
            name = data[pos + 4 : pos + 20].split(b"\x00", 1)[0].decode("ascii")
            vals = struct.unpack(">9I", data[pos + 20 : pos + PART_HEADER_SIZE])
            dsize = vals[7]
            psize = vals[8]
            payload_start = pos + PART_HEADER_SIZE
            payload_end = payload_start + dsize
            payload = data[payload_start:payload_end]

            pcrc = struct.unpack(">I", data[payload_end : payload_end + 4])[0]
            calc_pcrc = zlib.crc32(data[pos:payload_end]) & 0xFFFFFFFF
            if pcrc != calc_pcrc:
                raise ValueError(f"Partition '{name}' CRC mismatch")

            parts.append(
                {
                    "name": name,
                    "header_raw": data[pos : pos + PART_HEADER_SIZE],
                    "vals": vals,
                    "psize": psize,
                    "payload": payload,
                    "footer_pad": data[payload_end + 4 : payload_end + 8],
                }
            )
            pos = payload_end + PART_FOOTER_SIZE
        else:
            trailer = data[pos:]
            break
    else:
        trailer = b""

    return version, data[:UBNT_HEADER_SIZE], parts, trailer


def rebuild_ubnt_firmware(version: str, header_raw: bytes, parts: list, trailer: bytes) -> bytes:
    ver_bytes = version.encode("ascii")[:255]
    new_header = bytearray(header_raw)
    new_header[4:260] = ver_bytes.ljust(256, b"\x00")
    new_hcrc = zlib.crc32(new_header[:260]) & 0xFFFFFFFF
    new_header[260:264] = struct.pack(">I", new_hcrc)

    out = bytearray(new_header)
    for part in parts:
        payload = part["payload"]
        if len(payload) > part["psize"]:
            raise ValueError(
                f"Partition '{part['name']}' size {len(payload)} exceeds max {part['psize']}"
            )
        p_hdr = bytearray(part["header_raw"])
        # Update data_size (vals[7] at offset 20 + 7*4 = 48)
        struct.pack_into(">I", p_hdr, 48, len(payload))
        chunk = bytes(p_hdr) + payload
        pcrc = zlib.crc32(chunk) & 0xFFFFFFFF
        out.extend(chunk)
        out.extend(struct.pack(">I", pcrc))
        out.extend(part["footer_pad"])

    out.extend(trailer)
    return bytes(out)


def apply_internet_optimizations(rootfs_dir: Path, enable_qos: bool, custom_dns: bool):
    """Inject safe AR934x network & latency optimizations into rootfs."""
    etc_dir = rootfs_dir / "etc"
    usr_etc_dir = rootfs_dir / "usr" / "etc"
    usr_etc_dir.mkdir(parents=True, exist_ok=True)

    # 1. Kernel sysctl tuning (safe for 64MB RAM AR934x)
    sysctl_script = usr_etc_dir / "netboost_sysctl.sh"
    sysctl_content = """#!/bin/sh
# Internet & TCP/IP Performance Tuning for airOS XW (AR934x)
apply_sysctl() {
    sysctl -w "$1=$2" >/dev/null 2>&1 || true
}

# Safe TCP buffer sizes for 64MB RAM devices
apply_sysctl net.core.rmem_max 262144
apply_sysctl net.core.wmem_max 262144
apply_sysctl net.core.rmem_default 131072
apply_sysctl net.core.wmem_default 131072
apply_sysctl net.ipv4.tcp_rmem "4096 87380 262144"
apply_sysctl net.ipv4.tcp_wmem "4096 65536 262144"

# TCP efficiency & responsiveness
apply_sysctl net.ipv4.tcp_window_scaling 1
apply_sysctl net.ipv4.tcp_sack 1
apply_sysctl net.ipv4.tcp_timestamps 1
apply_sysctl net.ipv4.tcp_no_metrics_save 1
apply_sysctl net.ipv4.tcp_fin_timeout 20
apply_sysctl net.ipv4.tcp_keepalive_time 600
apply_sysctl net.core.netdev_max_backlog 2500

# Anti-bufferbloat queue discipline (fq_codel if kernel supports it)
apply_sysctl net.core.default_qdisc fq_codel
apply_sysctl net.ipv4.tcp_congestion_control cubic
"""
    sysctl_script.write_text(sysctl_content, encoding="utf-8")
    os.chmod(sysctl_script, 0o755)

    # 2. Interface queue & QoS latency optimization script
    qos_script = usr_etc_dir / "netboost_qos.sh"
    qos_lines = [
        "#!/bin/sh",
        "# Interface TX queue & low-latency packet prioritization",
        "for iface in eth0 ath0 br0; do",
        "    if [ -d \"/sys/class/net/$iface\" ]; then",
        "        ip link set dev \"$iface\" txqueuelen 1000 >/dev/null 2>&1 || true",
        "    fi",
        "done",
    ]
    if enable_qos:
        qos_lines.extend([
            "# Apply fq_codel or sfq to active interfaces to reduce ping spikes under load",
            "if command -v tc >/dev/null 2>&1; then",
            "    for iface in eth0 ath0; do",
            "        if [ -d \"/sys/class/net/$iface\" ]; then",
            "            tc qdisc replace dev \"$iface\" root fq_codel 2>/dev/null || \\",
            "            tc qdisc replace dev \"$iface\" root sfq perturb 10 2>/dev/null || true",
            "        fi",
            "    done",
            "fi",
        ])
    if custom_dns:
        qos_lines.extend([
            "# Append fast fallback DNS servers if not already present",
            "if [ -f /etc/resolv.conf ]; then",
            "    grep -q '1.1.1.1' /etc/resolv.conf || echo 'nameserver 1.1.1.1' >> /etc/resolv.conf",
            "    grep -q '8.8.8.8' /etc/resolv.conf || echo 'nameserver 8.8.8.8' >> /etc/resolv.conf",
            "fi",
        ])
    qos_script.write_text("\n".join(qos_lines) + "\n", encoding="utf-8")
    os.chmod(qos_script, 0o755)

    # 3. Hook into system startup (rc.poststart / init.d)
    hook_block = (
        "\n# --- NetBoost Internet Optimization ---\n"
        "[ -x /usr/etc/netboost_sysctl.sh ] && /usr/etc/netboost_sysctl.sh\n"
        "[ -x /usr/etc/netboost_qos.sh ] && /usr/etc/netboost_qos.sh\n"
    )
    rc_poststart = etc_dir / "persistent" / "rc.poststart"
    if (etc_dir / "rc.d" / "rc.poststart").exists():
        target = etc_dir / "rc.d" / "rc.poststart"
        target.write_text(target.read_text(encoding="utf-8", errors="ignore") + hook_block, encoding="utf-8")
    elif (usr_etc_dir / "rc.poststart").exists():
        target = usr_etc_dir / "rc.poststart"
        target.write_text(target.read_text(encoding="utf-8", errors="ignore") + hook_block, encoding="utf-8")
    else:
        rc_poststart.parent.mkdir(parents=True, exist_ok=True)
        rc_poststart.write_text("#!/bin/sh\n" + hook_block, encoding="utf-8")
        os.chmod(rc_poststart, 0o755)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--suffix", default="netboost")
    parser.add_argument("--qos", default="true")
    parser.add_argument("--dns", default="true")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()

    raw = Path(args.input).read_bytes()
    version, header_raw, parts, trailer = parse_ubnt_firmware(raw)
    print(f"Parsed firmware: {version}")
    for p in parts:
        print(f"  PART {p['name']}: {len(p['payload'])} / {p['psize']} bytes")

    if args.verify_only:
        rebuilt = rebuild_ubnt_firmware(version, header_raw, parts, trailer)
        assert rebuilt == raw, "Roundtrip mismatch!"
        print("Roundtrip verification PASSED (byte-for-byte identical).")
        return

    workdir = Path(args.workdir)
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)

    rootfs_part = next(p for p in parts if p["name"] == "rootfs")
    rootfs_img = workdir / "rootfs.squashfs"
    rootfs_dir = workdir / "squashfs-root"
    rootfs_img.write_bytes(rootfs_part["payload"])

    subprocess.run(["unsquashfs", "-d", str(rootfs_dir), str(rootfs_img)], check=True)

    apply_internet_optimizations(
        rootfs_dir,
        enable_qos=args.qos.lower() == "true",
        custom_dns=args.dns.lower() == "true",
    )

    new_rootfs_img = workdir / "rootfs_new.squashfs"
    # Match original SquashFS 4.0 LZMA 128KB block size
    subprocess.run(
        ["mksquashfs", str(rootfs_dir), str(new_rootfs_img), "-comp", "lzma", "-b", "131072", "-noappend"],
        check=True,
    )

    rootfs_part["payload"] = new_rootfs_img.read_bytes()
    new_version = f"{version}-{args.suffix}"
    out_bytes = rebuild_ubnt_firmware(new_version, header_raw, parts, trailer)
    Path(args.output).write_bytes(out_bytes)
    print(f"Built {args.output} ({len(out_bytes)} bytes)")


if __name__ == "__main__":
    main()
