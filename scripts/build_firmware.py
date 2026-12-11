#!/usr/bin/env python3
"""
Ubiquiti airOS XW (AR934x) Firmware Unpacker, Network Optimizer & Repacker.
Designed for XW.v6.3.24-cs (SquashFS 4.0 LZMA, 128KB block size).
Tuned for PPPoE-over-ath0 (ppp0) setups: MSS clamping, fq_codel on ppp0,
expanded dnsmasq cache, and AR934x-safe TCP/IP sysctl tuning.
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
        struct.pack_into(">I", p_hdr, 48, len(payload))
        chunk = bytes(p_hdr) + payload
        pcrc = zlib.crc32(chunk) & 0xFFFFFFFF
        out.extend(chunk)
        out.extend(struct.pack(">I", pcrc))
        out.extend(part["footer_pad"])

    end_idx = trailer.rfind(b"END.")
    if end_idx != -1:
        out.extend(trailer[: end_idx + 4])
        global_crc = zlib.crc32(out[:-4]) & 0xFFFFFFFF
        out.extend(struct.pack(">I", global_crc))
        out.extend(trailer[end_idx + 8 :])
    else:
        out.extend(trailer)
    return bytes(out)


def apply_internet_optimizations(rootfs_dir: Path, enable_qos: bool, custom_dns: bool):
    """Inject AR934x + PPPoE (ppp0) network & browsing optimizations into rootfs."""
    etc_dir = rootfs_dir / "etc"
    usr_etc_dir = rootfs_dir / "usr" / "etc"
    usr_etc_dir.mkdir(parents=True, exist_ok=True)

    # 1. Kernel sysctl tuning (safe for 64MB RAM AR934x)
    sysctl_script = usr_etc_dir / "netboost_sysctl.sh"
    sysctl_script.write_text(
        """#!/bin/sh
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

# TCP efficiency, browsing responsiveness & conntrack stability
apply_sysctl net.ipv4.tcp_window_scaling 1
apply_sysctl net.ipv4.tcp_sack 1
apply_sysctl net.ipv4.tcp_timestamps 1
apply_sysctl net.ipv4.tcp_no_metrics_save 1
apply_sysctl net.ipv4.tcp_fin_timeout 20
apply_sysctl net.ipv4.tcp_keepalive_time 600
apply_sysctl net.ipv4.ip_no_pmtu_disc 0
apply_sysctl net.core.netdev_max_backlog 2500

# Anti-bufferbloat queue discipline
apply_sysctl net.core.default_qdisc fq_codel
apply_sysctl net.ipv4.tcp_congestion_control cubic
""",
        encoding="utf-8",
    )
    os.chmod(sysctl_script, 0o755)

    # 2. Interface queue, PPPoE MSS clamping & QoS script
    qos_script = usr_etc_dir / "netboost_qos.sh"
    qos_lines = [
        "#!/bin/sh",
        "# Interface TX queue, PPPoE MSS clamping & Anti-Bufferbloat QoS",
        "for iface in eth0 ath0 br0 ppp0; do",
        "    if [ -d \"/sys/class/net/$iface\" ]; then",
        "        ip link set dev \"$iface\" txqueuelen 1000 >/dev/null 2>&1 || true",
        "    fi",
        "done",
        "",
        "# Fix slow page loads / stalled downloads over PPPoE via TCP MSS clamping",
        "if command -v iptables >/dev/null 2>&1; then",
        "    iptables -t mangle -C FORWARD -o ppp0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \\",
        "    iptables -t mangle -A FORWARD -o ppp0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true",
        "fi",
    ]
    if enable_qos:
        qos_lines.extend([
            "if command -v tc >/dev/null 2>&1; then",
            "    for iface in ppp0 eth0 ath0; do",
            "        if [ -d \"/sys/class/net/$iface\" ]; then",
            "            tc qdisc replace dev \"$iface\" root fq_codel 2>/dev/null || \\",
            "            tc qdisc replace dev \"$iface\" root sfq perturb 10 2>/dev/null || true",
            "        fi",
            "    done",
            "fi",
        ])
    qos_script.write_text("\n".join(qos_lines) + "\n", encoding="utf-8")
    os.chmod(qos_script, 0o755)

    # 3. dnsmasq cache expansion (default airOS cachesize=150 is too small) + fast DNS
    dns_script = usr_etc_dir / "netboost_dns.sh"
    dns_lines = [
        "#!/bin/sh",
        "if [ -f /etc/dnsmasq.conf ]; then",
        "    if grep -q '^cache-size=' /etc/dnsmasq.conf; then",
        "        sed -i 's/^cache-size=.*/cache-size=1500/' /etc/dnsmasq.conf",
        "    else",
        "        echo 'cache-size=1500' >> /etc/dnsmasq.conf",
        "    fi",
        "    grep -q '^dns-forward-max=' /etc/dnsmasq.conf || echo 'dns-forward-max=300' >> /etc/dnsmasq.conf",
    ]
    if custom_dns:
        dns_lines.extend([
            "    grep -q '^server=1.1.1.1' /etc/dnsmasq.conf || echo 'server=1.1.1.1' >> /etc/dnsmasq.conf",
            "    grep -q '^server=8.8.8.8' /etc/dnsmasq.conf || echo 'server=8.8.8.8' >> /etc/dnsmasq.conf",
        ])
    dns_lines.extend([
        "    killall -HUP dnsmasq 2>/dev/null || true",
        "fi",
    ])
    dns_script.write_text("\n".join(dns_lines) + "\n", encoding="utf-8")
    os.chmod(dns_script, 0o755)

    # 4. Hook into PPPoE ip-up.d so ppp0 reconnects automatically re-apply QoS/MSS
    ppp_ipup_dir = etc_dir / "ppp" / "ip-up.d"
    ppp_ipup_dir.mkdir(parents=True, exist_ok=True)
    ppp_hook = ppp_ipup_dir / "99-netboost"
    ppp_hook.write_text(
        "#!/bin/sh\n[ -x /usr/etc/netboost_qos.sh ] && /usr/etc/netboost_qos.sh\n",
        encoding="utf-8",
    )
    os.chmod(ppp_hook, 0o755)

    # 5. Hook into system startup (rc.poststart)
    hook_block = (
        "\n# --- NetBoost Internet Optimization ---\n"
        "[ -x /usr/etc/netboost_sysctl.sh ] && /usr/etc/netboost_sysctl.sh\n"
        "[ -x /usr/etc/netboost_dns.sh ] && /usr/etc/netboost_dns.sh\n"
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
