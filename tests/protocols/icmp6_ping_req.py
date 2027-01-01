#!/usr/bin/env python3
"""Send ICMPv6 echo requests with chosen source and destination MACs (Linux).

Example:
  sudo python3 ping6_l2.py -I dummy0 --src-mac 02:00:00:00:00:01 \\
       --dst-mac 02:00:00:00:00:02 --src-ip 2001:db8::1 2001:db8::2

This only sends. Use tcpdump to see the frames and any replies.
"""
import argparse
import os
import socket
import struct
import sys
import time

ETH_P_IPV6 = 0x86DD
ECHO_REQUEST = 128


def mac(text):
    parts = text.split(":")
    try:
        if len(parts) != 6 or any(len(p) != 2 for p in parts):
            raise ValueError
        return bytes.fromhex("".join(parts))
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid MAC address: {text!r}")


def ipv6(text):
    try:
        return socket.inet_pton(socket.AF_INET6, text)
    except OSError:
        raise argparse.ArgumentTypeError(f"invalid IPv6 address (no %zone): {text!r}")


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_frame(src_mac, dst_mac, src_ip, dst_ip, ident, seq, payload):
    icmp = struct.pack("!BBHHH", ECHO_REQUEST, 0, 0, ident, seq) + payload
    # IPv6 pseudo-header: src, dst, upper-layer length, zeros, next header
    pseudo = src_ip + dst_ip + struct.pack("!I3xB", len(icmp), socket.IPPROTO_ICMPV6)
    icmp = icmp[:2] + struct.pack("!H", checksum(pseudo + icmp)) + icmp[4:]

    ip_header = struct.pack("!IHBB", 6 << 28, len(icmp), socket.IPPROTO_ICMPV6, 64)
    eth_header = dst_mac + src_mac + struct.pack("!H", ETH_P_IPV6)
    return eth_header + ip_header + src_ip + dst_ip + icmp


def main():
    parser = argparse.ArgumentParser(description="ICMPv6 echo with custom MACs")
    parser.add_argument("dst_ip", type=ipv6, help="destination IPv6 address")
    parser.add_argument("-I", "--interface", required=True)
    parser.add_argument("--src-mac", type=mac, required=True)
    parser.add_argument("--dst-mac", type=mac, required=True)
    parser.add_argument("--src-ip", type=ipv6, required=True)
    parser.add_argument("-c", "--count", type=int, default=4)
    parser.add_argument("-i", "--interval", type=float, default=1.0)
    parser.add_argument("-s", "--size", type=int, default=56, help="payload bytes")
    args = parser.parse_args()
    if args.count < 1 or args.interval < 0 or not 0 <= args.size <= 65527:
        parser.error("invalid count, interval or size")

    ident = os.getpid() & 0xFFFF
    payload = bytes(i & 0xFF for i in range(args.size))

    try:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
            sock.bind((args.interface, 0))
            for seq in range(1, args.count + 1):
                frame = build_frame(args.src_mac, args.dst_mac, args.src_ip,
                                    args.dst_ip, ident, seq & 0xFFFF, payload)
                sock.send(frame)
                print(f"sent seq={seq} on {args.interface}, {len(frame)} bytes")
                if seq < args.count:
                    time.sleep(args.interval)
    except PermissionError:
        sys.exit("error: needs root or CAP_NET_RAW")
    except OSError as exc:
        sys.exit(f"error: {exc} (check the interface is up and size fits the MTU)")


if __name__ == "__main__":
    main()

